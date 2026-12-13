"""Deterministic property-based tests (Hypothesis, derandomize=True) for wc.agent.v0.1."""

from __future__ import annotations

import base64
import json
import math
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import example, given, settings
from hypothesis import strategies as st

from workspace_agent_auth.attenuation import (
    ActorJwtVerifier,
    AttenuationEngine,
    AttenuationError,
    ExchangePolicyRule,
    SubjectResolutionConfig,
    VerifiedSubject,
    sign_eddsa_jwt,
)
from workspace_agent_auth.audit import (
    AuditChainSigner,
    AuditVerificationError,
    InMemoryAuditSink,
    TrustedKeyRegistry,
    _event_payload_for_signing,
    verify_audit_chain,
)
from workspace_agent_auth.jcs import MAX_SAFE_IEEE754_INT, JcsError, canonicalize, loads_strict
from workspace_agent_auth.models import (
    GRANT_TYPE_TOKEN_EXCHANGE,
    TOKEN_TYPE_ACCESS,
    TOKEN_TYPE_JWT,
    ActorClaim,
    AuditEvent,
    DelegationMetadata,
    IntrospectionResponse,
    TokenExchangeRequest,
)
from workspace_agent_auth.policy import IntrospectionCache, ResourceMetadata, ResourcePolicyEngine

DETERMINISTIC = settings(derandomize=True, database=None, max_examples=60, deadline=None)

SCOPE_UNIVERSE = (
    "docs:document:retrieve",
    "docs:document:list",
    "docs:document:update",
    "docs:document:create",
    "docs:document:delete",
    "docs:workspace:admin",
)

RESOURCE_UNIVERSE = ("doc-1", "doc-2", "doc-3", "doc-4", "doc-5")

_JSON_SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-MAX_SAFE_IEEE754_INT, max_value=MAX_SAFE_IEEE754_INT),
    # Restrict round-trip JSON floats to the JS/Python safe integer envelope; full-range
    # IEEE 754 binary64 serialization is tested separately in test_prop_jcs_ieee754_float_roundtrip.
    st.floats(
        min_value=-float(MAX_SAFE_IEEE754_INT),
        max_value=float(MAX_SAFE_IEEE754_INT),
        allow_nan=False,
        allow_infinity=False,
        width=64,
    ),
    st.text(
        alphabet=st.characters(codec="utf-8"),
        max_size=24,
    ),
)

JSON_VALUES: st.SearchStrategy[Any] = st.recursive(
    _JSON_SCALARS,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(
            st.text(alphabet=st.characters(codec="utf-8"), max_size=12),
            children,
            max_size=4,
        ),
    ),
    max_leaves=16,
)


@DETERMINISTIC
@given(value=JSON_VALUES)
def test_prop_jcs_idempotent_and_valid_json(value: Any) -> None:
    encoded = canonicalize(value)
    decoded = loads_strict(encoded)
    assert canonicalize(decoded) == encoded


@DETERMINISTIC
@given(
    pairs=st.lists(
        st.tuples(
            st.text(alphabet=st.characters(codec="utf-8"), min_size=1, max_size=10),
            _JSON_SCALARS,
        ),
        min_size=1,
        max_size=8,
        unique_by=lambda kv: kv[0],
    )
)
def test_prop_jcs_key_order_invariant(pairs: list[tuple[str, Any]]) -> None:
    forward = dict(pairs)
    reversed_obj = dict(reversed(pairs))
    assert canonicalize(forward) == canonicalize(reversed_obj)


@DETERMINISTIC
@given(value=st.floats(allow_nan=False, allow_infinity=False, width=64))
def test_prop_jcs_ieee754_float_roundtrip(value: float) -> None:
    encoded = canonicalize(value)
    decoded = json.loads(encoded.decode("utf-8"))
    if value == 0.0:
        assert encoded == b"0"
        assert decoded == 0
    else:
        assert math.isclose(float(decoded), value, rel_tol=0.0, abs_tol=0.0)


@DETERMINISTIC
@given(
    bad_float=st.sampled_from([float("nan"), float("inf"), float("-inf")]),
)
def test_prop_jcs_rejects_non_finite_floats(bad_float: float) -> None:
    with pytest.raises(JcsError):
        canonicalize({"x": bad_float})


@DETERMINISTIC
@example(
    human_scopes=frozenset({"docs:document:retrieve"}),
    rule_scopes=frozenset({"docs:document:retrieve"}),
    req_d1_scopes=frozenset({"docs:document:retrieve"}),
    req_d2_scopes=frozenset({"docs:document:retrieve"}),
    consent_res=frozenset({"doc-1", "doc-2"}),
    req_d1_res=frozenset({"doc-1"}),
    req_d2_res=frozenset({"doc-2"}),
    req_ttl=60,
    sub_ttl=300,
    consent_ttl=300,
)
@given(
    human_scopes=st.frozensets(st.sampled_from(SCOPE_UNIVERSE), min_size=1),
    rule_scopes=st.frozensets(st.sampled_from(SCOPE_UNIVERSE), min_size=1),
    req_d1_scopes=st.frozensets(st.sampled_from(SCOPE_UNIVERSE), min_size=1),
    req_d2_scopes=st.frozensets(st.sampled_from(SCOPE_UNIVERSE), min_size=1),
    consent_res=st.frozensets(st.sampled_from(RESOURCE_UNIVERSE), min_size=0),
    req_d1_res=st.frozensets(st.sampled_from(RESOURCE_UNIVERSE), min_size=0),
    req_d2_res=st.frozensets(st.sampled_from(RESOURCE_UNIVERSE), min_size=0),
    req_ttl=st.integers(min_value=1, max_value=300),
    sub_ttl=st.integers(min_value=1, max_value=600),
    consent_ttl=st.integers(min_value=1, max_value=600),
)
def test_prop_attenuation_monotonic_d1_and_d2(
    human_scopes: frozenset[str],
    rule_scopes: frozenset[str],
    req_d1_scopes: frozenset[str],
    req_d2_scopes: frozenset[str],
    consent_res: frozenset[str],
    req_d1_res: frozenset[str],
    req_d2_res: frozenset[str],
    req_ttl: int,
    sub_ttl: int,
    consent_ttl: int,
) -> None:
    now = 1_700_000_000
    actor_key = Ed25519PrivateKey.generate()
    verifier = ActorJwtVerifier(
        expected_audience="https://menshen.test/oauth/token",
        trusted_keys={("https://agents.test", "k1"): actor_key.public_key()},
        clock=lambda: now,
    )
    rule = ExchangePolicyRule(
        source_service="mcp-gateway",
        target_audience="docs.test",
        allowed_scopes=rule_scopes,
        max_ttl_seconds=300,
    )
    engine = AttenuationEngine(
        rules=[rule],
        subject_resolution=SubjectResolutionConfig(),
        actor_verifier=verifier,
        token_pepper=b"0123456789abcdef0123456789abcdef",
        clock=lambda: now,
    )

    def make_actor_jwt(jti: str, sub: str) -> str:
        return sign_eddsa_jwt(
            header_kid="k1",
            claims={
                "iss": "https://agents.test",
                "sub": sub,
                "aud": "https://menshen.test/oauth/token",
                "exp": now + 240,
                "jti": jti,
            },
            private_key=actor_key,
        )

    subject = VerifiedSubject(
        iss="https://idp.test",
        sub="alice@coop.test",
        exp=now + sub_ttl,
        consent_exp=now + consent_ttl,
        token_hash="a" * 64,
        signed_workspace_scopes=human_scopes,
        consent_resource_ids=tuple(sorted(consent_res)),
    )
    req_d1 = TokenExchangeRequest(
        grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
        subject_token="sub_tok",
        subject_token_type=TOKEN_TYPE_ACCESS,
        actor_token=make_actor_jwt("jti-d1", "agent-primary"),
        actor_token_type=TOKEN_TYPE_JWT,
        audience="docs.test",
        scope=" ".join(sorted(req_d1_scopes)),
        resource_ids=" ".join(sorted(req_d1_res)) if req_d1_res else None,
        requested_ttl=req_ttl,
    )

    d1_should_succeed = (
        req_d1_scopes.issubset(human_scopes & rule_scopes)
        and bool(req_d1_res)
        and (not consent_res or req_d1_res.issubset(consent_res))
    )

    if not d1_should_succeed:
        with pytest.raises(AttenuationError):
            engine.exchange(source_service="mcp-gateway", request=req_d1, subject=subject)
        return

    minted_d1 = engine.exchange(source_service="mcp-gateway", request=req_d1, subject=subject)
    assert set(minted_d1.scopes) == req_d1_scopes
    assert set(minted_d1.scopes).issubset(human_scopes & rule_scopes)
    assert set(minted_d1.delegation.resource_ids) == req_d1_res
    assert minted_d1.delegation.delegation_depth == 1
    assert minted_d1.delegation.confidential_access == "denied"
    assert minted_d1.exp <= min(now + req_ttl, subject.exp, subject.consent_exp, now + 240)

    parent_subject = VerifiedSubject(
        iss="https://idp.test",
        sub=minted_d1.sub,
        exp=minted_d1.exp,
        consent_exp=subject.consent_exp,
        token_hash=minted_d1.token_hash,
        parent_delegation_depth=minted_d1.delegation.delegation_depth,
        parent_act=minted_d1.act,
        parent_resource_ids=minted_d1.delegation.resource_ids,
        parent_audience=minted_d1.aud,
        parent_granted_scopes=frozenset(minted_d1.scopes),
    )
    req_d2 = TokenExchangeRequest(
        grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
        subject_token="d1_tok",
        subject_token_type=TOKEN_TYPE_ACCESS,
        actor_token=make_actor_jwt("jti-d2", "agent-sub"),
        actor_token_type=TOKEN_TYPE_JWT,
        audience="docs.test",
        scope=" ".join(sorted(req_d2_scopes)),
        resource_ids=" ".join(sorted(req_d2_res)) if req_d2_res else None,
        requested_ttl=req_ttl,
    )
    d2_should_succeed = (
        req_d2_scopes.issubset(frozenset(minted_d1.scopes) & rule_scopes)
        and bool(req_d2_res)
        and req_d2_res.issubset(set(minted_d1.delegation.resource_ids))
    )
    if not d2_should_succeed:
        with pytest.raises(AttenuationError):
            engine.exchange(source_service="mcp-gateway", request=req_d2, subject=parent_subject)
        return

    minted_d2 = engine.exchange(
        source_service="mcp-gateway", request=req_d2, subject=parent_subject
    )
    assert set(minted_d2.scopes).issubset(set(minted_d1.scopes))
    assert set(minted_d2.delegation.resource_ids).issubset(set(minted_d1.delegation.resource_ids))
    assert minted_d2.exp <= minted_d1.exp
    assert minted_d2.delegation.delegation_depth == 2


@DETERMINISTIC
@example(
    active=True,
    delegated_ids=frozenset({"doc-1"}),
    target_id="doc-1",
    exists=True,
    confidential=True,
    encryption_tier="standard",
    sub_in_acl=True,
    has_scope=True,
)
@example(
    active=True,
    delegated_ids=frozenset({"doc-1"}),
    target_id="doc-1",
    exists=True,
    confidential=False,
    encryption_tier="e2ee",
    sub_in_acl=True,
    has_scope=True,
)
@given(
    active=st.booleans(),
    delegated_ids=st.frozensets(st.sampled_from(RESOURCE_UNIVERSE), max_size=3),
    target_id=st.sampled_from(RESOURCE_UNIVERSE),
    exists=st.booleans(),
    confidential=st.booleans(),
    encryption_tier=st.sampled_from(["standard", "e2ee"]),
    sub_in_acl=st.booleans(),
    has_scope=st.booleans(),
)
def test_prop_resource_policy_fail_closed_and_non_oracle(
    active: bool,
    delegated_ids: frozenset[str],
    target_id: str,
    exists: bool,
    confidential: bool,
    encryption_tier: str,
    sub_in_acl: bool,
    has_scope: bool,
) -> None:
    now = 1_700_000_000
    engine = ResourcePolicyEngine(self_audience="docs.test", wall_clock=lambda: now)
    introspection = IntrospectionResponse(
        active=active,
        sub="alice",
        aud="docs.test",
        scope="docs:document:retrieve" if has_scope else "docs:document:list",
        exp=now + 60,
        act=ActorClaim(iss="https://agents.test", sub="agent-1"),
        wc_delegation=DelegationMetadata(
            version="0.1",
            delegation_depth=1,
            resource_ids=tuple(sorted(delegated_ids)),
            confidential_access="denied",
        ),
    )
    resource = (
        ResourceMetadata(
            resource_id=target_id,
            title="Doc",
            allowed_subjects=frozenset({"alice"}) if sub_in_acl else frozenset({"bob"}),
            confidential=confidential,
            encryption_tier=encryption_tier,
        )
        if exists
        else None
    )
    decision = engine.evaluate_instance(
        introspection,
        required_scope="docs:document:retrieve",
        resource_id=target_id,
        resource=resource,
    )

    expected_allow = (
        active
        and has_scope
        and bool(delegated_ids)
        and target_id in delegated_ids
        and exists
        and not confidential
        and encryption_tier != "e2ee"
        and sub_in_acl
    )
    assert decision.allowed is expected_allow
    if expected_allow:
        assert decision.http_status == 200
    elif not active:
        assert decision.http_status == 401
    elif not has_scope:
        assert decision.http_status == 403
        assert decision.external_error == "insufficient_scope"
    else:
        # Uniform non-oracle refusal across missing/out-of-scope/confidential/e2ee/ACL denials.
        assert decision.http_status == 403
        assert decision.external_error == "access_denied"


@DETERMINISTIC
@given(
    user_local=st.from_regex(r"[a-z]{3,10}", fullmatch=True),
    domain=st.from_regex(r"[a-z]{3,8}\.[a-z]{2,4}", fullmatch=True),
    n_events=st.integers(min_value=1, max_value=5),
)
def test_prop_audit_chain_hides_email_pii_and_detects_truncation(
    user_local: str,
    domain: str,
    n_events: int,
) -> None:
    email = f"{user_local}@{domain}"
    key = Ed25519PrivateKey.generate()
    sink = InMemoryAuditSink()
    signer = AuditChainSigner(
        audience="docs.test",
        kid="audit-k1",
        private_key=key,
        pseudonym_salt=b"0123456789abcdef0123456789abcdef",
        sink=sink,
    )
    registry = TrustedKeyRegistry({("docs.test", "audit-k1"): key.public_key()})

    for idx in range(n_events):
        ev = signer.record(
            decision="allow" if idx % 2 == 0 else "deny",
            reason="ok",
            method="GET",
            resource_id_or_path=f"doc-{idx}",
            required_scope="docs:document:retrieve",
            subject=email,
            act=ActorClaim(iss="https://agents.test", sub=email),
        )
        serialized = ev.model_dump_json(by_alias=True, exclude_none=True)
        assert email not in serialized

    head = signer.head_checkpoint()
    events = sink.list_events()
    assert verify_audit_chain(events, registry, expected_head=head) == n_events

    # Tail truncation MUST always be detected against authenticated head checkpoint.
    with pytest.raises(AuditVerificationError):
        verify_audit_chain(events[:-1], registry, expected_head=head)


@DETERMINISTIC
@given(
    invalidations_in_flight=st.integers(min_value=0, max_value=5),
    elapsed_mono=st.floats(min_value=0.0, max_value=10.0, allow_nan=False, allow_infinity=False),
    remaining_wall=st.integers(min_value=-5, max_value=20),
    active=st.booleans(),
)
def test_prop_introspection_cache_epoch_and_ttl_safety(
    invalidations_in_flight: int,
    elapsed_mono: float,
    remaining_wall: int,
    active: bool,
) -> None:
    mono_time = 100.0
    wall_time = 1_700_000_000
    cache = IntrospectionCache(
        max_ttl_seconds=5.0,
        mono_clock=lambda: mono_time,
        wall_clock=lambda: wall_time,
    )
    cached, started_mono, observed_epoch = cache.begin_lookup("k")
    assert cached is None

    for _ in range(invalidations_in_flight):
        cache.invalidate_all()
    mono_time += elapsed_mono

    resp = IntrospectionResponse(active=active, exp=wall_time + remaining_wall)
    stored = cache.store_if_fresh(
        "k", resp, started_mono=started_mono, observed_epoch=observed_epoch
    )
    should_store = (
        invalidations_in_flight == 0
        and active
        and remaining_wall > 0
        and elapsed_mono < min(5.0, float(remaining_wall))
    )
    assert stored is should_store


@DETERMINISTIC
@given(
    crit_names=st.lists(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz_-", min_size=1, max_size=10),
        min_size=1,
        max_size=4,
        unique=True,
    )
)
def test_prop_actor_jwt_rejects_crit_header(crit_names: list[str]) -> None:
    now = 1_700_000_000
    actor_key = Ed25519PrivateKey.generate()
    verifier = ActorJwtVerifier(
        expected_audience="https://menshen.test/oauth/token",
        trusted_keys={("https://agents.test", "k1"): actor_key.public_key()},
        clock=lambda: now,
    )
    header: dict[str, Any] = {"alg": "EdDSA", "typ": "JWT", "kid": "k1", "crit": crit_names}
    for name in crit_names:
        header[name] = True
    claims = {
        "iss": "https://agents.test",
        "sub": "agent-1",
        "aud": "https://menshen.test/oauth/token",
        "exp": now + 60,
        "jti": "jti-crit-1",
    }
    head_b64 = (
        base64.urlsafe_b64encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    body_b64 = (
        base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    sig_b64 = (
        base64.urlsafe_b64encode(actor_key.sign(f"{head_b64}.{body_b64}".encode("ascii")))
        .rstrip(b"=")
        .decode("ascii")
    )
    with pytest.raises(AttenuationError, match="crit"):
        verifier.verify(f"{head_b64}.{body_b64}.{sig_b64}")


@DETERMINISTIC
@given(
    forged_prev=st.from_regex(r"[1-9a-f][0-9a-f]{63}", fullmatch=True),
)
def test_prop_audit_chain_rejects_signed_broken_prev_hash(forged_prev: str) -> None:
    key = Ed25519PrivateKey.generate()
    registry = TrustedKeyRegistry({("docs.test", "audit-k1"): key.public_key()})
    unsigned: dict[str, Any] = {
        "schema": "wc.agent.audit.v0.1",
        "seq": 1,
        "prev_hash_sha256": forged_prev,
        "event_id": "evt_forged_prev_1",
        "occurred_at": "2026-12-13T21:00:00Z",
        "decision": "allow",
        "reason": "ok",
        "audience": "docs.test",
        "method": "GET",
        "resource_ref": "res_0000000000000000",
        "required_scope": "docs:document:retrieve",
        "kid": "audit-k1",
    }
    sig = key.sign(_event_payload_for_signing(unsigned))
    unsigned["sig_ed25519"] = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    forged_event = AuditEvent.model_validate(unsigned)
    with pytest.raises(AuditVerificationError, match="Broken hash chain"):
        verify_audit_chain([forged_event], registry)
