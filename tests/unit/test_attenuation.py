"""Unit tests for RFC 8693 attenuation, S_human resolution, signed actor JWTs, and depth-2."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from workspace_agent_auth.attenuation import (
    ActorJwtVerifier,
    AttenuationEngine,
    AttenuationError,
    ExchangePolicyRule,
    SubjectResolutionConfig,
    VerifiedSubject,
    sign_eddsa_jwt,
    token_lookup_key,
)
from workspace_agent_auth.models import (
    GRANT_TYPE_TOKEN_EXCHANGE,
    TOKEN_TYPE_ACCESS,
    TOKEN_TYPE_JWT,
    MayActClaim,
    TokenExchangeRequest,
)


def _setup() -> tuple[AttenuationEngine, Ed25519PrivateKey, int]:
    now = 1_800_000_000
    actor_key = Ed25519PrivateKey.generate()
    verifier = ActorJwtVerifier(
        expected_audience="https://menshen.local",
        trusted_keys={("https://agents.local", "agent-k1"): actor_key.public_key()},
        clock=lambda: now,
    )
    engine = AttenuationEngine(
        rules=[
            ExchangePolicyRule(
                source_service="mcp-host",
                target_audience="lasuite-docs",
                allowed_scopes=frozenset(
                    {"docs:document:list", "docs:document:retrieve", "docs:document:update"}
                ),
                max_ttl_seconds=300,
            ),
            ExchangePolicyRule(
                source_service="sub-orchestrator",
                target_audience="lasuite-docs",
                allowed_scopes=frozenset({"docs:document:retrieve"}),
                max_ttl_seconds=120,
            ),
        ],
        subject_resolution=SubjectResolutionConfig(
            role_scope_map={
                ("https://idp.local", "workspace_editor"): frozenset(
                    {"docs:document:list", "docs:document:retrieve", "docs:document:update"}
                )
            },
            trust_signed_workspace_scopes_claim=True,
        ),
        actor_verifier=verifier,
        token_pepper=b"0123456789abcdef0123456789abcdef",
        clock=lambda: now,
    )
    return engine, actor_key, now


def _actor_jwt(
    key: Ed25519PrivateKey, now: int, sub: str = "agent:minutes", jti: str = "a1"
) -> str:
    return sign_eddsa_jwt(
        header_kid="agent-k1",
        claims={
            "iss": "https://agents.local",
            "sub": sub,
            "aud": "https://menshen.local",
            "exp": now + 240,
            "nbf": now,
            "jti": jti,
        },
        private_key=key,
    )


def test_attenuation_resolves_s_human_from_policy_table_and_caps_exp() -> None:
    engine, key, now = _setup()
    # Human token expires in 90s — agent exp MUST NOT exceed 90s even when TTL=300 requested
    subject = VerifiedSubject(
        iss="https://idp.local",
        sub="alice",
        exp=now + 90,
        consent_exp=now + 600,
        token_hash=token_lookup_key(b"0123456789abcdef", "human-tok"),
        oidc_scopes_or_roles=frozenset({"openid", "profile", "workspace_editor"}),
    )
    req = TokenExchangeRequest(
        grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
        subject_token="human-tok",
        subject_token_type=TOKEN_TYPE_ACCESS,
        actor_token=_actor_jwt(key, now),
        actor_token_type=TOKEN_TYPE_JWT,
        audience="lasuite-docs",
        scope="docs:document:retrieve",
        resource_ids="doc-1",
        requested_ttl=300,
    )
    minted = engine.exchange(source_service="mcp-host", request=req, subject=subject)
    assert minted.exp == now + 90
    assert minted.expires_in == 90
    assert minted.scopes == ("docs:document:retrieve",)
    assert minted.delegation.resource_ids == ("doc-1",)
    assert minted.delegation.delegation_depth == 1
    assert minted.act.to_ordered_chain() == ["https://agents.local#agent:minutes"]


def test_attenuation_rejects_scope_escalation_ttl_overflow_and_unverified_actor() -> None:
    engine, key, now = _setup()
    subject = VerifiedSubject(
        iss="https://idp.local",
        sub="alice",
        exp=now + 600,
        consent_exp=now + 600,
        token_hash="parent-hash",
        oidc_scopes_or_roles=frozenset({"workspace_editor"}),
        may_act=MayActClaim(iss="https://agents.local", sub="agent:minutes"),
    )

    # 1. Scope escalation (delete not allowed) — includes resource_ids so scope guard runs
    with pytest.raises(AttenuationError, match="exceeds human entitlements") as exc1:
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="human-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=_actor_jwt(key, now, jti="j1"),
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:delete",
                resource_ids="doc-1",
            ),
            subject=subject,
        )
    assert exc1.value.error == "invalid_scope"

    # 2. Requested TTL > T_max (300) — includes valid resource_ids so TTL guard actually runs
    with pytest.raises(AttenuationError, match="requested_ttl") as exc2:
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="human-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=_actor_jwt(key, now, jti="j2"),
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
                requested_ttl=301,
            ),
            subject=subject,
        )
    assert exc2.value.error == "invalid_request"

    # 3. Unverified opaque string actor_token rejected
    with pytest.raises(AttenuationError, match="JWT") as exc3:
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="human-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token="agent:minutes",
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
            ),
            subject=subject,
        )
    assert exc3.value.error == "invalid_request"

    # 4. may_act mismatch rejected
    with pytest.raises(AttenuationError, match="may_act") as exc4:
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="human-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=_actor_jwt(key, now, sub="agent:rogue", jti="j3"),
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
            ),
            subject=subject,
        )
    assert exc4.value.error == "invalid_request"

    # 4b. Ed25519 signature forgery (wrong key for trusted kid), wrong aud, expired exp
    rogue_key = Ed25519PrivateKey.generate()
    with pytest.raises(AttenuationError, match="signature"):
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="human-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=_actor_jwt(rogue_key, now, jti="j-forged-sig"),
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
            ),
            subject=subject,
        )

    wrong_aud_jwt = sign_eddsa_jwt(
        header_kid="agent-k1",
        claims={
            "iss": "https://agents.local",
            "sub": "agent:minutes",
            "aud": "https://wrong-audience.test",
            "exp": now + 60,
            "jti": "j-wrong-aud",
        },
        private_key=key,
    )
    with pytest.raises(AttenuationError, match="audience"):
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="human-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=wrong_aud_jwt,
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
            ),
            subject=subject,
        )

    expired_actor_jwt = sign_eddsa_jwt(
        header_kid="agent-k1",
        claims={
            "iss": "https://agents.local",
            "sub": "agent:minutes",
            "aud": "https://menshen.local",
            "exp": now - 10,
            "jti": "j-expired-actor",
        },
        private_key=key,
    )
    with pytest.raises(AttenuationError, match="expired"):
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="human-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=expired_actor_jwt,
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
            ),
            subject=subject,
        )

    # 4c. Depth-2 missing parent_audience/parent_resource_ids & audience pivot fail closed
    incomplete_d1_no_aud = VerifiedSubject(
        iss="https://proconnect.local.test",
        sub="alice",
        exp=now + 600,
        consent_exp=now + 600,
        token_hash="h-d1-no-aud",
        parent_delegation_depth=1,
        parent_audience=None,
        parent_resource_ids=("doc-1",),
        parent_granted_scopes=frozenset({"docs:document:retrieve"}),
        may_act=MayActClaim(iss="https://agents.local", sub="agent:minutes"),
    )
    with pytest.raises(AttenuationError, match="parent_audience"):
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="d1-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=_actor_jwt(key, now, jti="j-d2-no-aud"),
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
            ),
            subject=incomplete_d1_no_aud,
        )

    incomplete_d1_no_res = VerifiedSubject(
        iss="https://proconnect.local.test",
        sub="alice",
        exp=now + 600,
        consent_exp=now + 600,
        token_hash="h-d1-no-res",
        parent_delegation_depth=1,
        parent_audience="lasuite-docs",
        parent_resource_ids=(),
        parent_granted_scopes=frozenset({"docs:document:retrieve"}),
        may_act=MayActClaim(iss="https://agents.local", sub="agent:minutes"),
    )
    with pytest.raises(AttenuationError, match="parent_resource_ids"):
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="d1-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=_actor_jwt(key, now, jti="j-d2-no-res"),
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
            ),
            subject=incomplete_d1_no_res,
        )

    pivot_d1 = VerifiedSubject(
        iss="https://proconnect.local.test",
        sub="alice",
        exp=now + 600,
        consent_exp=now + 600,
        token_hash="h-d1-pivot",
        parent_delegation_depth=1,
        parent_audience="lasuite-drive",
        parent_resource_ids=("doc-1",),
        parent_granted_scopes=frozenset({"docs:document:retrieve"}),
        may_act=MayActClaim(iss="https://agents.local", sub="agent:minutes"),
    )
    with pytest.raises(AttenuationError, match="pivot") as exc_piv:
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="d1-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=_actor_jwt(key, now, jti="j-d2-pivot"),
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
            ),
            subject=pivot_d1,
        )
    assert exc_piv.value.error == "invalid_target"

    # 5. Replayed actor_token jti rejected
    reused = _actor_jwt(key, now, jti="j-replay")
    engine.exchange(
        source_service="mcp-host",
        request=TokenExchangeRequest(
            grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
            subject_token="human-tok",
            subject_token_type=TOKEN_TYPE_ACCESS,
            actor_token=reused,
            actor_token_type=TOKEN_TYPE_JWT,
            audience="lasuite-docs",
            scope="docs:document:retrieve",
            resource_ids="doc-1",
        ),
        subject=subject,
    )
    with pytest.raises(AttenuationError, match="Replayed"):
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="human-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=reused,
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
            ),
            subject=subject,
        )


def test_jti_replay_store_full_fails_closed_with_503() -> None:
    now = 1_800_000_000
    key = Ed25519PrivateKey.generate()
    verifier = ActorJwtVerifier(
        expected_audience="https://menshen.local",
        trusted_keys={("https://agents.local", "agent-k1"): key.public_key()},
        clock=lambda: now,
        max_replay_entries=1,
    )
    verifier.verify(_actor_jwt(key, now, jti="j-fill-1"))
    with pytest.raises(AttenuationError) as exc:
        verifier.verify(_actor_jwt(key, now, jti="j-fill-2"))
    assert exc.value.status_code == 503
    assert exc.value.error == "temporarily_unavailable"


def test_consent_resource_ids_enforced_against_empty_wildcard_request() -> None:
    engine, key, now = _setup()
    subject = VerifiedSubject(
        iss="https://idp.local",
        sub="alice",
        exp=now + 600,
        consent_exp=now + 600,
        token_hash="human-hash",
        signed_workspace_scopes=frozenset({"docs:document:retrieve"}),
        consent_resource_ids=("doc-1",),
    )
    with pytest.raises(AttenuationError, match="consent"):
        engine.exchange(
            source_service="mcp-host",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token="human-tok",
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=_actor_jwt(key, now, jti="c-wild"),
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids=None,
            ),
            subject=subject,
        )


def test_recursive_depth_2_allowed_and_depth_3_rejected() -> None:
    engine, key, now = _setup()
    human = VerifiedSubject(
        iss="https://idp.local",
        sub="alice",
        exp=now + 600,
        consent_exp=now + 600,
        token_hash="human-hash",
        signed_workspace_scopes=frozenset({"docs:document:retrieve", "docs:document:update"}),
    )
    depth1 = engine.exchange(
        source_service="mcp-host",
        request=TokenExchangeRequest(
            grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
            subject_token="human-tok",
            subject_token_type=TOKEN_TYPE_ACCESS,
            actor_token=_actor_jwt(key, now, sub="agent:orchestrator", jti="d1"),
            actor_token_type=TOKEN_TYPE_JWT,
            audience="lasuite-docs",
            scope="docs:document:retrieve docs:document:update",
            resource_ids="doc-1 doc-2",
            requested_ttl=200,
        ),
        subject=human,
    )

    parent_subj = VerifiedSubject(
        iss="https://menshen.local",
        sub=depth1.sub,
        exp=depth1.exp,
        consent_exp=now + 600,
        token_hash=depth1.token_hash,
        parent_delegation_depth=depth1.delegation.delegation_depth,
        parent_act=depth1.act,
        parent_resource_ids=depth1.delegation.resource_ids,
        parent_audience=depth1.aud,
        parent_granted_scopes=frozenset(depth1.scopes),
    )

    # Depth 2 succeeds only on subset of parent resource_ids and scopes
    depth2 = engine.exchange(
        source_service="sub-orchestrator",
        request=TokenExchangeRequest(
            grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
            subject_token=depth1.access_token,
            subject_token_type=TOKEN_TYPE_ACCESS,
            actor_token=_actor_jwt(key, now, sub="agent:summarizer", jti="d2"),
            actor_token_type=TOKEN_TYPE_JWT,
            audience="lasuite-docs",
            scope="docs:document:retrieve",
            resource_ids="doc-1",
            requested_ttl=100,
        ),
        subject=parent_subj,
    )
    assert depth2.delegation.delegation_depth == 2
    assert depth2.parent_token_hash == depth1.token_hash
    assert depth2.act.to_ordered_chain() == [
        "https://agents.local#agent:summarizer",
        "https://agents.local#agent:orchestrator",
    ]

    # Depth 3 MUST fail closed
    depth2_subj = VerifiedSubject(
        iss="https://menshen.local",
        sub=depth2.sub,
        exp=depth2.exp,
        consent_exp=now + 600,
        token_hash=depth2.token_hash,
        parent_delegation_depth=depth2.delegation.delegation_depth,
        parent_act=depth2.act,
        parent_resource_ids=depth2.delegation.resource_ids,
        parent_audience=depth2.aud,
        parent_granted_scopes=frozenset(depth2.scopes),
    )
    with pytest.raises(AttenuationError, match="depth"):
        engine.exchange(
            source_service="sub-orchestrator",
            request=TokenExchangeRequest(
                grant_type=GRANT_TYPE_TOKEN_EXCHANGE,
                subject_token=depth2.access_token,
                subject_token_type=TOKEN_TYPE_ACCESS,
                actor_token=_actor_jwt(key, now, sub="agent:leaf", jti="d3"),
                actor_token_type=TOKEN_TYPE_JWT,
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids="doc-1",
            ),
            subject=depth2_subj,
        )
