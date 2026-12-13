"""Deterministic tests for monotonic introspection cache races and confidential filtering."""

from __future__ import annotations

from workspace_agent_auth.models import ActorClaim, DelegationMetadata, IntrospectionResponse
from workspace_agent_auth.policy import IntrospectionCache, ResourceMetadata, ResourcePolicyEngine


def _active_introspection(now: int, *, resource_ids: tuple[str, ...] = ()) -> IntrospectionResponse:
    return IntrospectionResponse(
        active=True,
        sub="alice",
        aud="lasuite-docs",
        scope="docs:document:list docs:document:retrieve",
        exp=now + 60,
        iat=now,
        nbf=now,
        jti="jti-1",
        client_id="mcp-host",
        act=ActorClaim(iss="https://agents.local", sub="agent:minutes"),
        wc_delegation=DelegationMetadata(
            version="0.1",
            delegation_depth=1,
            resource_ids=resource_ids,
            confidential_access="denied",
        ),
    )


def test_inflight_introspection_cannot_repopulate_cache_after_invalidation() -> None:
    mono = [100.0]
    wall = [1_800_000_000]
    cache = IntrospectionCache(
        max_ttl_seconds=5.0,
        mono_clock=lambda: mono[0],
        wall_clock=lambda: wall[0],
    )

    # Request A starts lookup before revocation (epoch 0)
    cached, started_a, epoch_a = cache.begin_lookup("tok-key")
    assert cached is None
    assert epoch_a == 0

    # Revocation invalidates cache while Request A is in flight (epoch advances to 1)
    new_epoch = cache.invalidate_all()
    assert new_epoch == 1

    # Request A's stale positive introspection returns and attempts to populate cache
    stored = cache.store_if_fresh(
        "tok-key",
        _active_introspection(wall[0]),
        started_mono=started_a,
        observed_epoch=epoch_a,
    )
    assert stored is False

    # Next lookup MUST see cache miss (never resurrected stale positive entry)
    cached_after, _, _ = cache.begin_lookup("tok-key")
    assert cached_after is None


def test_cache_ttl_anchored_to_request_start_and_expires_monotonically() -> None:
    mono = [10.0]
    wall = [1_800_000_000]
    cache = IntrospectionCache(
        max_ttl_seconds=3.0,
        mono_clock=lambda: mono[0],
        wall_clock=lambda: wall[0],
    )

    _, started, epoch = cache.begin_lookup("tok-key")
    # Simulate 2.0s network roundtrip before response arrives
    mono[0] = 12.0
    assert cache.store_if_fresh(
        "tok-key",
        _active_introspection(wall[0]),
        started_mono=started,
        observed_epoch=epoch,
    )
    # At t=12.5 (< 10.0 + 3.0), still valid
    mono[0] = 12.5
    hit, _, _ = cache.begin_lookup("tok-key")
    assert hit is not None
    # At t=13.0 (== 10.0 + 3.0), expired — even though it was stored only 1.0s ago!
    mono[0] = 13.0
    miss, _, _ = cache.begin_lookup("tok-key")
    assert miss is None


def test_collection_filter_hides_confidential_e2ee_and_out_of_scope_documents() -> None:
    now = 1_800_000_000
    engine = ResourcePolicyEngine(self_audience="lasuite-docs", wall_clock=lambda: now)
    intro = _active_introspection(
        now, resource_ids=("doc-pub", "doc-conf", "doc-e2ee", "doc-unknown-tier", "doc-bob")
    )
    docs = [
        ResourceMetadata("doc-pub", "Public Minutes", frozenset({"alice"})),
        ResourceMetadata(
            "doc-conf", "CANARY-SECRET-TITLE", frozenset({"alice"}), confidential=True
        ),
        ResourceMetadata(
            "doc-e2ee", "CANARY-E2EE-TITLE", frozenset({"alice"}), encryption_tier="e2ee"
        ),
        ResourceMetadata(
            "doc-unknown-tier",
            "CANARY-TIER",
            frozenset({"alice"}),
            encryption_tier="E2EE",
        ),
        ResourceMetadata("doc-other", "Other Doc", frozenset({"alice"})),
        ResourceMetadata("doc-bob", "Bob Only", frozenset({"bob"})),
    ]
    visible = engine.filter_collection(intro, docs)
    assert [d.resource_id for d in visible] == ["doc-pub"]

    # Direct RS enforcement of wrong audience and expired token (not relying on Menshen filtering)
    wrong_aud = intro.model_copy(update={"aud": "other-service"})
    dec_aud = engine.validate_token_context(wrong_aud, required_scope="docs:document:list")
    assert not dec_aud.allowed and dec_aud.audit_reason == "invalid_audience"
    assert engine.filter_collection(wrong_aud, docs) == []

    expired = intro.model_copy(update={"exp": now - 1})
    dec_exp = engine.validate_token_context(expired, required_scope="docs:document:list")
    assert not dec_exp.allowed and dec_exp.audit_reason == "token_expired_or_not_yet_valid"
    assert engine.filter_collection(expired, docs) == []
