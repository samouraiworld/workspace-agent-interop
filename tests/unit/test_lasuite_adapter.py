"""Unit and live-loopback tests for the La Suite Docs (suitenumerique/docs) adapter."""

from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from examples.lasuite_docs_live.run_live_check import run_loopback_check
from workspace_agent_auth.audit import (
    AuditChainSigner,
    AuditSinkUnavailableError,
    InMemoryAuditSink,
    TrustedKeyRegistry,
    verify_audit_chain,
)
from workspace_agent_auth.lasuite_adapter import (
    LaSuiteDelegatedAgentPermission,
    LaSuiteDocsLiveClient,
    validate_document_id,
    validate_service_base_url,
)
from workspace_agent_auth.models import ActorClaim, DelegationMetadata, IntrospectionResponse
from workspace_agent_auth.policy import ResourceMetadata, ResourcePolicyEngine


@dataclass
class _FakeDoc:
    id: str
    title: str
    allowed_subjects: frozenset[str]
    confidential: bool = False
    encryption_tier: str = "standard"


def _make_introspection(
    *,
    now: int,
    scope: str = "docs:document:list docs:document:retrieve",
    resource_ids: tuple[str, ...] = ("doc-pub-1",),
    active: bool = True,
) -> IntrospectionResponse:
    return IntrospectionResponse(
        active=active,
        sub="alice@coop.test",
        aud="docs.local.test",
        scope=scope,
        exp=now + 120,
        jti="jti-test-1",
        act=ActorClaim(iss="https://agents.test", sub="agent:assistant"),
        wc_delegation=DelegationMetadata(
            version="0.1",
            delegation_depth=1,
            resource_ids=resource_ids,
            confidential_access="denied",
        ),
    )


def test_service_base_url_enforces_https_outside_loopback_and_rejects_embedded_creds() -> None:
    assert validate_service_base_url("https://docs.example.org/") == "https://docs.example.org"
    assert (
        validate_service_base_url("http://127.0.0.1:8071/", allow_insecure_loopback=True)
        == "http://127.0.0.1:8071"
    )
    assert (
        validate_service_base_url("http://LOCALHOST:8071", allow_insecure_loopback=True)
        == "http://LOCALHOST:8071"
    )

    with pytest.raises(ValueError, match="Plaintext http://"):
        validate_service_base_url("http://docs.example.org")
    with pytest.raises(ValueError, match="Plaintext http://"):
        validate_service_base_url("http://127.0.0.1:8071")
    with pytest.raises(ValueError, match="Plaintext http://"):
        validate_service_base_url("http://localhost.:8071", allow_insecure_loopback=True)
    with pytest.raises(ValueError, match="credentials"):
        validate_service_base_url("https://user:pass@docs.example.org")
    with pytest.raises(ValueError, match="query or fragment"):
        validate_service_base_url("https://docs.example.org?a=1")
    with pytest.raises(ValueError, match="query or fragment"):
        validate_service_base_url("https://docs.example.org#frag")


def test_validate_document_id_rejects_traversal_and_query_smuggling() -> None:
    assert validate_document_id("doc-123_ABC") == "doc-123_ABC"
    for bad in ("../admin", "doc/123", "doc?admin=1", "doc#frag", "doc-123\n", "", "a" * 129):
        with pytest.raises(ValueError, match="Invalid La Suite document id"):
            validate_document_id(bad)


def test_drf_permission_enforces_resource_binding_confidential_refusal_and_fail_closed_audit() -> (
    None
):
    now = 1_700_000_000
    key = Ed25519PrivateKey.generate()
    sink = InMemoryAuditSink()
    signer = AuditChainSigner(
        audience="docs.local.test",
        kid="docs-k1",
        private_key=key,
        pseudonym_salt=b"0123456789abcdef0123456789abcdef",
        sink=sink,
    )
    registry = TrustedKeyRegistry({("docs.local.test", "docs-k1"): key.public_key()})
    perm_cls = LaSuiteDelegatedAgentPermission.as_drf_permission_class(
        policy_engine=ResourcePolicyEngine(self_audience="docs.local.test", wall_clock=lambda: now),
        audit_signer=signer,
    )
    perm = perm_cls()

    # Empty resource_ids fails closed on list AND create
    req_empty = SimpleNamespace(
        method="POST",
        user=SimpleNamespace(is_authenticated=True),
        wc_introspection=_make_introspection(
            now=now, scope="docs:document:list docs:document:create", resource_ids=()
        ),
    )
    assert perm.has_permission(req_empty, SimpleNamespace(action="list")) is False
    assert perm.has_permission(req_empty, SimpleNamespace(action="create")) is False

    # filter_authorized_resources hides confidential/E2EE/out-of-scope docs before serialization
    req = SimpleNamespace(
        method="GET",
        user=SimpleNamespace(is_authenticated=True),
        wc_introspection=_make_introspection(
            now=now,
            scope="docs:document:list docs:document:retrieve docs:document:create",
            resource_ids=("doc-pub-1", "doc-conf-1"),
        ),
    )
    filtered = perm.filter_authorized_resources(
        req,
        [
            _FakeDoc(
                id="doc-pub-1",
                title="Public",
                allowed_subjects=frozenset({"alice@coop.test"}),
            ),
            _FakeDoc(
                id="doc-conf-1",
                title="Secret",
                allowed_subjects=frozenset({"alice@coop.test"}),
                confidential=True,
            ),
            _FakeDoc(
                id="doc-unbound",
                title="Other",
                allowed_subjects=frozenset({"alice@coop.test"}),
            ),
        ],
    )
    assert [m.resource_id for m in filtered] == ["doc-pub-1"]

    # Delegated create is DENIED by default (fail-closed) and audited
    assert perm.has_permission(req, SimpleNamespace(action="create")) is False
    assert req.wc_auth_outcome.decision.audit_reason == "delegated_create_not_permitted"

    view = SimpleNamespace(action="retrieve")

    pub_doc = _FakeDoc(
        id="doc-pub-1", title="Public", allowed_subjects=frozenset({"alice@coop.test"})
    )
    assert perm.has_permission(req, view) is True
    assert perm.has_object_permission(req, view, pub_doc) is True
    assert (
        perm.has_object_permission(
            req,
            view,
            _FakeDoc(
                id="doc-conf-1",
                title="Secret",
                allowed_subjects=frozenset({"alice@coop.test"}),
                confidential=True,
            ),
        )
        is False
    )
    assert (
        perm.has_object_permission(
            req,
            view,
            ResourceMetadata(
                resource_id="doc-unbound-2",
                title="Unbound",
                allowed_subjects=frozenset({"alice@coop.test"}),
            ),
        )
        is False
    )

    # Unknown DRF action or missing introspection fails closed
    assert perm.has_permission(req, SimpleNamespace(action="unknown_custom_action")) is False
    assert perm.has_permission(SimpleNamespace(method="GET", user=None), view) is False

    # Audit chain verifies cleanly with zero raw email PII (every permission & object check audited)
    events = sink.list_events()
    assert (
        verify_audit_chain(
            events,
            registry,
            expected_head=signer.head_checkpoint(),
            expected_audience="docs.local.test",
        )
        == 9
    )
    for ev in events:
        assert "alice@coop.test" not in ev.model_dump_json(by_alias=True, exclude_none=True)

    # Audit sink outage fails closed on both create and object checks
    sink.fail_writes = True
    with pytest.raises(AuditSinkUnavailableError):
        perm.has_permission(req, SimpleNamespace(action="create"))
    with pytest.raises(AuditSinkUnavailableError):
        perm.has_object_permission(req, view, pub_doc)


def test_live_client_rejects_empty_resource_ids_authority_override_and_passes_loopback() -> None:
    # Plaintext loopback http:// MUST be refused by default unless explicitly opted in
    with pytest.raises(ValueError, match="Plaintext http:// refused"):
        LaSuiteDocsLiveClient(
            menshen_base_url="http://127.0.0.1:9999",
            docs_base_url="http://127.0.0.1:9998",
            client_id="cid",
            client_secret="csec",
        )

    with (
        LaSuiteDocsLiveClient(
            menshen_base_url="http://127.0.0.1:9999",
            docs_base_url="http://127.0.0.1:9998",
            client_id="cid",
            client_secret="super-secret-value",
            allow_insecure_loopback=True,
        ) as client,
    ):
        assert "super-secret-value" not in repr(client)
        with pytest.raises(ValueError, match="explicit resource_id"):
            client.exchange_token(
                subject_token="s",
                actor_token="a",
                audience="docs.local.test",
                scope="docs:document:retrieve",
                resource_ids=(),
            )
        with pytest.raises(ValueError, match="Invalid endpoint path"):
            client.exchange_token(
                subject_token="s",
                actor_token="a",
                audience="docs.local.test",
                scope="docs:document:retrieve",
                resource_ids=("doc-1",),
                token_endpoint_path="@evil.example/steal",
            )
        with pytest.raises(ValueError, match="Invalid endpoint path"):
            client.revoke_token("tok", revoke_endpoint_path="//evil.example/steal")

    # Shared DRF action (POST on read-mapped action like `children`) & confidential=None fail closed
    # AND injected httpx client default auth MUST NOT override selected Menshen credentials.
    import base64

    import httpx

    seen_auth: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers["Authorization"])
        return httpx.Response(
            200,
            json={
                "access_token": "tok-1",
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "token_type": "Bearer",
                "expires_in": 30,
                "scope": "docs:document:retrieve",
            },
        )

    with (
        httpx.Client(
            auth=("wrong-default", "wrong-secret"),
            transport=httpx.MockTransport(_handler),
            trust_env=False,
        ) as transport,
        LaSuiteDocsLiveClient(
            menshen_base_url="https://menshen.example.test",
            docs_base_url="https://docs.example.test",
            client_id="sel-id",
            client_secret="sel+secret",
            http_client=transport,
        ) as live_client,
    ):
        live_client.exchange_token(
            subject_token="sub-tok",
            actor_token="act-tok",
            audience="docs.local.test",
            scope="docs:document:retrieve",
            resource_ids=("doc-1",),
        )
        live_client.revoke_token("tok-1")
    assert len(seen_auth) == 2
    for hdr in seen_auth:
        decoded = base64.b64decode(hdr.split()[1]).decode("ascii")
        assert decoded == "sel-id:sel%2Bsecret"

    # Default resource extractor MUST treat explicit confidential=None as confidential (fail closed)
    none_meta = LaSuiteDelegatedAgentPermission._default_resource(
        SimpleNamespace(
            id="doc-none",
            title="Unknown",
            allowed_subjects=("alice@coop.test",),
            confidential=None,
            encryption_tier="standard",
        )
    )
    assert none_meta.confidential is True

    # Shared read/write DRF action (e.g. `children` mapped to retrieve/list) denies POST
    # EVEN when allow_delegated_create=True (proving method_scope_mismatch fires independently),
    # while an authorized non-create POST action (`ai_proxy`) succeeds with delegated create off.
    sink = InMemoryAuditSink()
    reg = TrustedKeyRegistry()
    key = Ed25519PrivateKey.generate()
    reg.register("docs.local.test", "k-shared", key.public_key())
    signer = AuditChainSigner(
        audience="docs.local.test",
        kid="k-shared",
        private_key=key,
        pseudonym_salt=b"unit-test-salt-16-bytes-min",
        sink=sink,
    )
    policy = ResourcePolicyEngine(self_audience="docs.local.test", wall_clock=lambda: 1000)
    shared_perm = LaSuiteDelegatedAgentPermission(
        policy_engine=policy,
        audit_signer=signer,
        action_scope_map={"children": "docs:document:list", "ai_proxy": "docs:document:ai-proxy"},
        allow_delegated_create=True,
    )
    intr = _make_introspection(now=1000, scope="docs:document:list", resource_ids=("doc-1",))
    post_req = SimpleNamespace(method="POST", wc_introspection=intr)
    pub_meta = ResourceMetadata(
        resource_id="doc-1",
        title="Public",
        allowed_subjects=frozenset({"alice@coop.test"}),
        confidential=False,
        encryption_tier="standard",
    )
    assert shared_perm.has_permission(post_req, SimpleNamespace(action="children")) is False
    assert post_req.wc_auth_outcome.decision.audit_reason == "method_scope_mismatch"
    assert (
        shared_perm.has_object_permission(post_req, SimpleNamespace(action="children"), pub_meta)
        is False
    )
    assert post_req.wc_auth_outcome.decision.audit_reason == "method_scope_mismatch"

    ai_perm = LaSuiteDelegatedAgentPermission(
        policy_engine=policy,
        audit_signer=signer,
        action_scope_map={"ai_proxy": "docs:document:ai-proxy"},
        allow_delegated_create=False,
    )
    ai_req = SimpleNamespace(
        method="POST",
        wc_introspection=_make_introspection(
            now=1000, scope="docs:document:ai-proxy", resource_ids=("doc-1",)
        ),
    )
    assert ai_perm.has_permission(ai_req, SimpleNamespace(action="ai_proxy")) is True
    assert (
        ai_perm.has_object_permission(ai_req, SimpleNamespace(action="ai_proxy"), pub_meta) is True
    )

    assert run_loopback_check() == 0
