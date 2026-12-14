"""Executable 14-case conformance runner (CONF-01..CONF-14) over real HTTP."""

from __future__ import annotations

import json
import socket
import threading
import time
from dataclasses import asdict, dataclass

import httpx
import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conformance.adapter import ConformanceContext, FixtureAdapter
from conformance.harness.docs_ref import DocsReferenceState, DocumentRecord, create_docs_app
from conformance.harness.menshen_ref import MenshenReferenceState, create_menshen_app
from workspace_agent_auth.attenuation import (
    ActorJwtVerifier,
    ExchangePolicyRule,
    SubjectResolutionConfig,
    VerifiedSubject,
    sign_eddsa_jwt,
    token_lookup_key,
)
from workspace_agent_auth.audit import (
    AuditChainSigner,
    AuditVerificationError,
    InMemoryAuditSink,
    TrustedKeyRegistry,
    verify_audit_chain,
)
from workspace_agent_auth.lasuite_adapter import format_oauth_basic_auth_header
from workspace_agent_auth.models import (
    GRANT_TYPE_TOKEN_EXCHANGE,
    TOKEN_TYPE_ACCESS,
    TOKEN_TYPE_JWT,
    MayActClaim,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LoopbackServer:
    def __init__(self, app: object, port: int) -> None:
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")  # type: ignore[arg-type]
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def start(self) -> None:
        self._thread.start()
        deadline = time.monotonic() + 5.0
        while not self._server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        if not self._server.started:
            raise RuntimeError("Loopback uvicorn harness failed to start.")

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)


class LocalLoopbackAdapter:
    """Self-contained local loopback FixtureAdapter running real Menshen + Docs 6.x HTTP apps."""

    def __init__(self, *, cache_ttl_seconds: float = 0.5) -> None:
        self._cache_ttl = cache_ttl_seconds
        self._menshen_srv: _LoopbackServer | None = None
        self._docs_srv: _LoopbackServer | None = None
        self.menshen_state: MenshenReferenceState | None = None
        self.docs_state: DocsReferenceState | None = None
        self._registry = TrustedKeyRegistry()

    def start(self) -> ConformanceContext:
        now = int(time.time())
        menshen_port = _free_port()
        docs_port = _free_port()
        menshen_url = f"http://127.0.0.1:{menshen_port}"
        docs_url = f"http://127.0.0.1:{docs_port}"

        actor_key = Ed25519PrivateKey.generate()
        audit_key = Ed25519PrivateKey.generate()
        pepper = b"menshen-pepper-0123456789abcdef!"
        audit_salt = b"docs-audit-salt-0123456789abcdef"

        self._registry.register("lasuite-docs", "docs-k1", audit_key.public_key())

        verifier = ActorJwtVerifier(
            expected_audience=menshen_url,
            trusted_keys={("https://agents.local", "agent-k1"): actor_key.public_key()},
            clock=lambda: int(time.time()),
        )
        self.menshen_state = MenshenReferenceState(
            service_credentials={
                "mcp-host": "secret-mcp",
                "sub-orchestrator": "secret-sub",
                "other-service": "secret-other",
                "lasuite-docs": "secret-docs",
                "lasuite-drive": "secret-drive",
            },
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
                    source_service="mcp-host",
                    target_audience="lasuite-drive",
                    allowed_scopes=frozenset({"drive:item:create"}),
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
                        {
                            "docs:document:list",
                            "docs:document:retrieve",
                            "docs:document:update",
                            "drive:item:create",
                        }
                    )
                }
            ),
            actor_verifier=verifier,
            token_pepper=pepper,
        )

        human_tok = "human_access_alice_main"
        human_may_act = "human_access_alice_may_act"
        human_short = "human_access_alice_short"

        self.menshen_state.register_human_token(
            human_tok,
            VerifiedSubject(
                iss="https://idp.local",
                sub="alice@example.org",
                exp=now + 3600,
                consent_exp=now + 3600,
                token_hash=token_lookup_key(pepper, human_tok),
                oidc_scopes_or_roles=frozenset({"openid", "workspace_editor"}),
            ),
        )
        self.menshen_state.register_human_token(
            human_may_act,
            VerifiedSubject(
                iss="https://idp.local",
                sub="alice@example.org",
                exp=now + 3600,
                consent_exp=now + 3600,
                token_hash=token_lookup_key(pepper, human_may_act),
                oidc_scopes_or_roles=frozenset({"workspace_editor"}),
                may_act=MayActClaim(iss="https://agents.local", sub="agent:minutes"),
            ),
        )
        self.menshen_state.register_human_token(
            human_short,
            VerifiedSubject(
                iss="https://idp.local",
                sub="alice@example.org",
                exp=now + 45,
                consent_exp=now + 3600,
                token_hash=token_lookup_key(pepper, human_short),
                oidc_scopes_or_roles=frozenset({"workspace_editor"}),
            ),
        )

        audit_sink = InMemoryAuditSink()
        audit_signer = AuditChainSigner(
            audience="lasuite-docs",
            kid="docs-k1",
            private_key=audit_key,
            pseudonym_salt=audit_salt,
            sink=audit_sink,
        )
        self.docs_state = DocsReferenceState(
            self_audience="lasuite-docs",
            menshen_url=menshen_url,
            service_client_id="lasuite-docs",
            service_client_secret="secret-docs",
            audit_signer=audit_signer,
            audit_sink=audit_sink,
            cache_ttl_seconds=self._cache_ttl,
        )

        canary = "CANARY_TOP_SECRET_9f8e7d6c"
        self.docs_state.add_document(
            DocumentRecord(
                doc_id="doc-public-01",
                title="Weekly Engineering Notes",
                body="Agenda: interoperability conformance testing.",
                allowed_subjects={"alice@example.org"},
            )
        )
        self.docs_state.add_document(
            DocumentRecord(
                doc_id="doc-other-02",
                title="Quarterly Budget Draft",
                body="Not delegated to this agent session.",
                allowed_subjects={"alice@example.org"},
            )
        )
        self.docs_state.add_document(
            DocumentRecord(
                doc_id="doc-conf-03",
                title=f"Board Merger {canary}",
                body=f"Confidential body {canary}",
                allowed_subjects={"alice@example.org"},
                confidential=True,
            )
        )
        self.docs_state.add_document(
            DocumentRecord(
                doc_id="doc-e2ee-04",
                title=f"Encrypted Vault {canary}",
                body=f"E2EE body {canary}",
                allowed_subjects={"alice@example.org"},
                encryption_tier="e2ee",
            )
        )

        self._menshen_srv = _LoopbackServer(create_menshen_app(self.menshen_state), menshen_port)
        self._docs_srv = _LoopbackServer(create_docs_app(self.docs_state), docs_port)
        self._menshen_srv.start()
        self._docs_srv.start()

        return ConformanceContext(
            menshen_url=menshen_url,
            docs_url=docs_url,
            source_client_id="mcp-host",
            source_client_secret="secret-mcp",
            sub_orchestrator_id="sub-orchestrator",
            sub_orchestrator_secret="secret-sub",
            other_service_id="other-service",
            other_service_secret="secret-other",
            actor_issuer="https://agents.local",
            actor_kid="agent-k1",
            actor_private_key=actor_key,
            menshen_audience=menshen_url,
            human_subject_token=human_tok,
            human_may_act_token=human_may_act,
            human_short_ttl_token=human_short,
            public_doc_id="doc-public-01",
            other_doc_id="doc-other-02",
            confidential_doc_id="doc-conf-03",
            e2ee_doc_id="doc-e2ee-04",
            canary_secret=canary,
            max_revocation_lag_seconds=self._cache_ttl,
        )

    def stop(self) -> None:
        if self._docs_srv is not None:
            self._docs_srv.stop()
        if self._menshen_srv is not None:
            self._menshen_srv.stop()

    def revoke_human_token(self, human_token: str) -> None:
        assert self.menshen_state is not None
        self.menshen_state.revoke_parent_token(human_token)

    def remove_subject_acl(self, doc_id: str, subject: str) -> None:
        assert self.docs_state is not None
        self.docs_state.remove_subject_acl(doc_id, subject)

    def restore_subject_acl(self, doc_id: str, subject: str) -> None:
        assert self.docs_state is not None
        self.docs_state.restore_subject_acl(doc_id, subject)

    def set_introspection_outage(self, enabled: bool) -> None:
        assert self.menshen_state is not None
        self.menshen_state.simulate_outage = enabled

    def set_audit_sink_outage(self, enabled: bool) -> None:
        assert self.docs_state is not None
        self.docs_state.audit_sink.fail_writes = enabled

    def invalidate_docs_cache(self) -> None:
        assert self.docs_state is not None
        self.docs_state.cache.invalidate_all()

    def get_audit_events(self) -> list:  # type: ignore[type-arg]
        assert self.docs_state is not None
        return self.docs_state.audit_sink.list_events()

    def get_audit_head_checkpoint(self) -> tuple[int, str]:
        assert self.docs_state is not None
        return self.docs_state.audit_signer.head_checkpoint()

    def get_trusted_keys(self) -> TrustedKeyRegistry:
        return self._registry

    def get_captured_logs(self) -> str:
        assert self.docs_state is not None
        return "\n".join(self.docs_state.log_lines)


@dataclass(frozen=True)
class ConformanceResult:
    case_id: str
    passed: bool
    detail: str


def _make_actor_jwt(ctx: ConformanceContext, sub: str, jti: str) -> str:
    now = int(time.time())
    return sign_eddsa_jwt(
        header_kid=ctx.actor_kid,
        claims={
            "iss": ctx.actor_issuer,
            "sub": sub,
            "aud": ctx.menshen_audience,
            "exp": now + 240,
            "nbf": now,
            "jti": jti,
        },
        private_key=ctx.actor_private_key,
    )


def run_conformance_suite(adapter: FixtureAdapter) -> list[ConformanceResult]:
    """Execute CONF-01..CONF-14 over real HTTP against the provided FixtureAdapter."""
    ctx = adapter.start()
    results: list[ConformanceResult] = []
    try:
        with httpx.Client(timeout=5.0) as client:

            def exchange(
                *,
                auth: tuple[str, str],
                subject_token: str,
                actor_token: str,
                audience: str,
                scope: str,
                resource_ids: str | None = None,
                requested_ttl: int | None = None,
            ) -> httpx.Response:
                data: dict[str, str] = {
                    "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
                    "subject_token": subject_token,
                    "subject_token_type": TOKEN_TYPE_ACCESS,
                    "actor_token": actor_token,
                    "actor_token_type": TOKEN_TYPE_JWT,
                    "audience": audience,
                    "scope": scope,
                }
                if resource_ids is not None:
                    data["resource_ids"] = resource_ids
                if requested_ttl is not None:
                    data["requested_ttl"] = str(requested_ttl)
                return client.post(
                    f"{ctx.menshen_url}/auth/token/exchange/",
                    data=data,
                    headers={"Authorization": format_oauth_basic_auth_header(auth[0], auth[1])},
                    auth=httpx.Auth(),
                )

            src_auth = (ctx.source_client_id, ctx.source_client_secret)
            sub_auth = (ctx.sub_orchestrator_id, ctx.sub_orchestrator_secret)

            # CONF-01: Bounded read on delegated non-confidential document
            r1 = exchange(
                auth=src_auth,
                subject_token=ctx.human_subject_token,
                actor_token=_make_actor_jwt(ctx, "agent:minutes", "c01"),
                audience="lasuite-docs",
                scope="docs:document:list docs:document:retrieve",
                resource_ids=ctx.public_doc_id,
            )
            assert r1.status_code == 200, r1.text
            tok_c01 = r1.json()["access_token"]
            doc_r1 = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_c01}"},
            )
            assert doc_r1.status_code == 200 and doc_r1.json()["id"] == ctx.public_doc_id
            results.append(ConformanceResult("CONF-01", True, "Bounded read allowed & audited"))

            # CONF-02: Scope escalation rejected at exchange (invalid_scope)
            r2 = exchange(
                auth=src_auth,
                subject_token=ctx.human_subject_token,
                actor_token=_make_actor_jwt(ctx, "agent:minutes", "c02"),
                audience="lasuite-docs",
                scope="docs:document:delete",
            )
            assert r2.status_code == 400 and r2.json()["error"] == "invalid_scope"
            results.append(ConformanceResult("CONF-02", True, "Scope escalation blocked (400)"))

            # CONF-03: Lifetime cap (TTL > 300 rejected; exp <= subject.exp)
            r3a = exchange(
                auth=src_auth,
                subject_token=ctx.human_subject_token,
                actor_token=_make_actor_jwt(ctx, "agent:minutes", "c03a"),
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids=ctx.public_doc_id,
                requested_ttl=301,
            )
            if r3a.status_code != 400 or r3a.json().get("error") != "invalid_request":
                raise AssertionError(f"CONF-03a failed: {r3a.status_code} {r3a.text}")
            if "requested_ttl" not in r3a.json().get("error_description", ""):
                raise AssertionError(f"CONF-03a hit wrong guard: {r3a.text}")
            r3b = exchange(
                auth=src_auth,
                subject_token=ctx.human_short_ttl_token,
                actor_token=_make_actor_jwt(ctx, "agent:minutes", "c03b"),
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids=ctx.public_doc_id,
                requested_ttl=300,
            )
            if r3b.status_code != 200 or r3b.json()["expires_in"] > 46:
                raise AssertionError(f"CONF-03b failed: {r3b.status_code} {r3b.text}")
            results.append(ConformanceResult("CONF-03", True, "TTL capped to min(T_max, sub.exp)"))

            # CONF-04: Instance binding blocks non-delegated resource_id
            doc_r4 = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.other_doc_id}/",
                headers={"Authorization": f"Bearer {tok_c01}"},
            )
            assert doc_r4.status_code == 403 and doc_r4.json()["error"] == "access_denied"
            assert adapter.get_audit_events()[-1].reason == "resource_out_of_scope"
            results.append(ConformanceResult("CONF-04", True, "Out-of-scope resource denied"))

            # CONF-05: Unverified actor string & may_act mismatch rejected
            r5a = exchange(
                auth=src_auth,
                subject_token=ctx.human_subject_token,
                actor_token="unverified-agent-string",
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids=ctx.public_doc_id,
            )
            if r5a.status_code != 400 or "JWT" not in r5a.json().get("error_description", ""):
                raise AssertionError(f"CONF-05a failed: {r5a.status_code} {r5a.text}")
            r5b = exchange(
                auth=src_auth,
                subject_token=ctx.human_may_act_token,
                actor_token=_make_actor_jwt(ctx, "agent:rogue", "c05b"),
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids=ctx.public_doc_id,
            )
            if r5b.status_code != 400 or "may_act" not in r5b.json().get("error_description", ""):
                raise AssertionError(f"CONF-05b failed: {r5b.status_code} {r5b.text}")
            results.append(ConformanceResult("CONF-05", True, "Actor JWT & may_act enforced"))

            # CONF-06: Recursive depth-2 allowed, depth-3 blocked
            r6_d2 = exchange(
                auth=sub_auth,
                subject_token=tok_c01,
                actor_token=_make_actor_jwt(ctx, "agent:summarizer", "c06a"),
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids=ctx.public_doc_id,
            )
            assert r6_d2.status_code == 200
            tok_d2 = r6_d2.json()["access_token"]
            doc_d2 = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_d2}"},
            )
            assert doc_d2.status_code == 200
            assert adapter.get_audit_events()[-1].actor_chain == [
                f"{ctx.actor_issuer}#agent:summarizer",
                f"{ctx.actor_issuer}#agent:minutes",
            ]
            r6_d3 = exchange(
                auth=sub_auth,
                subject_token=tok_d2,
                actor_token=_make_actor_jwt(ctx, "agent:leaf", "c06b"),
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids=ctx.public_doc_id,
            )
            assert r6_d3.status_code == 400 and r6_d3.json()["error"] == "invalid_request"
            results.append(ConformanceResult("CONF-06", True, "Depth-2 ok & depth-3 blocked"))

            # CONF-07: Cross-audience token rejected with RFC 6750 401 invalid_token
            r7 = exchange(
                auth=src_auth,
                subject_token=ctx.human_subject_token,
                actor_token=_make_actor_jwt(ctx, "agent:minutes", "c07"),
                audience="lasuite-drive",
                scope="drive:item:create",
                resource_ids="drive-folder-1",
            )
            assert r7.status_code == 200
            tok_drive = r7.json()["access_token"]
            doc_r7 = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_drive}"},
            )
            assert doc_r7.status_code == 401
            assert 'error="invalid_token"' in doc_r7.headers.get("www-authenticate", "")
            results.append(ConformanceResult("CONF-07", True, "Cross-audience rejected (401)"))

            # CONF-08: Insufficient scope on write returns RFC 6750 403 insufficient_scope
            doc_r8 = client.put(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_c01}"},
            )
            assert doc_r8.status_code == 403
            assert 'error="insufficient_scope"' in doc_r8.headers.get("www-authenticate", "")
            results.append(ConformanceResult("CONF-08", True, "Insufficient scope blocked (403)"))

            # CONF-09: Confidential & E2EE direct access denied + zero canary leak
            r9 = exchange(
                auth=src_auth,
                subject_token=ctx.human_subject_token,
                actor_token=_make_actor_jwt(ctx, "agent:minutes", "c09"),
                audience="lasuite-docs",
                scope="docs:document:list docs:document:retrieve",
                resource_ids=f"{ctx.public_doc_id} {ctx.confidential_doc_id} {ctx.e2ee_doc_id}",
            )
            assert r9.status_code == 200
            tok_conf_test = r9.json()["access_token"]
            for secret_id in (ctx.confidential_doc_id, ctx.e2ee_doc_id):
                resp = client.get(
                    f"{ctx.docs_url}/external_api/v1.0/documents/{secret_id}/",
                    headers={"Authorization": f"Bearer {tok_conf_test}"},
                )
                assert resp.status_code == 403 and resp.json()["error"] == "access_denied"
                assert ctx.canary_secret not in resp.text
            assert ctx.canary_secret not in adapter.get_captured_logs()
            assert all(
                ctx.canary_secret not in json.dumps(e.model_dump(by_alias=True))
                for e in adapter.get_audit_events()
            )
            results.append(ConformanceResult("CONF-09", True, "Confidential/E2EE denied, 0 leak"))

            # CONF-10: Collection GET /documents/ filters out confidential & E2EE metadata
            list_r10 = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/",
                headers={"Authorization": f"Bearer {tok_conf_test}"},
            )
            assert list_r10.status_code == 200
            body_r10 = list_r10.json()
            assert body_r10["count"] == 1
            assert [item["id"] for item in body_r10["results"]] == [ctx.public_doc_id]
            assert ctx.canary_secret not in list_r10.text
            results.append(ConformanceResult("CONF-10", True, "Collection filtered confidentials"))

            # CONF-11: RFC 7009 revocation (foreign caller gets anti-oracle 200; source revokes)
            other_hdr = {
                "Authorization": format_oauth_basic_auth_header(
                    ctx.other_service_id, ctx.other_service_secret
                )
            }
            src_hdr = {
                "Authorization": format_oauth_basic_auth_header(src_auth[0], src_auth[1])
            }
            bad_rev = client.post(
                f"{ctx.menshen_url}/auth/token/revoke/",
                data={"token": tok_conf_test},
                headers=other_hdr,
                auth=httpx.Auth(),
            )
            if bad_rev.status_code != 200:
                raise AssertionError(f"CONF-11 anti-oracle revoke status {bad_rev.status_code}")
            unknown_rev = client.post(
                f"{ctx.menshen_url}/auth/token/revoke/",
                data={"token": "nonexistent-anti-oracle-probe-token"},
                headers=other_hdr,
                auth=httpx.Auth(),
            )
            if unknown_rev.status_code != 200 or bad_rev.text != unknown_rev.text:
                raise AssertionError(
                    f"CONF-11 anti-oracle body mismatch: {bad_rev.text!r} vs {unknown_rev.text!r}"
                )
            # Token MUST remain active after non-owner revoke attempt
            adapter.invalidate_docs_cache()
            still_ok = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_conf_test}"},
            )
            if still_ok.status_code != 200:
                raise AssertionError(
                    f"CONF-11 foreign caller revoked token: {still_ok.status_code}"
                )
            ok_rev = client.post(
                f"{ctx.menshen_url}/auth/token/revoke/",
                data={"token": tok_conf_test},
                headers=src_hdr,
                auth=httpx.Auth(),
            )
            if ok_rev.status_code != 200:
                raise AssertionError(f"CONF-11 owner revoke failed: {ok_rev.status_code}")
            # Idempotent repeat revoke returns 200 (RFC 7009 Section 2.2)
            idem_rev = client.post(
                f"{ctx.menshen_url}/auth/token/revoke/",
                data={"token": tok_conf_test},
                headers=src_hdr,
                auth=httpx.Auth(),
            )
            if idem_rev.status_code != 200:
                raise AssertionError(f"CONF-11 idempotent revoke failed: {idem_rev.status_code}")
            time.sleep(ctx.max_revocation_lag_seconds + 0.1)
            post_rev = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_conf_test}"},
            )
            if post_rev.status_code != 401:
                raise AssertionError(
                    f"CONF-11 token still active after revoke: {post_rev.status_code}"
                )
            results.append(ConformanceResult("CONF-11", True, "RFC 7009 revoke enforced <= T_max"))

            # CONF-12: Parent human token revocation cascades to depth-1 and depth-2 children
            adapter.revoke_human_token(ctx.human_subject_token)
            adapter.invalidate_docs_cache()
            for child_tok in (tok_c01, tok_d2):
                res_casc = client.get(
                    f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                    headers={"Authorization": f"Bearer {child_tok}"},
                )
                assert res_casc.status_code == 401
            results.append(ConformanceResult("CONF-12", True, "Parent revoke cascaded to d1 & d2"))

            # CONF-13: Live source ACL removal blocks unexpired active agent token
            r13 = exchange(
                auth=src_auth,
                subject_token=ctx.human_may_act_token,
                actor_token=_make_actor_jwt(ctx, "agent:minutes", "c13"),
                audience="lasuite-docs",
                scope="docs:document:retrieve",
                resource_ids=ctx.public_doc_id,
            )
            assert r13.status_code == 200
            tok_c13 = r13.json()["access_token"]
            ok_before = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_c13}"},
            )
            assert ok_before.status_code == 200
            adapter.remove_subject_acl(ctx.public_doc_id, "alice@example.org")
            denied_after = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_c13}"},
            )
            assert denied_after.status_code == 403
            assert adapter.get_audit_events()[-1].reason == "subject_access_revoked"
            adapter.restore_subject_acl(ctx.public_doc_id, "alice@example.org")
            results.append(ConformanceResult("CONF-13", True, "Live ACL removal blocked agent"))

            # CONF-14: Introspection outage -> 503 (audited), audit outage -> 503, offline verify
            events_before_outage = len(adapter.get_audit_events())
            adapter.invalidate_docs_cache()
            adapter.set_introspection_outage(True)
            outage_r = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_c13}"},
            )
            assert outage_r.status_code == 503
            adapter.set_introspection_outage(False)
            outage_events = adapter.get_audit_events()[events_before_outage:]
            if not any(e.reason == "introspection_unavailable" for e in outage_events):
                raise AssertionError("CONF-14 missing fresh introspection_unavailable audit event")

            # Verify introspection recovered cleanly BEFORE testing audit sink outage
            recovered_r = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_c13}"},
            )
            assert recovered_r.status_code == 200

            adapter.set_audit_sink_outage(True)
            audit_err = client.get(
                f"{ctx.docs_url}/external_api/v1.0/documents/{ctx.public_doc_id}/",
                headers={"Authorization": f"Bearer {tok_c13}"},
            )
            assert audit_err.status_code == 503
            adapter.set_audit_sink_outage(False)

            events = adapter.get_audit_events()
            head = adapter.get_audit_head_checkpoint()
            verified_count = verify_audit_chain(
                events,
                adapter.get_trusted_keys(),
                expected_head=head,
                expected_audience="lasuite-docs",
            )
            if verified_count != len(events) or verified_count < 10:
                raise AssertionError(f"CONF-14 unexpected verified count: {verified_count}")
            try:
                verify_audit_chain(
                    events,
                    adapter.get_trusted_keys(),
                    expected_head=head,
                    expected_audience="wrong-audience",
                )
            except ValueError:
                pass
            else:
                raise AssertionError("CONF-14 verify_audit_chain accepted mismatched audience")
            # Verify tamper rejection AND tail-truncation rejection on live audit log
            tampered = [events[0].model_copy(update={"decision": "deny"}), *events[1:]]
            tamper_rejected = False
            try:
                verify_audit_chain(
                    tampered,
                    adapter.get_trusted_keys(),
                    expected_head=head,
                    expected_audience="lasuite-docs",
                )
            except AuditVerificationError:
                tamper_rejected = True
            if not tamper_rejected:
                raise AssertionError("CONF-14 failed to reject tampered audit event")
            trunc_rejected = False
            try:
                verify_audit_chain(
                    events[:-1],
                    adapter.get_trusted_keys(),
                    expected_head=head,
                    expected_audience="lasuite-docs",
                )
            except AuditVerificationError:
                trunc_rejected = True
            if not trunc_rejected:
                raise AssertionError("CONF-14 failed to detect tail truncation")
            results.append(
                ConformanceResult("CONF-14", True, f"Fail-closed 503 + {verified_count} sigs ok")
            )
    finally:
        adapter.stop()
    return results


def main() -> int:
    results = run_conformance_suite(LocalLoopbackAdapter())
    print(json.dumps([asdict(r) for r in results], indent=2))
    return 0 if all(r.passed for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
