"""Local reference La Suite Docs 6.x resource server enforcing spec/v0.1.md invariants."""

from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from workspace_agent_auth.audit import (
    AuditChainSigner,
    AuditSinkUnavailableError,
    InMemoryAuditSink,
)
from workspace_agent_auth.lasuite_adapter import format_oauth_basic_auth_header
from workspace_agent_auth.models import IntrospectionResponse
from workspace_agent_auth.policy import (
    DEFAULT_MAX_REVOCATION_LAG_SECONDS,
    IntrospectionCache,
    ResourceMetadata,
    ResourcePolicyEngine,
)


@dataclass
class DocumentRecord:
    """In-memory document backing /external_api/v1.0/documents/*."""

    doc_id: str
    title: str
    body: str
    allowed_subjects: set[str]
    confidential: bool = False
    encryption_tier: str = "standard"

    def to_metadata(self) -> ResourceMetadata:
        return ResourceMetadata(
            resource_id=self.doc_id,
            title=self.title,
            allowed_subjects=frozenset(self.allowed_subjects),
            confidential=self.confidential,
            encryption_tier=self.encryption_tier,
        )


class DocsReferenceState:
    """Resource server state with real HTTP introspection client, cache, and signed audit sink."""

    def __init__(
        self,
        *,
        self_audience: str,
        menshen_url: str,
        service_client_id: str,
        service_client_secret: str,
        audit_signer: AuditChainSigner,
        audit_sink: InMemoryAuditSink,
        cache_ttl_seconds: float = 2.0,
        wall_clock: Callable[[], int] | None = None,
        mono_clock: Callable[[], float] | None = None,
    ) -> None:
        self.self_audience = self_audience
        self.menshen_url = menshen_url.rstrip("/")
        self.service_client_id = service_client_id
        self.service_client_secret = service_client_secret
        self.audit_signer = audit_signer
        self.audit_sink = audit_sink
        self._wall = wall_clock or (lambda: int(time.time()))
        self._mono = mono_clock or time.monotonic
        self.cache = IntrospectionCache(
            max_ttl_seconds=cache_ttl_seconds,
            mono_clock=self._mono,
            wall_clock=self._wall,
        )
        self.policy = ResourcePolicyEngine(self_audience=self_audience, wall_clock=self._wall)
        self._lock = threading.Lock()
        self.documents: dict[str, DocumentRecord] = {}
        self.log_lines: list[str] = []

    def add_document(self, record: DocumentRecord) -> None:
        with self._lock:
            self.documents[record.doc_id] = record

    def remove_subject_acl(self, doc_id: str, subject: str) -> None:
        with self._lock:
            doc = self.documents.get(doc_id)
            if doc is not None:
                doc.allowed_subjects.discard(subject)

    def restore_subject_acl(self, doc_id: str, subject: str) -> None:
        with self._lock:
            doc = self.documents.get(doc_id)
            if doc is not None:
                doc.allowed_subjects.add(subject)

    def introspect_bearer(self, raw_token: str) -> IntrospectionResponse | None:
        cache_key = hashlib.sha256(raw_token.encode()).hexdigest()
        for _attempt in range(2):
            cached, started_mono, observed_epoch = self.cache.begin_lookup(cache_key)
            if cached is not None:
                return cached
            try:
                with httpx.Client(timeout=3.0, trust_env=False) as client:
                    res = client.post(
                        f"{self.menshen_url}/auth/token/introspect/",
                        data={"token": raw_token},
                        headers={
                            "Authorization": format_oauth_basic_auth_header(
                                self.service_client_id, self.service_client_secret
                            )
                        },
                        auth=httpx.Auth(),
                    )
            except httpx.HTTPError:
                self.log_lines.append("introspection_transport_error")
                return None
            if res.status_code != 200:
                self.log_lines.append(f"introspection_http_{res.status_code}")
                return None
            try:
                parsed = IntrospectionResponse.model_validate(res.json())
            except (ValueError, ValidationError):
                self.log_lines.append("introspection_invalid_payload")
                return None
            # Inactive or already-expired/missing-exp tokens are safe to return directly so the
            # policy engine responds with deterministic 401 invalid_token (never 503).
            if not parsed.active or parsed.exp is None or parsed.exp <= self.cache.wall_now():
                return parsed
            # When caching is disabled (cache_ttl_seconds == 0), still enforce both in-flight
            # epoch invalidation AND revocation latency freshness before authorizing.
            if not self.cache.is_enabled():
                if self.cache.current_epoch() != observed_epoch:
                    continue
                if (self.cache.mono_now() - started_mono) >= DEFAULT_MAX_REVOCATION_LAG_SECONDS:
                    self.log_lines.append("introspection_stale_response")
                    return None
                return parsed
            # Never authorize using an active response started before an invalidation
            # OR whose response latency already exceeded the revocation freshness budget.
            stored = self.cache.store_if_fresh(
                cache_key,
                parsed,
                started_mono=started_mono,
                observed_epoch=observed_epoch,
            )
            if not stored:
                if self.cache.current_epoch() != observed_epoch:
                    continue
                self.log_lines.append("introspection_stale_response")
                return None
            return parsed
        self.log_lines.append("introspection_epoch_contention")
        return None


def _extract_bearer(request: Request) -> str | None:
    auth = request.headers.get("authorization")
    if not auth or auth[:7].lower() != "bearer ":
        return None
    token = auth[7:].strip()
    return token or None


def create_docs_app(state: DocsReferenceState) -> FastAPI:
    """Create FastAPI app exposing Docs 6.x /external_api/v1.0/documents/* routes."""
    app = FastAPI(title="La Suite Docs 6.x Reference Harness", docs_url=None, redoc_url=None)

    def _audit_or_503(
        *,
        decision: str,
        reason: str,
        method: str,
        resource_ref: str,
        required_scope: str,
        intro: IntrospectionResponse | None,
    ) -> JSONResponse | None:
        try:
            state.audit_signer.record(
                decision="allow" if decision == "allow" else "deny",
                reason=reason,
                method=method,
                resource_id_or_path=resource_ref,
                required_scope=required_scope,
                subject=intro.sub if intro and intro.active else None,
                act=intro.act if intro and intro.active else None,
                token_jti=intro.jti if intro and intro.active else None,
            )
        except AuditSinkUnavailableError:
            state.log_lines.append("audit_sink_unavailable")
            return JSONResponse({"error": "audit_unavailable"}, status_code=503)
        return None

    @app.get("/external_api/v1.0/documents/")
    def list_documents(request: Request) -> JSONResponse:
        required_scope = "docs:document:list"
        token = _extract_bearer(request)
        if token is None:
            err = _audit_or_503(
                decision="deny",
                reason="missing_bearer_token",
                method="GET",
                resource_ref="/external_api/v1.0/documents/",
                required_scope=required_scope,
                intro=None,
            )
            if err is not None:
                return err
            return JSONResponse(
                {"error": "invalid_token"},
                status_code=401,
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )
        intro = state.introspect_bearer(token)
        if intro is None:
            _audit_or_503(
                decision="deny",
                reason="introspection_unavailable",
                method="GET",
                resource_ref="/external_api/v1.0/documents/",
                required_scope=required_scope,
                intro=None,
            )
            return JSONResponse({"error": "introspection_unavailable"}, status_code=503)
        decision = state.policy.validate_token_context(intro, required_scope=required_scope)
        if not decision.allowed:
            err = _audit_or_503(
                decision="deny",
                reason=decision.audit_reason,
                method="GET",
                resource_ref="/external_api/v1.0/documents/",
                required_scope=required_scope,
                intro=intro,
            )
            if err is not None:
                return err
            headers = (
                {"WWW-Authenticate": decision.www_authenticate} if decision.www_authenticate else {}
            )
            return JSONResponse(
                {"error": decision.external_error},
                status_code=decision.http_status,
                headers=headers,
            )

        with state._lock:
            all_meta = [doc.to_metadata() for doc in state.documents.values()]
        visible = state.policy.filter_collection(intro, all_meta)

        err = _audit_or_503(
            decision="allow",
            reason="authorized",
            method="GET",
            resource_ref="/external_api/v1.0/documents/",
            required_scope=required_scope,
            intro=intro,
        )
        if err is not None:
            return err
        return JSONResponse(
            {
                "count": len(visible),
                "results": [{"id": item.resource_id, "title": item.title} for item in visible],
            },
            status_code=200,
        )

    @app.api_route(
        "/external_api/v1.0/documents/{doc_id}/",
        methods=["GET", "PUT", "DELETE"],
    )
    def handle_document(doc_id: str, request: Request) -> JSONResponse:
        scope_map = {
            "GET": "docs:document:retrieve",
            "PUT": "docs:document:update",
            "DELETE": "docs:document:delete",
        }
        required_scope = scope_map[request.method]
        token = _extract_bearer(request)
        if token is None:
            err = _audit_or_503(
                decision="deny",
                reason="missing_bearer_token",
                method=request.method,
                resource_ref=doc_id,
                required_scope=required_scope,
                intro=None,
            )
            if err is not None:
                return err
            return JSONResponse(
                {"error": "invalid_token"},
                status_code=401,
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )
        intro = state.introspect_bearer(token)
        if intro is None:
            _audit_or_503(
                decision="deny",
                reason="introspection_unavailable",
                method=request.method,
                resource_ref=doc_id,
                required_scope=required_scope,
                intro=None,
            )
            return JSONResponse({"error": "introspection_unavailable"}, status_code=503)

        with state._lock:
            doc = state.documents.get(doc_id)
            meta = doc.to_metadata() if doc is not None else None
            decision = state.policy.evaluate_instance(
                intro,
                required_scope=required_scope,
                resource_id=doc_id,
                resource=meta,
            )
            if not decision.allowed:
                err = _audit_or_503(
                    decision="deny",
                    reason=decision.audit_reason,
                    method=request.method,
                    resource_ref=doc_id,
                    required_scope=required_scope,
                    intro=intro,
                )
                if err is not None:
                    return err
                headers = (
                    {"WWW-Authenticate": decision.www_authenticate}
                    if decision.www_authenticate
                    else {}
                )
                return JSONResponse(
                    {"error": decision.external_error},
                    status_code=decision.http_status,
                    headers=headers,
                )

            assert doc is not None
            # Durable audit BEFORE releasing data or committing mutation
            err = _audit_or_503(
                decision="allow",
                reason="authorized",
                method=request.method,
                resource_ref=doc_id,
                required_scope=required_scope,
                intro=intro,
            )
            if err is not None:
                return err

            if request.method == "GET":
                return JSONResponse(
                    {"id": doc.doc_id, "title": doc.title, "body": doc.body},
                    status_code=200,
                )
            if request.method == "PUT":
                return JSONResponse({"id": doc.doc_id, "updated": True}, status_code=200)
            del state.documents[doc_id]
            return JSONResponse({"id": doc_id, "deleted": True}, status_code=200)

    return app
