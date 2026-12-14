"""La Suite Docs (suitenumerique/docs) live HTTP client & DRF-compatible permission adapter.

Aligns directly with upstream ``suitenumerique/docs``:
  - ``core.external_api.viewsets.ResourceServerDocumentViewSet``
    (``/external_api/v1.0/documents/`` and ``/external_api/v1.0/documents/{id}/``)
  - ``core.external_api.permissions.ResourceServerClientPermission``
  - ``lasuite.oidc_resource_server.authentication.ResourceServerAuthentication``

Zero Django/DRF runtime dependency is required to import or test this module; use
``LaSuiteDelegatedAgentPermission.as_drf_permission_class(...)`` to produce a zero-arg
DRF ``permission_classes`` entry, and call ``filter_authorized_resources(...)`` on
collection endpoints (``list``) before counting or serializing documents.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import quote_plus, urlparse

import httpx

from .audit import AuditChainSigner
from .models import (
    GRANT_TYPE_TOKEN_EXCHANGE,
    TOKEN_TYPE_ACCESS,
    TOKEN_TYPE_JWT,
    IntrospectionResponse,
    TokenExchangeResponse,
)
from .policy import AuthorizationDecision, ResourceMetadata, ResourcePolicyEngine

_DOC_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{1,128}\Z")
_ENDPOINT_PATH_RE = re.compile(r"\A/(?!/)[A-Za-z0-9._~/-]*\Z")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_NO_CLIENT_AUTH = httpx.Auth()

DRF_ACTION_TO_SCOPE: dict[str, str] = {
    "list": "docs:document:list",
    "retrieve": "docs:document:retrieve",
    "create": "docs:document:create",
    "update": "docs:document:update",
    "partial_update": "docs:document:update",
    "destroy": "docs:document:delete",
}


def format_oauth_basic_auth_header(client_id: str, client_secret: str) -> str:
    """RFC 6749 Section 2.3.1: form-encode client_id & client_secret before HTTP Basic encoding."""
    basic_raw = f"{quote_plus(client_id)}:{quote_plus(client_secret)}".encode("ascii")
    return f"Basic {base64.b64encode(basic_raw).decode('ascii')}"


def validate_service_base_url(raw_url: str, *, allow_insecure_loopback: bool = False) -> str:
    """Enforce https:// (no creds, query, or fragment) for remote La Suite / Menshen origins."""
    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Invalid service base URL: {raw_url!r}")
    if parsed.username or parsed.password:
        raise ValueError("Service base URL must not embed credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("Service base URL must not contain query or fragment components.")
    host = parsed.hostname.lower()
    if parsed.scheme == "http" and (not allow_insecure_loopback or host not in _LOOPBACK_HOSTS):
        raise ValueError(
            f"Plaintext http:// refused for host {parsed.hostname!r}; "
            "use https:// (or opt in explicitly for loopback tests)."
        )
    return cleaned.rstrip("/")


def _validate_endpoint_path(base_url: str, endpoint_path: str) -> str:
    """Validate relative endpoint path and guarantee the resolved URL keeps the base origin."""
    if not _ENDPOINT_PATH_RE.fullmatch(endpoint_path) or ".." in endpoint_path.split("/"):
        raise ValueError(f"Invalid endpoint path: {endpoint_path!r}")
    target = f"{base_url}{endpoint_path}"
    base_parsed = urlparse(base_url)
    target_parsed = urlparse(target)
    if (target_parsed.scheme, target_parsed.netloc) != (base_parsed.scheme, base_parsed.netloc):
        raise ValueError("Endpoint path altered target authority.")
    return target


def validate_document_id(doc_id: str) -> str:
    """Prevent path traversal, trailing newlines, or query smuggling in document IDs."""
    if not _DOC_ID_RE.fullmatch(doc_id):
        raise ValueError(f"Invalid La Suite document id: {doc_id!r}")
    return doc_id


class _DrfRequestLike(Protocol):
    method: str
    user: Any


class _DrfViewLike(Protocol):
    action: str | None


@dataclass(frozen=True)
class LaSuitePermissionOutcome:
    """Structured outcome stored on request for downstream views/error renderers."""

    decision: AuthorizationDecision
    required_scope: str


class LaSuiteDelegatedAgentPermission:
    """DRF-compatible permission & queryset filter enforcing wc.agent.v0.1 on La Suite Docs.

    Requires an explicit ``AuditChainSigner`` (fail-closed auditing on every collection,
    create, denial, and object-level evaluation). Use ``as_drf_permission_class(...)``
    when registering in DRF ``ViewSet.permission_classes``.
    """

    def __init__(
        self,
        *,
        policy_engine: ResourcePolicyEngine,
        audit_signer: AuditChainSigner,
        introspection_extractor: Callable[[Any], IntrospectionResponse | None] | None = None,
        resource_extractor: Callable[[Any], ResourceMetadata] | None = None,
        action_scope_map: dict[str, str] | None = None,
        allow_delegated_create: bool = False,
    ) -> None:
        self._policy = policy_engine
        self._audit = audit_signer
        self._extract_introspection = introspection_extractor or self._default_introspection
        self._extract_resource = resource_extractor or self._default_resource
        self._action_scopes = dict(action_scope_map or DRF_ACTION_TO_SCOPE)
        self._allow_delegated_create = allow_delegated_create

    @classmethod
    def as_drf_permission_class(
        cls,
        *,
        policy_engine: ResourcePolicyEngine,
        audit_signer: AuditChainSigner,
        introspection_extractor: Callable[[Any], IntrospectionResponse | None] | None = None,
        resource_extractor: Callable[[Any], ResourceMetadata] | None = None,
        action_scope_map: dict[str, str] | None = None,
        allow_delegated_create: bool = False,
    ) -> Callable[[], LaSuiteDelegatedAgentPermission]:
        """Return a zero-arg DRF permission class subclass pre-bound to policy and audit signer."""

        class _BoundPermission(cls):  # type: ignore[valid-type, misc]
            def __init__(self) -> None:
                super().__init__(
                    policy_engine=policy_engine,
                    audit_signer=audit_signer,
                    introspection_extractor=introspection_extractor,
                    resource_extractor=resource_extractor,
                    action_scope_map=action_scope_map,
                    allow_delegated_create=allow_delegated_create,
                )

        _BoundPermission.__name__ = "BoundLaSuiteDelegatedAgentPermission"
        return _BoundPermission

    @staticmethod
    def _default_introspection(request: Any) -> IntrospectionResponse | None:
        raw = getattr(request, "wc_introspection", None)
        if raw is None:
            return None
        if isinstance(raw, IntrospectionResponse):
            return raw
        if isinstance(raw, dict):
            return IntrospectionResponse.model_validate(raw)
        return None

    @staticmethod
    def _default_resource(obj: Any) -> ResourceMetadata:
        if isinstance(obj, ResourceMetadata):
            return obj
        res_id = str(getattr(obj, "id", ""))
        title = str(getattr(obj, "title", ""))
        allowed = frozenset(str(s) for s in getattr(obj, "allowed_subjects", ()))
        # Fail closed when confidentiality or encryption_tier metadata is absent OR explicitly None.
        raw_conf = getattr(obj, "confidential", None)
        confidential = True if raw_conf is None else bool(raw_conf)
        raw_tier = getattr(obj, "encryption_tier", None)
        enc_tier = "e2ee" if raw_tier is None else str(raw_tier)
        return ResourceMetadata(
            resource_id=res_id,
            title=title,
            allowed_subjects=allowed,
            confidential=confidential,
            encryption_tier=enc_tier,
        )

    def _record_audit(
        self,
        *,
        decision: AuthorizationDecision,
        request: Any,
        resource_ref: str,
        required_scope: str,
        introspection: IntrospectionResponse | None,
    ) -> None:
        self._audit.record(
            decision="allow" if decision.allowed else "deny",
            reason=decision.audit_reason,
            method=str(getattr(request, "method", "GET")),
            resource_id_or_path=resource_ref,
            required_scope=required_scope,
            subject=introspection.sub if introspection else None,
            act=introspection.act if introspection else None,
            token_jti=introspection.jti if introspection else None,
        )

    def has_permission(self, request: _DrfRequestLike, view: _DrfViewLike) -> bool:
        """Validate token context, scope, and non-empty resource_ids binding (fail closed)."""
        action = getattr(view, "action", None)
        required_scope = self._action_scopes.get(action or "")
        if not required_scope:
            deny = AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="unsupported_action",
            )
            self._record_audit(
                decision=deny,
                request=request,
                resource_ref=f"/external_api/v1.0/documents/{action or 'unknown'}",
                required_scope="none",
                introspection=None,
            )
            return False

        introspection = self._extract_introspection(request)
        if introspection is None:
            deny = AuthorizationDecision(
                allowed=False,
                http_status=401,
                www_authenticate='Bearer error="invalid_token"',
                external_error="invalid_token",
                audit_reason="missing_introspection",
            )
            self._record_audit(
                decision=deny,
                request=request,
                resource_ref=f"/external_api/v1.0/documents/{action}",
                required_scope=required_scope,
                introspection=None,
            )
            return False

        decision = self._policy.validate_token_context(
            introspection, required_scope=required_scope
        )
        method = str(getattr(request, "method", "GET")).upper()
        # Shared DRF actions (e.g., `children` handling GET list & POST create) MUST NOT allow
        # mutating HTTP methods when mapped to a read-only scope or when delegated create is off.
        if (
            decision.allowed
            and method not in {"GET", "HEAD", "OPTIONS"}
            and required_scope.endswith((":list", ":retrieve"))
        ):
            decision = AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="method_scope_mismatch",
            )
        # Standard DRF create (and any action mapped to :create) fails closed unless opted in.
        if (
            decision.allowed
            and (action == "create" or required_scope.endswith(":create"))
            and not self._allow_delegated_create
        ):
            decision = AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="delegated_create_not_permitted",
            )

        # Fail closed on collection/create endpoints if delegation omits explicit resource_ids
        if decision.allowed and (
            introspection.wc_delegation is None or not introspection.wc_delegation.resource_ids
        ):
            decision = AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="missing_resource_binding",
            )

        request.wc_auth_outcome = LaSuitePermissionOutcome(  # type: ignore[attr-defined]
            decision=decision, required_scope=required_scope
        )
        # Audit every permission evaluation unconditionally (denials, collection, custom actions).
        self._record_audit(
            decision=decision,
            request=request,
            resource_ref=f"/external_api/v1.0/documents/{action}",
            required_scope=required_scope,
            introspection=introspection,
        )
        return decision.allowed

    def filter_authorized_resources(
        self,
        request: _DrfRequestLike,
        resources: Iterable[Any],
        *,
        required_scope: str = "docs:document:list",
    ) -> list[ResourceMetadata]:
        """Filter collection items before count/serialization (hides confidential/E2EE)."""
        introspection = self._extract_introspection(request)
        if introspection is None:
            return []
        decision = self._policy.validate_token_context(
            introspection, required_scope=required_scope
        )
        if not decision.allowed:
            return []
        metas = [self._extract_resource(item) for item in resources]
        return self._policy.filter_collection(introspection, metas, required_scope=required_scope)

    def has_object_permission(
        self, request: _DrfRequestLike, view: _DrfViewLike, obj: Any
    ) -> bool:
        """Enforce explicit resource_ids binding, confidential/E2EE denial, and live ACL."""
        action = getattr(view, "action", None)
        required_scope = self._action_scopes.get(action or "")
        metadata = self._extract_resource(obj)
        if not required_scope:
            deny = AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="unsupported_action",
            )
            self._record_audit(
                decision=deny,
                request=request,
                resource_ref=metadata.resource_id or "unknown",
                required_scope="none",
                introspection=None,
            )
            return False

        introspection = self._extract_introspection(request)
        if introspection is None:
            deny = AuthorizationDecision(
                allowed=False,
                http_status=401,
                www_authenticate='Bearer error="invalid_token"',
                external_error="invalid_token",
                audit_reason="missing_introspection",
            )
            self._record_audit(
                decision=deny,
                request=request,
                resource_ref=metadata.resource_id or "unknown",
                required_scope=required_scope,
                introspection=None,
            )
            return False
        decision = self._policy.evaluate_instance(
            introspection,
            required_scope=required_scope,
            resource_id=metadata.resource_id,
            resource=metadata,
        )
        method = str(getattr(request, "method", "GET")).upper()
        if (
            decision.allowed
            and method not in {"GET", "HEAD", "OPTIONS"}
            and required_scope.endswith((":list", ":retrieve"))
        ):
            decision = AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="method_scope_mismatch",
            )
        if (
            decision.allowed
            and (action == "create" or required_scope.endswith(":create"))
            and not self._allow_delegated_create
        ):
            decision = AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="delegated_create_not_permitted",
            )
        request.wc_auth_outcome = LaSuitePermissionOutcome(  # type: ignore[attr-defined]
            decision=decision, required_scope=required_scope
        )
        self._record_audit(
            decision=decision,
            request=request,
            resource_ref=metadata.resource_id,
            required_scope=required_scope,
            introspection=introspection,
        )
        return decision.allowed


class LaSuiteDocsLiveClient:
    """Real HTTP client for live La Suite Docs (/external_api/v1.0/documents/) + Menshen."""

    def __init__(
        self,
        *,
        menshen_base_url: str,
        docs_base_url: str,
        client_id: str,
        client_secret: str,
        timeout_seconds: float = 10.0,
        allow_insecure_loopback: bool = False,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._menshen = validate_service_base_url(
            menshen_base_url, allow_insecure_loopback=allow_insecure_loopback
        )
        self._docs = validate_service_base_url(
            docs_base_url, allow_insecure_loopback=allow_insecure_loopback
        )
        self._client_id = client_id
        self._basic_auth_header = format_oauth_basic_auth_header(client_id, client_secret)
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            timeout=timeout_seconds, follow_redirects=False, trust_env=False
        )

    def __repr__(self) -> str:
        return (
            f"LaSuiteDocsLiveClient(menshen={self._menshen!r}, docs={self._docs!r}, "
            f"client_id={self._client_id!r}, client_secret='***REDACTED***')"
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> LaSuiteDocsLiveClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def exchange_token(
        self,
        *,
        subject_token: str,
        actor_token: str,
        audience: str,
        scope: str,
        resource_ids: tuple[str, ...],
        requested_ttl: int | None = None,
        token_endpoint_path: str = "/auth/token/exchange/",  # noqa: S107
    ) -> TokenExchangeResponse:
        """Perform RFC 8693 Token Exchange against a live Menshen token endpoint."""
        if not resource_ids:
            raise ValueError("LaSuiteDocsLiveClient requires at least one explicit resource_id.")
        validated_ids = tuple(validate_document_id(r) for r in resource_ids)
        target_url = _validate_endpoint_path(self._menshen, token_endpoint_path)
        form: dict[str, str] = {
            "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
            "subject_token": subject_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_token": actor_token,
            "actor_token_type": TOKEN_TYPE_JWT,
            "audience": audience,
            "scope": scope,
            "resource_ids": " ".join(validated_ids),
        }
        if requested_ttl is not None:
            form["requested_ttl"] = str(requested_ttl)

        resp = self._client.post(
            target_url,
            data=form,
            headers={"Authorization": self._basic_auth_header},
            auth=_NO_CLIENT_AUTH,
            follow_redirects=False,
        )
        resp.raise_for_status()
        return TokenExchangeResponse.model_validate(resp.json())

    def list_documents(self, access_token: str) -> httpx.Response:
        """Call GET /external_api/v1.0/documents/ on live La Suite Docs."""
        target_url = _validate_endpoint_path(self._docs, "/external_api/v1.0/documents/")
        return self._client.get(
            target_url,
            headers={"Authorization": f"Bearer {access_token}"},
            auth=_NO_CLIENT_AUTH,
            follow_redirects=False,
        )

    def retrieve_document(self, access_token: str, doc_id: str) -> httpx.Response:
        """Call GET /external_api/v1.0/documents/{doc_id}/ on live La Suite Docs."""
        safe_id = validate_document_id(doc_id)
        target_url = _validate_endpoint_path(self._docs, f"/external_api/v1.0/documents/{safe_id}/")
        return self._client.get(
            target_url,
            headers={"Authorization": f"Bearer {access_token}"},
            auth=_NO_CLIENT_AUTH,
            follow_redirects=False,
        )

    def revoke_token(
        self,
        token: str,
        *,
        revoke_endpoint_path: str = "/auth/token/revoke/",
    ) -> httpx.Response:
        """Call RFC 7009 token revocation against Menshen."""
        target_url = _validate_endpoint_path(self._menshen, revoke_endpoint_path)
        return self._client.post(
            target_url,
            data={"token": token},
            headers={"Authorization": self._basic_auth_header},
            auth=_NO_CLIENT_AUTH,
            follow_redirects=False,
        )
