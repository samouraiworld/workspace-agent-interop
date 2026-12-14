"""Fail-closed resource-server authorization, monotonic cache, and collection filtering."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

from .attenuation import MAX_CLOCK_SKEW_SECONDS
from .models import IntrospectionResponse

DEFAULT_MAX_REVOCATION_LAG_SECONDS = 5


@dataclass(frozen=True)
class CacheEntry:
    """Cached introspection outcome anchored to monotonic request start time."""

    response: IntrospectionResponse
    expires_at_mono: float
    invalidation_epoch: int


class IntrospectionCache:
    """Thread-safe introspection cache immune to post-invalidation in-flight cache-fill races."""

    def __init__(
        self,
        *,
        max_ttl_seconds: float = DEFAULT_MAX_REVOCATION_LAG_SECONDS,
        mono_clock: Callable[[], float],
        wall_clock: Callable[[], int],
        max_entries: int = 4096,
    ) -> None:
        if max_ttl_seconds < 0:
            raise ValueError("max_ttl_seconds must be non-negative.")
        self._max_ttl = max_ttl_seconds
        self._mono_clock = mono_clock
        self._wall_clock = wall_clock
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._epoch = 0
        self._entries: dict[str, CacheEntry] = {}

    def current_epoch(self) -> int:
        with self._lock:
            return self._epoch

    def is_enabled(self) -> bool:
        return self._max_ttl > 0

    def mono_now(self) -> float:
        return self._mono_clock()

    def wall_now(self) -> int:
        return self._wall_clock()

    def begin_lookup(self, cache_key: str) -> tuple[IntrospectionResponse | None, float, int]:
        """Return (cached_response_or_None, started_mono, current_epoch)."""
        now_mono = self._mono_clock()
        with self._lock:
            entry = self._entries.get(cache_key)
            if entry is not None:
                if now_mono < entry.expires_at_mono and entry.invalidation_epoch == self._epoch:
                    return entry.response, now_mono, self._epoch
                del self._entries[cache_key]
            return None, now_mono, self._epoch

    def store_if_fresh(
        self,
        cache_key: str,
        response: IntrospectionResponse,
        *,
        started_mono: float,
        observed_epoch: int,
    ) -> bool:
        """Populate cache only if positive, unexpired, and no invalidation occurred in flight."""
        if self._max_ttl <= 0 or not response.active or response.exp is None:
            return False
        remaining_wall = response.exp - self._wall_clock()
        if remaining_wall <= 0:
            return False
        effective_ttl = min(self._max_ttl, float(remaining_wall))
        expires_at_mono = started_mono + effective_ttl
        now_mono = self._mono_clock()
        if now_mono >= expires_at_mono:
            return False
        with self._lock:
            if observed_epoch != self._epoch:
                return False
            expired_keys = [k for k, v in self._entries.items() if now_mono >= v.expires_at_mono]
            for k in expired_keys:
                del self._entries[k]
            if len(self._entries) >= self._max_entries and cache_key not in self._entries:
                oldest = next(iter(self._entries))
                del self._entries[oldest]
            self._entries[cache_key] = CacheEntry(
                response=response,
                expires_at_mono=expires_at_mono,
                invalidation_epoch=self._epoch,
            )
            return True

    def invalidate_all(self) -> int:
        """Advance invalidation epoch and evict all cached entries atomically."""
        with self._lock:
            self._epoch += 1
            self._entries.clear()
            return self._epoch


@dataclass(frozen=True)
class ResourceMetadata:
    """Live resource state inspected by the target resource server."""

    resource_id: str
    title: str
    allowed_subjects: frozenset[str]
    confidential: bool = False
    encryption_tier: str = "standard"


@dataclass(frozen=True)
class AuthorizationDecision:
    """Result of evaluating a delegated agent call against resource server invariants."""

    allowed: bool
    http_status: int
    www_authenticate: str | None
    external_error: str | None
    audit_reason: str


class ResourcePolicyEngine:
    """Enforces RFC 6750 errors, confidential refusal, live ACLs, and collection filtering."""

    def __init__(
        self,
        *,
        self_audience: str,
        wall_clock: Callable[[], int],
    ) -> None:
        self._self_audience = self_audience
        self._wall_clock = wall_clock

    def validate_token_context(
        self,
        introspection: IntrospectionResponse,
        *,
        required_scope: str,
    ) -> AuthorizationDecision:
        """Validate active token, time bounds, audience, delegation claims, and scope."""
        now = self._wall_clock()
        if not introspection.active:
            return AuthorizationDecision(
                allowed=False,
                http_status=401,
                www_authenticate='Bearer error="invalid_token"',
                external_error="invalid_token",
                audit_reason="token_inactive_or_revoked",
            )
        if (
            introspection.exp is None
            or introspection.exp <= now
            or (introspection.nbf is not None and introspection.nbf > now + MAX_CLOCK_SKEW_SECONDS)
        ):
            return AuthorizationDecision(
                allowed=False,
                http_status=401,
                www_authenticate='Bearer error="invalid_token"',
                external_error="invalid_token",
                audit_reason="token_expired_or_not_yet_valid",
            )
        if introspection.aud != self._self_audience:
            return AuthorizationDecision(
                allowed=False,
                http_status=401,
                www_authenticate='Bearer error="invalid_token"',
                external_error="invalid_token",
                audit_reason="invalid_audience",
            )
        if (
            not introspection.sub
            or introspection.act is None
            or introspection.wc_delegation is None
            or introspection.wc_delegation.confidential_access != "denied"
        ):
            return AuthorizationDecision(
                allowed=False,
                http_status=401,
                www_authenticate='Bearer error="invalid_token"',
                external_error="invalid_token",
                audit_reason="incomplete_delegation_claims",
            )
        granted_scopes = set((introspection.scope or "").split())
        if required_scope not in granted_scopes:
            return AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=f'Bearer error="insufficient_scope", scope="{required_scope}"',
                external_error="insufficient_scope",
                audit_reason="insufficient_scope",
            )
        return AuthorizationDecision(
            allowed=True,
            http_status=200,
            www_authenticate=None,
            external_error=None,
            audit_reason="token_context_valid",
        )

    def evaluate_instance(
        self,
        introspection: IntrospectionResponse,
        *,
        required_scope: str,
        resource_id: str,
        resource: ResourceMetadata | None,
    ) -> AuthorizationDecision:
        """Evaluate access to a single resource instance with uniform non-oracle 403 refusals."""
        base = self.validate_token_context(introspection, required_scope=required_scope)
        if not base.allowed:
            return base

        assert introspection.sub is not None and introspection.wc_delegation is not None

        # Instance binding check (fail closed when delegation lacks explicit resource bindings)
        delegated_ids = introspection.wc_delegation.resource_ids
        if not delegated_ids or resource_id not in delegated_ids:
            return AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="resource_out_of_scope",
            )

        # Uniform non-oracle refusal for missing, revoked ACL, or confidential/E2EE resources
        if resource is None:
            return AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="resource_not_found",
            )
        if resource.confidential or resource.encryption_tier != "standard":
            return AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="confidential_resource_denied",
            )
        if introspection.sub not in resource.allowed_subjects:
            return AuthorizationDecision(
                allowed=False,
                http_status=403,
                www_authenticate=None,
                external_error="access_denied",
                audit_reason="subject_access_revoked",
            )

        return AuthorizationDecision(
            allowed=True,
            http_status=200,
            www_authenticate=None,
            external_error=None,
            audit_reason="authorized",
        )

    def filter_collection(
        self,
        introspection: IntrospectionResponse,
        items: list[ResourceMetadata],
        *,
        required_scope: str = "docs:document:list",
    ) -> list[ResourceMetadata]:
        """Filter collection rows before pagination, counts, or serialization (fail closed)."""
        decision = self.validate_token_context(introspection, required_scope=required_scope)
        if not decision.allowed or not introspection.sub or introspection.wc_delegation is None:
            return []
        delegated_ids = set(introspection.wc_delegation.resource_ids)
        if not delegated_ids:
            return []
        visible: list[ResourceMetadata] = []
        for item in items:
            if item.confidential or item.encryption_tier != "standard":
                continue
            if introspection.sub not in item.allowed_subjects:
                continue
            if item.resource_id not in delegated_ids:
                continue
            visible.append(item)
        return visible
