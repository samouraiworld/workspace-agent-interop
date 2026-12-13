"""Strict RFC 8693 token attenuation, signed actor JWT verification, and cascade binding."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .jcs import JcsError, loads_strict
from .models import (
    GRANT_TYPE_TOKEN_EXCHANGE,
    MAX_AGENT_TTL_SECONDS,
    MAX_DELEGATION_DEPTH,
    TOKEN_TYPE_ACCESS,
    TOKEN_TYPE_JWT,
    ActorClaim,
    DelegationMetadata,
    MayActClaim,
    TokenExchangeRequest,
    parse_resource_ids,
    parse_scopes,
)

MAX_CLOCK_SKEW_SECONDS = 5
MAX_ACTOR_JWT_TTL_SECONDS = 300
MAX_ACTOR_JWT_BYTES = 16_384


class AttenuationError(Exception):
    """RFC 6749/8693 structured rejection during token exchange."""

    def __init__(self, error: str, description: str, status_code: int = 400) -> None:
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        self.status_code = status_code


_B64URL_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    if not raw or not _B64URL_RE.fullmatch(raw):
        raise AttenuationError("invalid_request", "Malformed base64url segment in JWT.")
    padding = "=" * (-len(raw) % 4)
    try:
        decoded = base64.urlsafe_b64decode((raw + padding).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise AttenuationError("invalid_request", "Malformed base64url segment in JWT.") from exc
    if _b64url_encode(decoded) != raw:
        raise AttenuationError("invalid_request", "Non-canonical base64url segment in JWT.")
    return decoded


def sign_eddsa_jwt(
    *,
    header_kid: str,
    claims: dict[str, Any],
    private_key: Ed25519PrivateKey,
) -> str:
    """Create a compact EdDSA (Ed25519) JWT for actor_token or subject_token testing."""
    header = {"alg": "EdDSA", "typ": "JWT", "kid": header_kid}
    head_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    body_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{head_b64}.{body_b64}".encode("ascii")
    sig_b64 = _b64url_encode(private_key.sign(signing_input))
    return f"{head_b64}.{body_b64}.{sig_b64}"


def token_lookup_key(pepper: bytes, token: str) -> str:
    """Compute indexed HMAC-SHA256 lookup key for a bearer token without storing plaintext."""
    if len(pepper) < 16:
        raise ValueError("Token lookup pepper must be at least 16 bytes.")
    return hmac.new(pepper, token.encode("utf-8"), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class VerifiedActor:
    """Cryptographically verified acting agent principal."""

    iss: str
    sub: str
    jti: str
    exp: int


class ReplayStore(Protocol):
    """Atomic JTI replay-protection store interface for multi-worker deployments."""

    def check_and_mark(self, replay_key: tuple[str, str], *, exp: int, now: int) -> None:
        """Record (iss, jti) or raise AttenuationError on replay / capacity exhaustion."""


class _InMemoryReplayStore:
    """Single-process bounded JTI store. Multi-worker deployments must inject a shared store."""

    def __init__(self, *, max_entries: int = 4096) -> None:
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._seen_jtis: dict[tuple[str, str], int] = {}

    def check_and_mark(self, replay_key: tuple[str, str], *, exp: int, now: int) -> None:
        with self._lock:
            expired = [k for k, v in self._seen_jtis.items() if v <= now - MAX_CLOCK_SKEW_SECONDS]
            for k in expired:
                del self._seen_jtis[k]
            if replay_key in self._seen_jtis:
                raise AttenuationError("invalid_request", "Replayed actor_token jti rejected.")
            if len(self._seen_jtis) >= self._max_entries:
                # Fail closed rather than evicting unexpired JTIs (prevents LRU replay bypass).
                raise AttenuationError(
                    "temporarily_unavailable",
                    "Actor replay-protection store is at capacity.",
                    status_code=503,
                )
            self._seen_jtis[replay_key] = exp


class ActorJwtVerifier:
    """Verifies signed EdDSA actor_token JWTs with atomic, fail-closed jti replay guard.

    Uses an in-memory bounded replay store by default (single-process reference mode).
    Multi-worker production deployments must inject a shared atomic ``replay_store``.
    """

    def __init__(
        self,
        *,
        expected_audience: str,
        trusted_keys: dict[tuple[str, str], Ed25519PublicKey],
        clock: Callable[[], int],
        max_replay_entries: int = 4096,
        max_actor_ttl_seconds: int = MAX_ACTOR_JWT_TTL_SECONDS,
        replay_store: ReplayStore | None = None,
    ) -> None:
        self._expected_audience = expected_audience
        self._trusted_keys = dict(trusted_keys)
        self._clock = clock
        self._max_actor_ttl = max_actor_ttl_seconds
        self._replay_store: ReplayStore = replay_store or _InMemoryReplayStore(
            max_entries=max_replay_entries
        )

    def verify(self, raw_jwt: str) -> VerifiedActor:
        if len(raw_jwt.encode("utf-8", errors="replace")) > MAX_ACTOR_JWT_BYTES:
            raise AttenuationError("invalid_request", "actor_token exceeds maximum allowed size.")
        parts = raw_jwt.split(".")
        if len(parts) != 3:
            raise AttenuationError("invalid_request", "actor_token must be a compact signed JWT.")
        head_b64, body_b64, sig_b64 = parts
        try:
            header = loads_strict(_b64url_decode(head_b64), max_bytes=MAX_ACTOR_JWT_BYTES)
            claims = loads_strict(_b64url_decode(body_b64), max_bytes=MAX_ACTOR_JWT_BYTES)
        except JcsError as exc:
            raise AttenuationError("invalid_request", f"Malformed actor_token JSON: {exc}") from exc

        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise AttenuationError(
                "invalid_request", "actor_token header and claims must be objects."
            )
        if header.get("alg") != "EdDSA":
            raise AttenuationError("invalid_request", "actor_token must use EdDSA algorithm.")
        if "crit" in header:
            raise AttenuationError(
                "invalid_request",
                "Unsupported critical JWS header parameter ('crit') per RFC 7515 section 4.1.11.",
            )
        kid = header.get("kid")
        iss = claims.get("iss")
        sub = claims.get("sub")
        aud = claims.get("aud")
        exp = claims.get("exp")
        nbf = claims.get("nbf")
        jti = claims.get("jti")

        if not all(isinstance(x, str) and x for x in (kid, iss, sub, jti)):
            raise AttenuationError(
                "invalid_request", "actor_token requires non-empty kid, iss, sub, and jti."
            )
        assert isinstance(kid, str) and isinstance(iss, str)
        assert isinstance(sub, str) and isinstance(jti, str)

        pubkey = self._trusted_keys.get((iss, kid))
        if pubkey is None:
            raise AttenuationError("invalid_request", "Untrusted actor_token issuer or kid.")

        sig = _b64url_decode(sig_b64)
        signing_input = f"{head_b64}.{body_b64}".encode("ascii")
        try:
            pubkey.verify(sig, signing_input)
        except InvalidSignature as exc:
            raise AttenuationError("invalid_request", "Invalid actor_token signature.") from exc

        if aud != self._expected_audience:
            raise AttenuationError("invalid_request", "actor_token audience mismatch.")

        now = self._clock()
        if not isinstance(exp, int) or isinstance(exp, bool) or exp <= now - MAX_CLOCK_SKEW_SECONDS:
            raise AttenuationError("invalid_request", "actor_token is expired or missing exp.")
        if exp - now > self._max_actor_ttl + MAX_CLOCK_SKEW_SECONDS:
            raise AttenuationError(
                "invalid_request",
                f"actor_token lifetime exceeds maximum of {self._max_actor_ttl} seconds.",
            )
        if nbf is not None and (
            not isinstance(nbf, int) or isinstance(nbf, bool) or nbf > now + MAX_CLOCK_SKEW_SECONDS
        ):
            raise AttenuationError("invalid_request", "actor_token is not yet valid (nbf).")

        replay_key = (iss, jti)
        self._replay_store.check_and_mark(replay_key, exp=exp, now=now)

        return VerifiedActor(iss=iss, sub=sub, jti=jti, exp=exp)


@dataclass(frozen=True)
class SubjectResolutionConfig:
    """Normative sources for resolving S_human from a verified human subject_token."""

    role_scope_map: dict[tuple[str, str], frozenset[str]] = field(default_factory=dict)
    trust_signed_workspace_scopes_claim: bool = True


@dataclass(frozen=True)
class VerifiedSubject:
    """Verified human or parent-agent subject_token context."""

    iss: str
    sub: str
    exp: int
    consent_exp: int
    token_hash: str
    oidc_scopes_or_roles: frozenset[str] = frozenset()
    signed_workspace_scopes: frozenset[str] = frozenset()
    may_act: MayActClaim | None = None
    # Optional consent-bound resource UUID allowlist (enforces instance-level consent scope).
    consent_resource_ids: tuple[str, ...] = ()
    parent_delegation_depth: int = 0
    parent_act: ActorClaim | None = None
    parent_resource_ids: tuple[str, ...] = ()
    parent_audience: str | None = None
    parent_granted_scopes: frozenset[str] = frozenset()


@dataclass(frozen=True)
class ExchangePolicyRule:
    """Administrator-configured source -> target service exchange rule."""

    source_service: str
    target_audience: str
    allowed_scopes: frozenset[str]
    max_ttl_seconds: int = MAX_AGENT_TTL_SECONDS
    require_may_act: bool = False


@dataclass(frozen=True)
class MintedDelegation:
    """Minted exchanged token metadata (access_token is never stored in persistent registry)."""

    access_token: str
    token_hash: str
    parent_token_hash: str
    jti: str
    sub: str
    aud: str
    scopes: tuple[str, ...]
    iat: int
    nbf: int
    exp: int
    expires_in: int
    client_id: str
    act: ActorClaim
    delegation: DelegationMetadata


class AttenuationEngine:
    """Pure, deterministic RFC 8693 attenuation engine enforcing spec/v0.1.md invariants."""

    def __init__(
        self,
        *,
        rules: list[ExchangePolicyRule],
        subject_resolution: SubjectResolutionConfig,
        actor_verifier: ActorJwtVerifier,
        token_pepper: bytes,
        clock: Callable[[], int],
    ) -> None:
        self._rules: dict[tuple[str, str], ExchangePolicyRule] = {
            (r.source_service, r.target_audience): r for r in rules
        }
        self._subject_resolution = subject_resolution
        self._actor_verifier = actor_verifier
        self._token_pepper = token_pepper
        self._clock = clock

    def resolve_human_scopes(self, subject: VerifiedSubject) -> frozenset[str]:
        """Resolve S_human deterministically from parent token or configured IdP/policy sources."""
        if subject.parent_delegation_depth > 0:
            return subject.parent_granted_scopes

        resolved: set[str] = set()
        if self._subject_resolution.trust_signed_workspace_scopes_claim:
            resolved.update(subject.signed_workspace_scopes)
        for token_role in subject.oidc_scopes_or_roles:
            mapped = self._subject_resolution.role_scope_map.get((subject.iss, token_role))
            if mapped:
                resolved.update(mapped)
        return frozenset(resolved)

    def exchange(
        self,
        *,
        source_service: str,
        request: TokenExchangeRequest,
        subject: VerifiedSubject,
    ) -> MintedDelegation:
        if request.grant_type != GRANT_TYPE_TOKEN_EXCHANGE:
            raise AttenuationError("unsupported_grant_type", "Unsupported grant_type.")
        if request.subject_token_type not in {TOKEN_TYPE_ACCESS, TOKEN_TYPE_JWT}:
            raise AttenuationError("invalid_request", "Unsupported subject_token_type.")
        if request.actor_token_type != TOKEN_TYPE_JWT:
            raise AttenuationError(
                "invalid_request",
                "v0.1 requires actor_token_type urn:ietf:params:oauth:token-type:jwt.",
            )

        rule = self._rules.get((source_service, request.audience))
        if rule is None:
            raise AttenuationError(
                "invalid_target", "Target audience is not authorized for this service."
            )

        now = self._clock()
        if subject.exp <= now or subject.consent_exp <= now:
            raise AttenuationError("invalid_request", "Subject token or consent has expired.")

        actor = self._actor_verifier.verify(request.actor_token)

        if subject.may_act is not None:
            if subject.may_act.sub != actor.sub or (
                subject.may_act.iss is not None and subject.may_act.iss != actor.iss
            ):
                raise AttenuationError(
                    "invalid_request", "Actor is not authorized by may_act claim."
                )
        elif rule.require_may_act:
            raise AttenuationError(
                "invalid_request", "Policy requires explicit may_act authorization."
            )

        next_depth = subject.parent_delegation_depth + 1
        if next_depth > MAX_DELEGATION_DEPTH:
            raise AttenuationError("invalid_request", "Delegation depth exceeds v0.1 maximum of 2.")

        if subject.parent_delegation_depth > 0:
            if not subject.parent_audience:
                raise AttenuationError(
                    "invalid_request",
                    "Depth-2 delegation requires an explicit parent_audience binding.",
                )
            if subject.parent_audience != request.audience:
                raise AttenuationError(
                    "invalid_target", "Depth-2 delegation cannot pivot across target audiences."
                )

        try:
            requested_scopes = parse_scopes(request.scope)
        except ValueError as exc:
            raise AttenuationError("invalid_scope", str(exc)) from exc

        s_human = self.resolve_human_scopes(subject)
        effective_allowed = s_human & rule.allowed_scopes
        if not set(requested_scopes).issubset(effective_allowed):
            raise AttenuationError(
                "invalid_scope",
                "Requested scope exceeds human entitlements or service exchange rule.",
            )

        try:
            requested_resources = parse_resource_ids(request.resource_ids)
        except ValueError as exc:
            raise AttenuationError("invalid_request", str(exc)) from exc

        # Enforce consent-level resource_ids when bound on human subject
        if subject.consent_resource_ids and (
            not requested_resources
            or not set(requested_resources).issubset(set(subject.consent_resource_ids))
        ):
            raise AttenuationError(
                "invalid_request",
                "Requested resource_ids exceed human consent scope.",
            )

        if not requested_resources:
            raise AttenuationError(
                "invalid_request",
                "Delegation requests must bind at least one explicit resource_id.",
            )

        if subject.parent_delegation_depth > 0:
            if not subject.parent_resource_ids:
                raise AttenuationError(
                    "invalid_request",
                    "Depth-2 delegation requires non-empty parent_resource_ids.",
                )
            if not set(requested_resources).issubset(set(subject.parent_resource_ids)):
                raise AttenuationError(
                    "invalid_request",
                    "Depth-2 resource_ids must be a non-empty subset of parent resource_ids.",
                )

        t_max = min(rule.max_ttl_seconds, MAX_AGENT_TTL_SECONDS)
        if request.requested_ttl is not None:
            if request.requested_ttl <= 0 or request.requested_ttl > t_max:
                raise AttenuationError(
                    "invalid_request", f"requested_ttl must be between 1 and {t_max} seconds."
                )
            desired_ttl = request.requested_ttl
        else:
            desired_ttl = t_max

        exp_agent = min(now + desired_ttl, now + t_max, subject.exp, subject.consent_exp, actor.exp)
        expires_in = exp_agent - now
        if expires_in < 1:
            raise AttenuationError(
                "invalid_request", "Remaining subject or consent lifetime too short."
            )

        act_claim = ActorClaim(iss=actor.iss, sub=actor.sub, act=subject.parent_act)
        delegation = DelegationMetadata(
            version="0.1",
            delegation_depth=next_depth,
            resource_ids=requested_resources,
            confidential_access="denied",
        )

        access_token = f"wc_agt_{secrets.token_urlsafe(32)}"
        t_hash = token_lookup_key(self._token_pepper, access_token)
        jti = f"jti_{secrets.token_hex(16)}"

        return MintedDelegation(
            access_token=access_token,
            token_hash=t_hash,
            parent_token_hash=subject.token_hash,
            jti=jti,
            sub=subject.sub,
            aud=request.audience,
            scopes=requested_scopes,
            iat=now,
            nbf=now,
            exp=exp_agent,
            expires_in=expires_in,
            client_id=source_service,
            act=act_claim,
            delegation=delegation,
        )
