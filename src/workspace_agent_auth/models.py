"""Pydantic v2 wire models aligned with RFC 8693, RFC 7662, RFC 7009, and La Suite Menshen."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"  # noqa: S105
TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105
TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"  # noqa: S105

# Matches La Suite Menshen <service>:<resource>:<action> (e.g. docs:document:retrieve)
# and legacy action:<resource>:<verb> when explicitly enabled by profile.
_SERVICE_SCOPE_RE = re.compile(r"\A[a-z0-9_-]+:[a-z0-9_-]+:[a-z0-9_-]+\Z")
_RESOURCE_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{1,128}\Z")

MAX_AGENT_TTL_SECONDS = 300
MAX_DELEGATION_DEPTH = 2


def validate_scope(scope: str) -> str:
    """Validate a single <service>:<resource>:<action> scope string."""
    if not _SERVICE_SCOPE_RE.match(scope):
        raise ValueError(
            f"Invalid scope {scope!r}: expected '<service>:<resource>:<action>' lowercase grammar."
        )
    return scope


def parse_scopes(raw: str) -> tuple[str, ...]:
    """Parse space-separated scopes into a deduplicated, order-preserving tuple."""
    parts = [token for token in raw.split() if token]
    if not parts:
        raise ValueError("Scope string must contain at least one scope.")
    seen: set[str] = set()
    ordered: list[str] = []
    for item in parts:
        validate_scope(item)
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return tuple(ordered)


def parse_resource_ids(raw: str | None) -> tuple[str, ...]:
    """Parse optional space-separated resource UUID/IDs into a deduplicated tuple."""
    if raw is None or not raw.strip():
        return ()
    seen: set[str] = set()
    ordered: list[str] = []
    for item in raw.split():
        if not _RESOURCE_ID_RE.match(item):
            raise ValueError(f"Invalid resource_id {item!r}.")
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return tuple(ordered)


class MayActClaim(BaseModel):
    """RFC 8693 Section 4.4 may_act authorized actor claim."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sub: str = Field(min_length=1, max_length=256)
    iss: str | None = Field(default=None, min_length=1, max_length=256)


class ActorClaim(BaseModel):
    """RFC 8693 Section 4.1 nested act claim (outermost = current actor)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    iss: str = Field(min_length=1, max_length=256)
    sub: str = Field(min_length=1, max_length=256)
    act: ActorClaim | None = None

    def to_ordered_chain(self) -> list[str]:
        """Flatten nested act claims with outermost actor at index 0."""
        chain: list[str] = [f"{self.iss}#{self.sub}"]
        cursor = self.act
        while cursor is not None:
            chain.append(f"{cursor.iss}#{cursor.sub}")
            cursor = cursor.act
        return chain


class DelegationMetadata(BaseModel):
    """Workspace Commons v0.1 delegation policy claim carried by introspection."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal["0.1"] = "0.1"
    delegation_depth: int = Field(ge=1, le=MAX_DELEGATION_DEPTH)
    resource_ids: tuple[str, ...] = ()
    confidential_access: Literal["denied"] = "denied"


class TokenExchangeRequest(BaseModel):
    """RFC 8693 Token Exchange form request aligned with Menshen."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    grant_type: str
    subject_token: str = Field(min_length=1)
    subject_token_type: str
    actor_token: str = Field(min_length=1)
    actor_token_type: str
    audience: str = Field(min_length=1, max_length=256)
    scope: str = Field(min_length=1)
    resource_ids: str | None = None
    requested_ttl: int | None = None

    @field_validator("audience")
    @classmethod
    def _single_audience(cls, value: str) -> str:
        if any(ch.isspace() for ch in value) or "," in value:
            raise ValueError("Exactly one target audience is permitted in v0.1.")
        return value


class TokenExchangeResponse(BaseModel):
    """RFC 8693 Section 2.2.1 Token Exchange response."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    access_token: str
    issued_token_type: str = TOKEN_TYPE_ACCESS
    token_type: Literal["Bearer"] = "Bearer"  # noqa: S105
    expires_in: int = Field(ge=1, le=MAX_AGENT_TTL_SECONDS)
    scope: str


class IntrospectionResponse(BaseModel):
    """RFC 7662 Token Introspection response with Workspace Commons delegation claims."""

    # Tolerate standard extra RFC 7662 fields (e.g. iss, username, token_type) from real servers.
    model_config = ConfigDict(frozen=True, extra="ignore")

    active: bool
    sub: str | None = None
    aud: str | None = None
    scope: str | None = None
    exp: int | None = None
    iat: int | None = None
    nbf: int | None = None
    jti: str | None = None
    client_id: str | None = None
    act: ActorClaim | None = None
    wc_delegation: DelegationMetadata | None = None


class OAuthError(BaseModel):
    """RFC 6749 Section 5.2 error body."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    error: str
    error_description: str | None = None


class AuditEvent(BaseModel):
    """Hash-chained, Ed25519-signed agent decision audit record (wc.agent.audit.v0.1)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_id: Literal["wc.agent.audit.v0.1"] = Field(default="wc.agent.audit.v0.1", alias="schema")
    seq: int = Field(ge=1)
    prev_hash_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    event_id: str = Field(min_length=1, max_length=128)
    occurred_at: str = Field(min_length=20, max_length=32)
    decision: Literal["allow", "deny"]
    reason: str = Field(min_length=1, max_length=128)
    subject_pseudonym: str | None = None
    actor_chain: list[str] | None = None
    audience: str = Field(min_length=1, max_length=256)
    method: str = Field(min_length=1, max_length=16)
    resource_ref: str = Field(min_length=1, max_length=256)
    required_scope: str = Field(min_length=1, max_length=128)
    token_jti: str | None = None
    kid: str = Field(min_length=1, max_length=128)
    sig_ed25519: str = Field(min_length=1, max_length=256)
