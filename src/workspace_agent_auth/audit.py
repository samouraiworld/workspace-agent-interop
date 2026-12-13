"""Hash-chained, Ed25519-signed, privacy-preserving agent audit log (wc.agent.audit.v0.1)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .jcs import canonicalize
from .models import ActorClaim, AuditEvent

AUDIT_DOMAIN_PREFIX = b"wc-agent-audit-v0.1:"
GENESIS_PREV_HASH = "0" * 64


class AuditSinkUnavailableError(RuntimeError):
    """Raised when durable audit persistence fails (must trigger fail-closed 503)."""


class AuditVerificationError(ValueError):
    """Raised when an audit chain fails integrity, sequence, key trust, or signature checks."""


class AuditSink(Protocol):
    """Durable append-only audit sink contract."""

    def append(self, event: AuditEvent) -> None: ...

    def list_events(self) -> list[AuditEvent]: ...


class InMemoryAuditSink:
    """Thread-safe audit sink for local harnesses and tests, with injectable failure hook."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: list[AuditEvent] = []
        self.fail_writes: bool = False

    def append(self, event: AuditEvent) -> None:
        with self._lock:
            if self.fail_writes:
                raise AuditSinkUnavailableError("Simulated durable audit sink outage.")
            self._events.append(event)

    def list_events(self) -> list[AuditEvent]:
        with self._lock:
            return list(self._events)


class TrustedKeyRegistry:
    """Issuer/audience-scoped registry of trusted Ed25519 verification keys."""

    def __init__(self, keys: dict[tuple[str, str], Ed25519PublicKey] | None = None) -> None:
        self._keys: dict[tuple[str, str], Ed25519PublicKey] = dict(keys or {})

    def register(self, audience: str, kid: str, public_key: Ed25519PublicKey) -> None:
        self._keys[(audience, kid)] = public_key

    def resolve(self, audience: str, kid: str) -> Ed25519PublicKey | None:
        return self._keys.get((audience, kid))


def pseudonymize_identifier(salt: bytes, prefix: str, raw_value: str) -> str:
    """Derive a GDPR-friendly irreversible pseudonym for append-only audit logs."""
    if len(salt) < 16:
        raise ValueError("Pseudonymization salt must be at least 16 bytes.")
    digest = hmac.new(salt, f"{prefix}:{raw_value}".encode(), hashlib.sha256).hexdigest()
    return f"{prefix}_{digest[:16]}"


def _event_payload_for_signing(event_dict: dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in event_dict.items() if k != "sig_ed25519"}
    return AUDIT_DOMAIN_PREFIX + canonicalize(unsigned)


def _event_chain_hash(event: AuditEvent) -> str:
    raw = event.model_dump(by_alias=True, exclude_none=True)
    return hashlib.sha256(canonicalize(raw)).hexdigest()


class AuditChainSigner:
    """Thread-safe hash-chained Ed25519 audit emitter with fail-closed sink enforcement."""

    def __init__(
        self,
        *,
        audience: str,
        kid: str,
        private_key: Ed25519PrivateKey,
        pseudonym_salt: bytes,
        sink: AuditSink,
    ) -> None:
        self._audience = audience
        self._kid = kid
        self._private_key = private_key
        self._pseudonym_salt = pseudonym_salt
        self._sink = sink
        self._lock = threading.Lock()
        existing = sink.list_events()
        if existing:
            self._seq = existing[-1].seq
            self._prev_hash = _event_chain_hash(existing[-1])
        else:
            self._seq = 0
            self._prev_hash = GENESIS_PREV_HASH

    def head_checkpoint(self) -> tuple[int, str]:
        """Return authenticated (seq, head_hash) checkpoint to detect tail truncation."""
        with self._lock:
            return (self._seq, self._prev_hash)

    def record(
        self,
        *,
        decision: Literal["allow", "deny"],
        reason: str,
        method: str,
        resource_id_or_path: str,
        required_scope: str,
        subject: str | None = None,
        act: ActorClaim | None = None,
        token_jti: str | None = None,
        occurred_at: str | None = None,
    ) -> AuditEvent:
        ts = occurred_at or datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        subject_pseudo = (
            pseudonymize_identifier(self._pseudonym_salt, "usr", subject)
            if subject is not None
            else None
        )
        resource_ref = pseudonymize_identifier(self._pseudonym_salt, "res", resource_id_or_path)
        raw_chain = act.to_ordered_chain() if act is not None else None
        actor_chain = (
            [
                pseudonymize_identifier(self._pseudonym_salt, "act", entry)
                if "@" in entry
                else entry
                for entry in raw_chain
            ]
            if raw_chain is not None
            else None
        )

        with self._lock:
            next_seq = self._seq + 1
            prev_hash = self._prev_hash
            event_id = f"evt_{secrets.token_hex(12)}"

            unsigned: dict[str, Any] = {
                "schema": "wc.agent.audit.v0.1",
                "seq": next_seq,
                "prev_hash_sha256": prev_hash,
                "event_id": event_id,
                "occurred_at": ts,
                "decision": decision,
                "reason": reason,
                "audience": self._audience,
                "method": method,
                "resource_ref": resource_ref,
                "required_scope": required_scope,
                "kid": self._kid,
            }
            if subject_pseudo is not None:
                unsigned["subject_pseudonym"] = subject_pseudo
            if actor_chain is not None:
                unsigned["actor_chain"] = actor_chain
            if token_jti is not None:
                unsigned["token_jti"] = token_jti

            sig_bytes = self._private_key.sign(_event_payload_for_signing(unsigned))
            unsigned["sig_ed25519"] = (
                base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")
            )
            event = AuditEvent.model_validate(unsigned)

            # Persist BEFORE advancing chain state so sink failure leaves state consistent.
            self._sink.append(event)
            self._seq = next_seq
            self._prev_hash = _event_chain_hash(event)
            return event


def verify_audit_chain(
    events: list[AuditEvent],
    registry: TrustedKeyRegistry,
    *,
    expected_head: tuple[int, str] | None = None,
    expected_audience: str | None = None,
) -> int:
    """Verify sequence continuity, prev_hash links, key trust, Ed25519 sigs, and head checkpoint."""
    expected_seq = 1
    expected_prev = GENESIS_PREV_HASH

    for event in events:
        if expected_audience is not None and event.audience != expected_audience:
            raise AuditVerificationError(
                f"Unexpected audit audience at seq {event.seq}: "
                f"expected {expected_audience!r}, got {event.audience!r}."
            )
        if event.seq != expected_seq:
            raise AuditVerificationError(
                f"Audit sequence gap or reorder: expected seq {expected_seq}, got {event.seq}."
            )
        if event.prev_hash_sha256 != expected_prev:
            raise AuditVerificationError(
                f"Broken hash chain at seq {event.seq}: expected prev_hash {expected_prev}."
            )
        pubkey = registry.resolve(event.audience, event.kid)
        if pubkey is None:
            raise AuditVerificationError(
                f"Untrusted signing key for audience={event.audience!r}, kid={event.kid!r}."
            )

        raw_dict = event.model_dump(by_alias=True, exclude_none=True)
        sig_b64 = raw_dict["sig_ed25519"]
        padding = "=" * (-len(sig_b64) % 4)
        try:
            sig_bytes = base64.urlsafe_b64decode((sig_b64 + padding).encode("ascii"))
        except ValueError as exc:
            raise AuditVerificationError(
                f"Malformed signature encoding at seq {event.seq}."
            ) from exc

        try:
            pubkey.verify(sig_bytes, _event_payload_for_signing(raw_dict))
        except InvalidSignature as exc:
            raise AuditVerificationError(f"Invalid Ed25519 signature at seq {event.seq}.") from exc

        expected_prev = _event_chain_hash(event)
        expected_seq += 1

    if expected_head is not None:
        exp_seq, exp_hash = expected_head
        if (expected_seq - 1, expected_prev) != (exp_seq, exp_hash):
            raise AuditVerificationError(
                f"Audit tail truncation detected: expected head ({exp_seq}, {exp_hash[:12]}), "
                f"got ({expected_seq - 1}, {expected_prev[:12]})."
            )

    return len(events)
