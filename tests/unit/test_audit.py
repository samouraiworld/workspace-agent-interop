"""Tests for hash-chained Ed25519 audit logs, tamper detection, and fail-closed sink outage."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from workspace_agent_auth.audit import (
    AuditChainSigner,
    AuditSinkUnavailableError,
    AuditVerificationError,
    InMemoryAuditSink,
    TrustedKeyRegistry,
    verify_audit_chain,
)
from workspace_agent_auth.models import ActorClaim


def test_audit_chain_verifies_pseudonymizes_pii_and_detects_tampering() -> None:
    key = Ed25519PrivateKey.generate()
    sink = InMemoryAuditSink()
    registry = TrustedKeyRegistry({("lasuite-docs", "k1"): key.public_key()})
    signer = AuditChainSigner(
        audience="lasuite-docs",
        kid="k1",
        private_key=key,
        pseudonym_salt=b"salt-0123456789abcdef",
        sink=sink,
    )

    e1 = signer.record(
        decision="allow",
        reason="authorized",
        method="GET",
        resource_id_or_path="/external_api/v1.0/documents/doc-1/",
        required_scope="docs:document:retrieve",
        subject="alice@example.org",
        act=ActorClaim(iss="https://agents.local", sub="agent:minutes"),
        token_jti="jti-1",
    )
    e2 = signer.record(
        decision="deny",
        reason="confidential_resource_denied",
        method="GET",
        resource_id_or_path="/external_api/v1.0/documents/doc-secret/",
        required_scope="docs:document:retrieve",
        subject="alice@example.org",
        act=ActorClaim(iss="https://agents.local", sub="agent:minutes"),
        token_jti="jti-1",
    )

    # Zero plaintext email PII in signed immutable events
    assert e1.subject_pseudonym is not None
    assert "alice@example.org" not in str(e1.model_dump(by_alias=True))
    assert "doc-secret" not in str(e2.model_dump(by_alias=True))

    events = sink.list_events()
    head = signer.head_checkpoint()
    assert verify_audit_chain(events, registry, expected_head=head) == 2

    # Tail truncation detected via head checkpoint
    with pytest.raises(AuditVerificationError, match="truncation"):
        verify_audit_chain([events[0]], registry, expected_head=head)
    with pytest.raises(AuditVerificationError, match="truncation"):
        verify_audit_chain([], registry, expected_head=head)

    # Restarted signer resumes cleanly from existing sink without forking seq=1
    restarted = AuditChainSigner(
        audience="lasuite-docs",
        kid="k1",
        private_key=key,
        pseudonym_salt=b"salt-0123456789abcdef",
        sink=sink,
    )
    e3 = restarted.record(
        decision="allow",
        reason="authorized",
        method="GET",
        resource_id_or_path="doc-3",
        required_scope="docs:document:retrieve",
    )
    assert e3.seq == 3
    assert (
        verify_audit_chain(sink.list_events(), registry, expected_head=restarted.head_checkpoint())
        == 3
    )

    # Tamper 1: deleting first event breaks seq/prev_hash
    with pytest.raises(AuditVerificationError, match="sequence"):
        verify_audit_chain([events[1]], registry)

    # Tamper 2: reordering events fails
    with pytest.raises(AuditVerificationError):
        verify_audit_chain([events[1], events[0]], registry)

    # Tamper 3: mutating reason breaks Ed25519 signature
    mutated = events[1].model_copy(update={"reason": "authorized"})
    with pytest.raises(AuditVerificationError, match="Invalid Ed25519"):
        verify_audit_chain([events[0], mutated], registry)

    # Tamper 4: untrusted key fails
    with pytest.raises(AuditVerificationError, match="Untrusted"):
        verify_audit_chain(events, TrustedKeyRegistry())


def test_audit_sink_outage_fails_closed_without_advancing_chain_state() -> None:
    key = Ed25519PrivateKey.generate()
    sink = InMemoryAuditSink()
    registry = TrustedKeyRegistry({("lasuite-docs", "k1"): key.public_key()})
    signer = AuditChainSigner(
        audience="lasuite-docs",
        kid="k1",
        private_key=key,
        pseudonym_salt=b"salt-0123456789abcdef",
        sink=sink,
    )

    signer.record(
        decision="allow",
        reason="authorized",
        method="GET",
        resource_id_or_path="doc-1",
        required_scope="docs:document:retrieve",
    )
    sink.fail_writes = True
    with pytest.raises(AuditSinkUnavailableError):
        signer.record(
            decision="allow",
            reason="authorized",
            method="GET",
            resource_id_or_path="doc-2",
            required_scope="docs:document:retrieve",
        )

    # Recovery must continue cleanly at seq 2 without gap
    sink.fail_writes = False
    e2 = signer.record(
        decision="deny",
        reason="subject_access_revoked",
        method="GET",
        resource_id_or_path="doc-2",
        required_scope="docs:document:retrieve",
    )
    assert e2.seq == 2
    assert verify_audit_chain(sink.list_events(), registry) == 2
