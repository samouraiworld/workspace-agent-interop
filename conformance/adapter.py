"""FixtureAdapter contract allowing conformance tests to run on local or remote stacks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from workspace_agent_auth.audit import TrustedKeyRegistry
from workspace_agent_auth.models import AuditEvent


@dataclass(frozen=True)
class ConformanceContext:
    """Endpoints and credentials needed by CONF-01..CONF-14."""

    menshen_url: str
    docs_url: str
    source_client_id: str
    source_client_secret: str
    sub_orchestrator_id: str
    sub_orchestrator_secret: str
    other_service_id: str
    other_service_secret: str
    actor_issuer: str
    actor_kid: str
    actor_private_key: Ed25519PrivateKey
    menshen_audience: str
    human_subject_token: str
    human_may_act_token: str
    human_short_ttl_token: str
    public_doc_id: str
    other_doc_id: str
    confidential_doc_id: str
    e2ee_doc_id: str
    canary_secret: str
    max_revocation_lag_seconds: float


class FixtureAdapter(Protocol):
    """Setup/control seam for local harnesses or external Docker stacks."""

    def start(self) -> ConformanceContext: ...

    def stop(self) -> None: ...

    def revoke_human_token(self, human_token: str) -> None: ...

    def remove_subject_acl(self, doc_id: str, subject: str) -> None: ...

    def restore_subject_acl(self, doc_id: str, subject: str) -> None: ...

    def set_introspection_outage(self, enabled: bool) -> None: ...

    def set_audit_sink_outage(self, enabled: bool) -> None: ...

    def invalidate_docs_cache(self) -> None: ...

    def get_audit_events(self) -> list[AuditEvent]: ...

    def get_audit_head_checkpoint(self) -> tuple[int, str]: ...

    def get_trusted_keys(self) -> TrustedKeyRegistry: ...

    def get_captured_logs(self) -> str: ...
