# Quickstart & La Suite Docs Plugin Integration Guide

This guide walks you from a clean checkout to running the full conformance suite and wiring least-privilege AI agent authorization into a **La Suite Docs** (`suitenumerique/docs`) backend plugin in under 5 minutes.

---

## 1. Architecture at a Glance

```text
Human (OIDC / ProConnect)
        │  broad human access_token (never forwarded to agents)
        ▼
  Menshen (RFC 8693 Token Exchange)
        │  verifies EdDSA actor_token (aud, exp, jti replay, may_act)
        │  enforces scope attenuation, depth <= 2, TTL <= 300s, non-empty resource_ids
        ▼
  Attenuated Agent Token (narrow scopes + explicit resource_ids + confidential_access="denied")
        │
        ├──▶ La Suite Docs (DRF Resource Server / Plugin)
        │      • Introspects token (bounded cache <= 5s, epoch-safe)
        │      • Checks live subject ACL + confidential/E2EE refusal
        │      • Filters collections BEFORE pagination/count
        │      • Appends Ed25519 hash-chained audit event (HMAC-pseudonymized, zero raw PII)
        │
        └──▶ RFC 7009 Revocation (anti-oracle 200; cascades parent -> depth-1 -> depth-2)
```

---

## 2. Run Locally in 60 Seconds (100% Offline)

```bash
git clone https://github.com/samouraiworld/workspace-agent-interop.git
cd workspace-agent-interop
make verify   # pytest (43 tests, Hypothesis properties, CONF-01..14), ruff, mypy --strict, Z3 SMT, 18/18 mutants
make demo     # live local Menshen + Docs 6.x + hardened MCP server end-to-end demo
```

---

## 3. Wire into a La Suite Docs Plugin (`docs.third_party_apps`)

If you are building an external plugin for **La Suite Docs** (aligned with `suitenumerique/docs` third-party backend extension points: `docs.third_party_apps` + `AppConfig.api_permission_classes`), `LaSuiteDelegatedAgentPermission` plugs directly into Django REST Framework without requiring Django as a library dependency.

### Step A — Declare the plugin entry point (`pyproject.toml`)

```toml
[project.entry-points."docs.third_party_apps"]
my_agent_guard = "my_agent_guard"
```

### Step B — Build a zero-arg DRF permission class (`my_agent_guard/permissions.py`)

```python
import os
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from workspace_agent_auth import (
    AuditChainSigner,
    InMemoryAuditSink,  # Replace with durable append-only DB/SIEM sink in production
    LaSuiteDelegatedAgentPermission,
    ResourcePolicyEngine,
)

# Load signing key & GDPR pseudonymization salt (>= 16 bytes) from your secret manager.
_AUDIT_KEY = Ed25519PrivateKey.generate()
_PSEUDONYM_SALT = os.environ["AUDIT_PSEUDONYM_SALT"].encode("utf-8")

_POLICY = ResourcePolicyEngine(
    self_audience="docs.example.org",
    wall_clock=lambda: int(time.time()),
)
_SIGNER = AuditChainSigner(
    audience="docs.example.org",
    kid="docs-audit-2026-01",
    private_key=_AUDIT_KEY,
    pseudonym_salt=_PSEUDONYM_SALT,
    sink=InMemoryAuditSink(),
)

# Zero-arg DRF permission class ready for `permission_classes` or `AppConfig.api_permission_classes`.
# Note: delegated `create` fails closed by default (`allow_delegated_create=False`), and mutating
# HTTP methods (POST/PUT/PATCH/DELETE) are refused on read-mapped shared actions (e.g. `children`).
AgentDelegationPermission = LaSuiteDelegatedAgentPermission.as_drf_permission_class(
    policy_engine=_POLICY,
    audit_signer=_SIGNER,
    action_scope_map={
        "list": "docs:document:list",
        "retrieve": "docs:document:retrieve",
        "ai_proxy": "docs:document:ai-proxy",
    },
    allow_delegated_create=False,
)
```

> **Important (Collection Endpoints):** On `list` views, always filter the queryset or page with `perm.filter_authorized_resources(request, objects, required_scope="docs:document:list")` **before** computing `count` or serializing items so confidential, E2EE (`encryption_tier != "standard"`), or unbound documents never leak existence.

### Step C — Register via `AppConfig` (`my_agent_guard/apps.py`)

```python
from django.apps import AppConfig


class MyAgentGuardConfig(AppConfig):
    name = "my_agent_guard"
    # Checked on top of Docs' own ViewSet permissions (can only further restrict access).
    api_permission_classes = ["my_agent_guard.permissions.AgentDelegationPermission"]
```

---

## 4. Exchange, Call Docs, and Revoke with `LaSuiteDocsLiveClient`

```python
from workspace_agent_auth import LaSuiteDocsLiveClient

# Plaintext http:// is refused by default; pass allow_insecure_loopback=True only for local dev.
with LaSuiteDocsLiveClient(
    menshen_base_url="https://menshen.example.org",
    docs_base_url="https://docs.example.org",
    client_id="agent-orchestrator",
    client_secret=os.environ["MENSHEN_CLIENT_SECRET"],
) as client:
    exchanged = client.exchange_token(
        subject_token=human_oidc_token,
        actor_token=signed_agent_eddsa_jwt,
        audience="docs.example.org",
        scope="docs:document:list docs:document:retrieve",
        resource_ids=("doc-uuid-1",),  # Explicit non-empty resource binding required
        requested_ttl=120,
    )

    doc_resp = client.retrieve_document(exchanged.access_token, "doc-uuid-1")
    # Immediately revoke when the agent task completes (RFC 7009)
    client.revoke_token(exchanged.access_token)
```

---

## 5. Offline Verification of Signed Audit Chains

Every allow and deny decision produces a hash-chained `Ed25519` audit event with HMAC-pseudonymized user/actor identifiers (never raw emails):

```python
from workspace_agent_auth import TrustedKeyRegistry, verify_audit_chain

registry = TrustedKeyRegistry({("docs.example.org", "docs-audit-2026-01"): _AUDIT_KEY.public_key()})
head_seq, head_hash = _SIGNER.head_checkpoint()

verified = verify_audit_chain(
    events,
    registry,
    expected_head=(head_seq, head_hash),   # Prevents silent tail truncation
    expected_audience="docs.example.org",  # Prevents cross-service log replay
)
assert verified == len(events)
```

---

## 6. Next Reading

- Full wire specification: [`spec/v0.1.md`](../spec/v0.1.md)
- Live Docker Compose check against `lasuite/docs-backend`: [`examples/lasuite_docs_live/README.md`](../examples/lasuite_docs_live/README.md)
- Hardened MCP server demonstrator: [`examples/mcp_lasuite_docs/mcp_server.py`](../examples/mcp_lasuite_docs/mcp_server.py)
- Formal Z3 SMT invariants: [`formal/verify_invariants.py`](../formal/verify_invariants.py)
