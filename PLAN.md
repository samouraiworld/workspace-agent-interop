# Implementation Plan — `workspace-agent-interop`

Status: Spec Hardened — Ready for Milestone M1  
Target Stack: Python 3.12+ (`uv`, `pydantic v2`, `cryptography`, `httpx`, `fastapi`/`uvicorn`, `pytest`, `ruff`, `mypy --strict`)  
Zero external cloud dependencies: every test and demo runs locally on loopback (`127.0.0.1`).

## Repository Layout (Target)

```text
workspace-agent-interop/
├── spec/v0.1.md                      # Hardened normative specification (CC-BY-4.0)
├── src/workspace_agent_auth/         # Standalone MIT Python library
│   ├── __init__.py
│   ├── models.py                     # RFC 8693 / 7662 / 7009 / 6750 schemas + scope grammar
│   ├── attenuation.py                # S_human resolution, scope/resource/TTL/depth-2 attenuation
│   ├── policy.py                     # Fail-closed RS enforcement, monotonic cache w/ invalidation epoch
│   ├── jcs.py                        # Strict RFC 8785 JCS canonicalizer (tested on RFC Appendix B)
│   └── audit.py                      # Hash-chained Ed25519 signer, outbox sink, JWKS offline verifier
├── conformance/                      # Executable HTTP conformance suite + local harness
│   ├── adapter.py                    # FixtureAdapter interface (setup/teardown for local & remote stacks)
│   ├── harness/
│   │   ├── menshen_ref.py            # Local RFC 8693/7662/7009 server (HMAC-pepper lookup, cascade revoke)
│   │   └── docs_ref.py               # Local Docs 6.x /external_api/v1.0/documents/* server w/ cache race hooks
│   ├── runner.py                     # Executes CONF-01..CONF-14 against any FixtureAdapter + URLs
│   └── report.py                     # Emits deterministic JSON + Markdown conformance scorecard
├── examples/mcp-lasuite-docs/        # 5-minute runnable local MCP agent demonstrator
│   ├── mcp_server.py                 # Minimal JSON-RPC MCP tool server mapping audience <-> resource
│   └── run_demo.py                   # Scripted demo: allow, escalate, confidential canary, live revoke, verify
└── tests/
    ├── unit/                         # Attenuation, RFC 8785 JCS vectors, Ed25519 chain tamper, cache race
    └── e2e/                          # Real loopback HTTP server tests for CONF-01..CONF-14
```

## Milestones

### M1 — Core Library, JCS Vectors & Deterministic Security Suite (3 days)
- Implement `models.py`, `attenuation.py`, `policy.py`, `jcs.py`, and `audit.py` under `mypy --strict`.
- Verify `jcs.py` independently against RFC 8785 Appendix B vectors (UTF-16 key ordering, duplicate key rejection, lone surrogate rejection, ECMAScript number serialization).
- Verify `policy.py` monotonic cache TTL anchoring and in-flight invalidation-epoch guard via deterministic interleaving tests.
- Verify `audit.py` hash-chain tamper detection (modify, delete, reorder), JWKS `kid` trust binding, fail-closed `503` on sink error, and zero-PII pseudonymization.
- **Gate:** `ruff check`, `mypy --strict`, `pytest tests/unit` 100 % green.

### M2 — Local Reference Harness, `FixtureAdapter` & 14-Case Conformance Runner (4 days)
- Implement `menshen_ref.py` exposing `POST /auth/token/exchange/`, `POST /auth/token/introspect/`, and `POST /auth/token/revoke/` with `HMAC-SHA256(pepper, token)` storage, `parent_token_hash` cascade revocation, signed JWT `actor_token` verification, and RFC 6749/8693 error codes.
- Implement `docs_ref.py` aligned with `suitenumerique/docs` `v6.1.1` `/external_api/v1.0/documents/*` endpoints, collection-level confidential/ACL filtering, canary-leak verification, and RFC 6750 `WWW-Authenticate` headers.
- Define `FixtureAdapter` so remote contract testing against a real pinned `suitenumerique/menshen` + `suitenumerique/docs` Docker stack can plug in cleanly without claiming unproven compatibility before live testing.
- **Gate:** `make verify` boots real loopback servers, passes `CONF-01..CONF-14` with zero mocked HTTP, verifies every chained `Ed25519` audit signature offline, and tears down cleanly.

### M3 — Self-Contained 5-Minute MCP Demonstrator (2 days)
- Build `examples/mcp-lasuite-docs/` demonstrating bounded document reading, blocked privilege escalation, blocked confidential canary access (direct + list), live revocation, and offline audit-chain verification.
- Document MCP authorization positioning (`audience` <-> RFC 8707 `resource`, avoiding raw human token passthrough).
- **Gate:** `make demo` completes in under 15 seconds completely offline.

### M4 — Multi-Model Adversarial Security Audit & Hardening (2 days)
- Run blind multi-family security audit on 100 % of shipped code (timing side-channels, cache race interleavings, log leakage, JCS edge cases, RFC 6750/8693 compliance).
- Remediate all confirmed P0/P1 findings and pass OSS hygiene and editorial verification gates.
