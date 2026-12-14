# Workspace Agent Interop

Least-privilege AI agent delegation, end-to-end access revocation, signed audit trails, and executable interoperability conformance tests for open digital workspaces.

Initial contribution by **Samouraï Coop**, designed for neutral stewardship under open workspace interoperability standards and compatible with OAuth 2.0 Token Exchange (RFC 8693) servers such as La Suite `Menshen`.

## Problem Statement

Modern open digital workspaces combine modular applications (documents, drive, messaging, calendar) alongside AI assistants and Model Context Protocol (MCP) tools. Without a shared, enforceable delegation contract:

- AI agents receive broad, static credentials that exceed the human user's live permissions.
- Access revocation in the source application leaves stale cached tokens active in downstream applications or agent sessions.
- Confidential or end-to-end encrypted resources risk accidental exposure to server-side AI workflows.
- Cross-application authorization behavior is documented in prose rather than verified by executable conformance tests.

## What This Repository Provides

- **[Quickstart & Plugin Integration Guide (`docs/QUICKSTART.md`)](./docs/QUICKSTART.md)**: 5-minute offline setup, drop-in integration with La Suite Docs `docs.third_party_apps` / `AppConfig.api_permission_classes`, live `LaSuiteDocsLiveClient` usage, and offline Ed25519 audit-chain verification.
- **[Specification (`spec/v0.1.md`)](./spec/v0.1.md)** (`CC-BY-4.0`): wire profile for RFC 8693 token attenuation, `act`/`may_act` delegation chains, confidential resource refusal, bounded end-to-end revocation, and `Ed25519`-signed agent audit trails.
- **[Implementation Plan (`PLAN.md`)](./PLAN.md)**: milestone-by-milestone engineering plan for the Python library (`workspace_agent_auth`), local `Menshen` + `/external_api/v1.0/documents/*` reference harness, MCP demonstrator, and executable 5-invariant conformance runner.
- **[La Suite Docs Live Adapter (`examples/lasuite_docs_live/`)](./examples/lasuite_docs_live/README.md)**: drop-in DRF permission class (`LaSuiteDelegatedAgentPermission`) aligned with `suitenumerique/docs`'s `ResourceServerDocumentViewSet`, real HTTP client (`LaSuiteDocsLiveClient`), and Docker Compose topology.
- **Zero lock-in**: built strictly on open standards (RFC 8693, RFC 7662, RFC 7009, MCP, `Ed25519`), runnable completely offline via `make verify` and `make demo`.
- **Formal & Deterministic Verification**:
  - **[Z3 SMT proofs (`formal/verify_invariants.py`)](./formal/verify_invariants.py)**: non-vacuous UNSAT counterexample proofs over multi-hop scope monotonicity, fail-closed `resource_ids` confinement, TTL/depth bounds, confidential/E2EE non-bypass, and revocation cache epoch safety.
  - **Deterministic property-based tests (`tests/test_properties.py`)**: fixed-seed (`derandomize=True`) Hypothesis properties for RFC 8785 JCS, D1/D2 attenuation, non-oracle resource policy, Ed25519 audit chain integrity, and GDPR pseudonymization.
  - **Security mutation gate (`scripts/mutation_check.py`)**: deterministic 100% kill-rate verification over 18 critical security guards in an isolated copy of `src/`.

## Quickstart

```bash
make help
make verify
```

## Licensing & Governance

- Code and test harnesses: [MIT License](./LICENSE).
- Specification documents under `spec/`: [CC-BY-4.0](./LICENSE-SPEC).
- Contributions follow the [Developer Certificate of Origin](./CONTRIBUTING.md).
- Security disclosures follow [SECURITY.md](./SECURITY.md).
