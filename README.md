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

- **[Specification (`spec/v0.1.md`)](./spec/v0.1.md)** (`CC-BY-4.0`): wire profile for RFC 8693 token attenuation, `act`/`may_act` delegation chains, confidential resource refusal, bounded end-to-end revocation, and `Ed25519`-signed agent audit trails.
- **[Implementation Plan (`PLAN.md`)](./PLAN.md)**: milestone-by-milestone engineering plan for the Python library (`workspace_agent_auth`), local `Menshen` + `/external_api/v1.0/documents/*` reference harness, MCP demonstrator, and executable 5-invariant conformance runner.
- **Zero lock-in**: built strictly on open standards (RFC 8693, RFC 7662, RFC 7009, MCP, `Ed25519`), runnable completely offline via `make verify` and `make demo`.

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
