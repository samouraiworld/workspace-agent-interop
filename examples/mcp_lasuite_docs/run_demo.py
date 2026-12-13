"""Self-contained local MCP + Menshen + Docs 6.x live delegation & revocation demo."""

from __future__ import annotations

import time

from conformance.runner import LocalLoopbackAdapter
from examples.mcp_lasuite_docs.mcp_server import McpServerConfig, WorkspaceDocsMcpServer
from workspace_agent_auth.audit import verify_audit_chain


def run_live_demo() -> int:
    adapter = LocalLoopbackAdapter(cache_ttl_seconds=0.25)
    ctx = adapter.start()
    try:
        mcp = WorkspaceDocsMcpServer(
            McpServerConfig(
                menshen_url=ctx.menshen_url,
                docs_url=ctx.docs_url,
                client_id=ctx.source_client_id,
                client_secret=ctx.source_client_secret,
                actor_issuer=ctx.actor_issuer,
                actor_sub="agent:minutes-assistant-v1",
                actor_kid=ctx.actor_kid,
                actor_private_key=ctx.actor_private_key,
            )
        )

        print("=== Workspace Agent Interop — Live Local MCP Demo ===")
        print(f"Menshen loopback : {ctx.menshen_url}")
        print(f"Docs 6.x loopback: {ctx.docs_url}\n")

        # Step 1: Escalation attempt (agent asks for delete -> blocked at Menshen)
        st_esc, body_esc = mcp.acquire_delegated_token(
            human_subject_token=ctx.human_subject_token,
            scope="docs:document:delete",
            resource_ids=ctx.public_doc_id,
        )
        print(f"[1] Escalation request (delete)   -> HTTP {st_esc} ({body_esc.get('error')})")
        assert st_esc == 400 and body_esc["error"] == "invalid_scope"

        # Step 2: Bounded read delegation (list + retrieve on public + confidential IDs)
        st_ok, body_ok = mcp.acquire_delegated_token(
            human_subject_token=ctx.human_subject_token,
            scope="docs:document:list docs:document:retrieve",
            resource_ids=f"{ctx.public_doc_id} {ctx.confidential_doc_id}",
        )
        assert st_ok == 200
        agent_tok = str(body_ok["access_token"])
        print(
            f"[2] Bounded delegation minted     -> HTTP 200 (expires_in={body_ok['expires_in']}s)"
        )

        # Step 3: MCP list_documents filters out confidential doc & canary
        list_resp = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "list_documents", "arguments": {"delegated_token": agent_tok}},
            }
        )
        list_res = list_resp["result"]
        assert list_res["http_status"] == 200 and list_res["content"]["count"] == 1
        assert ctx.canary_secret not in str(list_res)
        print("[3] MCP list_documents            -> 1 visible doc (confidential filtered, 0 leak)")

        # Step 4: MCP read_document succeeds on public doc
        read_pub = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "read_document",
                    "arguments": {"delegated_token": agent_tok, "doc_id": ctx.public_doc_id},
                },
            }
        )
        assert read_pub["result"]["http_status"] == 200
        doc_title = read_pub["result"]["content"]["title"]
        print(f"[4] MCP read_document (public)    -> HTTP 200 ({doc_title})")

        # Step 5: MCP read_document on confidential doc fails closed (403, zero canary leak)
        read_conf = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "read_document",
                    "arguments": {"delegated_token": agent_tok, "doc_id": ctx.confidential_doc_id},
                },
            }
        )
        assert read_conf["result"]["http_status"] == 403
        assert ctx.canary_secret not in str(read_conf)
        print("[5] MCP read_document (secret)    -> HTTP 403 fail-closed (canary absent)")

        # Step 6: Live RFC 7009 revocation -> agent blocked within T_rev_max
        rev_status = mcp.revoke_delegated_token(agent_tok)
        assert rev_status == 200
        time.sleep(ctx.max_revocation_lag_seconds + 0.05)
        read_post_rev = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "read_document",
                    "arguments": {"delegated_token": agent_tok, "doc_id": ctx.public_doc_id},
                },
            }
        )
        assert read_post_rev["result"]["http_status"] == 401
        print("[6] Live RFC 7009 revocation      -> HTTP 401 invalid_token (blocked <= T_rev_max)")

        # Step 7: Offline Ed25519 hash-chain + head-checkpoint verification
        events = adapter.get_audit_events()
        assert adapter.docs_state is not None
        head = adapter.docs_state.audit_signer.head_checkpoint()
        verified = verify_audit_chain(events, adapter.get_trusted_keys(), expected_head=head)
        print(f"[7] Offline Ed25519 audit chain   -> {verified} events verified (seq 1..{head[0]})")
        print("\nAll invariants verified locally with zero external dependencies.")
        return 0
    finally:
        adapter.stop()


if __name__ == "__main__":
    raise SystemExit(run_live_demo())
