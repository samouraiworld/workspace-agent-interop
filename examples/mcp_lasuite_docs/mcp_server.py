"""Minimal JSON-RPC 2.0 MCP tool server using strictly attenuated Menshen tokens."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from workspace_agent_auth.attenuation import sign_eddsa_jwt
from workspace_agent_auth.lasuite_adapter import format_oauth_basic_auth_header
from workspace_agent_auth.models import (
    GRANT_TYPE_TOKEN_EXCHANGE,
    TOKEN_TYPE_ACCESS,
    TOKEN_TYPE_JWT,
)

_DOC_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


@dataclass(frozen=True)
class McpServerConfig:
    """Configuration for the local La Suite Docs MCP demonstrator (no token passthrough)."""

    menshen_url: str
    docs_url: str
    client_id: str
    client_secret: str
    actor_issuer: str
    actor_sub: str
    actor_kid: str
    actor_private_key: Ed25519PrivateKey
    target_audience: str = "lasuite-docs"


class WorkspaceDocsMcpServer:
    """Self-contained JSON-RPC 2.0 MCP server demonstrating bounded agent delegation."""

    def __init__(self, config: McpServerConfig) -> None:
        self._cfg = config
        self._jti_counter = 0

    def _mint_actor_jwt(self) -> str:
        self._jti_counter += 1
        now = int(time.time())
        return sign_eddsa_jwt(
            header_kid=self._cfg.actor_kid,
            claims={
                "iss": self._cfg.actor_issuer,
                "sub": self._cfg.actor_sub,
                "aud": self._cfg.menshen_url.rstrip("/"),
                "exp": now + 180,
                "nbf": now,
                "jti": f"mcp-act-{now}-{self._jti_counter}",
            },
            private_key=self._cfg.actor_private_key,
        )

    def acquire_delegated_token(
        self,
        *,
        human_subject_token: str,
        scope: str,
        resource_ids: str | None = None,
        requested_ttl: int = 120,
    ) -> tuple[int, dict[str, Any]]:
        """Exchange human subject_token via Menshen RFC 8693; never forward human token to Docs."""
        form: dict[str, str] = {
            "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
            "subject_token": human_subject_token,
            "subject_token_type": TOKEN_TYPE_ACCESS,
            "actor_token": self._mint_actor_jwt(),
            "actor_token_type": TOKEN_TYPE_JWT,
            "audience": self._cfg.target_audience,
            "scope": scope,
            "requested_ttl": str(requested_ttl),
        }
        if resource_ids is not None:
            form["resource_ids"] = resource_ids
        with httpx.Client(timeout=3.0, trust_env=False) as client:
            res = client.post(
                f"{self._cfg.menshen_url.rstrip('/')}/auth/token/exchange/",
                data=form,
                headers={
                    "Authorization": format_oauth_basic_auth_header(
                        self._cfg.client_id, self._cfg.client_secret
                    )
                },
                auth=httpx.Auth(),
            )
        return res.status_code, dict(res.json())

    def revoke_delegated_token(self, delegated_token: str) -> int:
        """Revoke an exchanged agent token via RFC 7009."""
        with httpx.Client(timeout=3.0, trust_env=False) as client:
            res = client.post(
                f"{self._cfg.menshen_url.rstrip('/')}/auth/token/revoke/",
                data={"token": delegated_token},
                headers={
                    "Authorization": format_oauth_basic_auth_header(
                        self._cfg.client_id, self._cfg.client_secret
                    )
                },
                auth=httpx.Auth(),
            )
        return res.status_code

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any]:
        """Handle MCP JSON-RPC 2.0 requests (tools/list and tools/call)."""
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "workspace-agent-interop-docs-demo", "version": "0.1.0"},
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "list_documents",
                            "description": "List delegated non-confidential workspace documents.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"delegated_token": {"type": "string"}},
                                "required": ["delegated_token"],
                            },
                        },
                        {
                            "name": "read_document",
                            "description": "Read a delegated non-confidential document by ID.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "delegated_token": {"type": "string"},
                                    "doc_id": {"type": "string"},
                                },
                                "required": ["delegated_token", "doc_id"],
                            },
                        },
                        {
                            "name": "update_document",
                            "description": "Update a delegated document when write scope is held.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "delegated_token": {"type": "string"},
                                    "doc_id": {"type": "string"},
                                    "title": {"type": "string"},
                                    "body": {"type": "string"},
                                },
                                "required": ["delegated_token", "doc_id"],
                            },
                        },
                        {
                            "name": "delete_document",
                            "description": "Attempt to delete a document (blocked without scope).",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "delegated_token": {"type": "string"},
                                    "doc_id": {"type": "string"},
                                },
                                "required": ["delegated_token", "doc_id"],
                            },
                        },
                    ]
                },
            }

        if method != "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }

        tool_name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        delegated_token = str(args.get("delegated_token", ""))
        if not delegated_token:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Missing delegated_token argument."},
            }

        headers = {"Authorization": f"Bearer {delegated_token}"}
        base = self._cfg.docs_url.rstrip("/")

        with httpx.Client(timeout=3.0, trust_env=False) as client:
            if tool_name == "list_documents":
                res = client.get(f"{base}/external_api/v1.0/documents/", headers=headers)
            elif tool_name in ("read_document", "update_document", "delete_document"):
                doc_id = str(args.get("doc_id", ""))
                if not _DOC_ID_RE.match(doc_id) or doc_id in (".", ".."):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid doc_id format."},
                    }
                if tool_name == "read_document":
                    res = client.get(
                        f"{base}/external_api/v1.0/documents/{doc_id}/", headers=headers
                    )
                elif tool_name == "update_document":
                    payload = {"title": args.get("title"), "body": args.get("body")}
                    res = client.put(
                        f"{base}/external_api/v1.0/documents/{doc_id}/",
                        headers=headers,
                        json=payload,
                    )
                else:
                    res = client.delete(
                        f"{base}/external_api/v1.0/documents/{doc_id}/",
                        headers=headers,
                    )
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "http_status": res.status_code,
                "isError": res.status_code >= 400,
                "content": res.json(),
            },
        }
