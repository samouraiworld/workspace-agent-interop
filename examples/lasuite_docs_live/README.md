# La Suite Docs (`suitenumerique/docs`) Live Adapter

Connects `workspace_agent_auth` directly to La Suite Docs' external API (`/external_api/v1.0/documents/`) and `ResourceServerDocumentViewSet`.

## 1. Self-contained local loopback check (zero external dependencies)

```bash
uv run python -m examples.lasuite_docs_live.run_live_check
```

## 2. Live `suitenumerique/docs` + Menshen stack

1. Start Docs locally (or point to your staging deployment):
   ```bash
   docker compose -f examples/lasuite_docs_live/docker-compose.yml up -d
   ```
2. Run the live check with your Menshen/Docs endpoints:
   ```bash
   DOCS_BASE_URL=http://127.0.0.1:8071 \
   MENSHEN_BASE_URL=https://menshen.example.org \
   OAUTH_CLIENT_ID=mcp-gateway \
   OAUTH_CLIENT_SECRET=... \
   HUMAN_SUBJECT_TOKEN=... \
   ACTOR_JWT=... \
   DOCS_AUDIENCE=docs.example.org \
   TARGET_DOC_ID=<document-uuid> \
   uv run python -m examples.lasuite_docs_live.run_live_check
   ```

## 3. Drop-in DRF permission class inside `suitenumerique/docs`

`LaSuiteDelegatedAgentPermission` implements DRF's `has_permission(request, view)` and `has_object_permission(request, view, obj)` protocol and composes cleanly with `ResourceServerClientPermission` on `core.external_api.viewsets.ResourceServerDocumentViewSet`.
