"""Live La Suite Docs (/external_api/v1.0/documents/) + Menshen integration check.

Runs in two modes:
  - Self-contained loopback mode (default): starts the local Menshen + Docs 6.x HTTP
    reference servers and exercises LaSuiteDocsLiveClient end-to-end (RFC 8693 exchange ->
    list/retrieve -> confidential 403 -> RFC 7009 revoke -> 401).
  - Live external stack mode: set DOCS_BASE_URL, MENSHEN_BASE_URL, OAUTH_CLIENT_ID,
    OAUTH_CLIENT_SECRET, HUMAN_SUBJECT_TOKEN, ACTOR_JWT, DOCS_AUDIENCE, and TARGET_DOC_ID
    to verify against a real running suitenumerique/docs + Menshen deployment.
"""

from __future__ import annotations

import json
import os
import sys
import time

from conformance.runner import LocalLoopbackAdapter
from workspace_agent_auth.attenuation import sign_eddsa_jwt
from workspace_agent_auth.lasuite_adapter import LaSuiteDocsLiveClient


def _run_against_external() -> int:
    required = [
        "DOCS_BASE_URL",
        "MENSHEN_BASE_URL",
        "OAUTH_CLIENT_ID",
        "OAUTH_CLIENT_SECRET",
        "HUMAN_SUBJECT_TOKEN",
        "ACTOR_JWT",
        "DOCS_AUDIENCE",
        "TARGET_DOC_ID",
    ]
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        print(
            f"error: missing required env vars for live mode: {', '.join(missing)}",
            file=sys.stderr,
        )
        return 2

    allow_loopback = os.environ.get("ALLOW_INSECURE_LOOPBACK", "1") == "1"
    revocation_wait_s = float(os.environ.get("MAX_REVOCATION_LAG_SECONDS", "5.5"))
    with LaSuiteDocsLiveClient(
        menshen_base_url=os.environ["MENSHEN_BASE_URL"],
        docs_base_url=os.environ["DOCS_BASE_URL"],
        client_id=os.environ["OAUTH_CLIENT_ID"],
        client_secret=os.environ["OAUTH_CLIENT_SECRET"],
        allow_insecure_loopback=allow_loopback,
    ) as client:
        exchanged = client.exchange_token(
            subject_token=os.environ["HUMAN_SUBJECT_TOKEN"],
            actor_token=os.environ["ACTOR_JWT"],
            audience=os.environ["DOCS_AUDIENCE"],
            scope="docs:document:list docs:document:retrieve",
            resource_ids=(os.environ["TARGET_DOC_ID"],),
            requested_ttl=60,
        )
        list_resp = client.list_documents(exchanged.access_token)
        doc_resp = client.retrieve_document(exchanged.access_token, os.environ["TARGET_DOC_ID"])
        rev_resp = client.revoke_token(exchanged.access_token)
        if exchanged.expires_in <= revocation_wait_s + 2:
            print(
                f"error: token expires_in ({exchanged.expires_in}s) too short to distinguish "
                f"revocation from natural expiry after {revocation_wait_s}s wait",
                file=sys.stderr,
            )
            return 2
        if revocation_wait_s > 0:
            time.sleep(revocation_wait_s)
        post_rev_resp = client.retrieve_document(
            exchanged.access_token, os.environ["TARGET_DOC_ID"]
        )
        print(
            json.dumps(
                {
                    "mode": "external-live",
                    "exchange_expires_in": exchanged.expires_in,
                    "list_status": list_resp.status_code,
                    "retrieve_status": doc_resp.status_code,
                    "revoke_status": rev_resp.status_code,
                    "post_revoke_status": post_rev_resp.status_code,
                },
                indent=2,
            )
        )
        ok = (
            list_resp.status_code == 200
            and doc_resp.status_code == 200
            and rev_resp.status_code == 200
            and post_rev_resp.status_code in {401, 403}
        )
        return 0 if ok else 1


def run_loopback_check() -> int:
    adapter = LocalLoopbackAdapter(cache_ttl_seconds=0.1)
    ctx = adapter.start()
    try:
        actor_jwt = sign_eddsa_jwt(
            header_kid=ctx.actor_kid,
            claims={
                "iss": ctx.actor_issuer,
                "sub": "agent:lasuite-live-check",
                "aud": ctx.menshen_audience,
                "exp": int(time.time()) + 120,
                "jti": "jti-lasuite-live-1",
            },
            private_key=ctx.actor_private_key,
        )
        with LaSuiteDocsLiveClient(
            menshen_base_url=ctx.menshen_url,
            docs_base_url=ctx.docs_url,
            client_id=ctx.source_client_id,
            client_secret=ctx.source_client_secret,
            allow_insecure_loopback=True,
        ) as client:
            exchanged = client.exchange_token(
                subject_token=ctx.human_subject_token,
                actor_token=actor_jwt,
                audience="lasuite-docs",
                scope="docs:document:list docs:document:retrieve",
                resource_ids=(ctx.public_doc_id, ctx.confidential_doc_id),
                requested_ttl=60,
            )
            list_resp = client.list_documents(exchanged.access_token)
            pub_resp = client.retrieve_document(exchanged.access_token, ctx.public_doc_id)
            conf_resp = client.retrieve_document(exchanged.access_token, ctx.confidential_doc_id)
            rev_resp = client.revoke_token(exchanged.access_token)
            time.sleep(0.15)
            post_rev_resp = client.retrieve_document(exchanged.access_token, ctx.public_doc_id)

            assert list_resp.status_code == 200
            assert pub_resp.status_code == 200
            assert conf_resp.status_code == 403
            assert ctx.canary_secret not in conf_resp.text
            assert rev_resp.status_code == 200
            assert post_rev_resp.status_code == 401

            print(
                json.dumps(
                    {
                        "mode": "loopback-harness",
                        "exchange_expires_in": exchanged.expires_in,
                        "list_status": list_resp.status_code,
                        "public_doc_status": pub_resp.status_code,
                        "confidential_doc_status": conf_resp.status_code,
                        "revoke_status": rev_resp.status_code,
                        "post_revoke_status": post_rev_resp.status_code,
                    },
                    indent=2,
                )
            )
            return 0
    finally:
        adapter.stop()


def main() -> int:
    if os.environ.get("DOCS_BASE_URL"):
        return _run_against_external()
    return run_loopback_check()


if __name__ == "__main__":
    sys.exit(main())
