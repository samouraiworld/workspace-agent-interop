"""Local reference Menshen RFC 8693 / 7662 / 7009 HTTP server."""

from __future__ import annotations

import base64
import dataclasses
import hmac
import threading
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import FastAPI, Form, Request
from fastapi.responses import JSONResponse

from workspace_agent_auth.attenuation import (
    ActorJwtVerifier,
    AttenuationEngine,
    AttenuationError,
    ExchangePolicyRule,
    SubjectResolutionConfig,
    VerifiedSubject,
    token_lookup_key,
)
from workspace_agent_auth.models import (
    ActorClaim,
    DelegationMetadata,
    IntrospectionResponse,
    TokenExchangeRequest,
    TokenExchangeResponse,
)


@dataclass
class StoredDelegation:
    """Persisted delegation metadata keyed by HMAC-SHA256(pepper, token); never stores plaintext."""

    token_hash: str
    parent_token_hash: str
    jti: str
    sub: str
    aud: str
    scopes: tuple[str, ...]
    iat: int
    nbf: int
    exp: int
    client_id: str
    act: ActorClaim
    delegation: DelegationMetadata
    revoked: bool = False


class MenshenReferenceState:
    """In-memory Menshen server state with HMAC token lookup and atomic cascade revocation."""

    def __init__(
        self,
        *,
        service_credentials: dict[str, str],
        rules: list[ExchangePolicyRule],
        subject_resolution: SubjectResolutionConfig,
        actor_verifier: ActorJwtVerifier,
        token_pepper: bytes,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self._creds = dict(service_credentials)
        self._pepper = token_pepper
        self._clock: Callable[[], int] = clock or (lambda: int(time.time()))
        self._engine = AttenuationEngine(
            rules=rules,
            subject_resolution=subject_resolution,
            actor_verifier=actor_verifier,
            token_pepper=token_pepper,
            clock=self._clock,
        )
        self._lock = threading.Lock()
        self._human_subjects: dict[str, VerifiedSubject] = {}
        self._revoked_hashes: set[str] = set()
        self._delegations: dict[str, StoredDelegation] = {}
        self.simulate_outage: bool = False

    def register_human_token(self, raw_token: str, subject: VerifiedSubject) -> str:
        t_hash = token_lookup_key(self._pepper, raw_token)
        # Bind subject.token_hash to registry HMAC so cascade revoke never misses children.
        bound = dataclasses.replace(subject, token_hash=t_hash)
        with self._lock:
            self._human_subjects[t_hash] = bound
        return t_hash

    def revoke_parent_token(self, raw_token: str) -> int:
        """Revoke a human or agent token and cascade recursively to all derived child tokens."""
        root_hash = token_lookup_key(self._pepper, raw_token)
        return self._cascade_revoke_hash(root_hash)

    def _cascade_revoke_hash(self, root_hash: str) -> int:
        with self._lock:
            to_revoke = {root_hash}
            changed = True
            while changed:
                changed = False
                for t_hash, stored in self._delegations.items():
                    if stored.parent_token_hash in to_revoke and t_hash not in to_revoke:
                        to_revoke.add(t_hash)
                        changed = True
            self._revoked_hashes.update(to_revoke)
            count = 0
            for t_hash in to_revoke:
                if t_hash in self._delegations and not self._delegations[t_hash].revoked:
                    self._delegations[t_hash].revoked = True
                    count += 1
            return count

    def authenticate_service(self, authorization: str | None) -> str | None:
        if not authorization or authorization[:6].lower() != "basic ":
            return None
        try:
            decoded = base64.b64decode(authorization[6:].strip()).decode("utf-8")
            raw_id, raw_secret = decoded.split(":", 1)
            # Preserve '+' in raw HTTP Basic credentials while decoding RFC 6749 percent-escapes.
            client_id = urllib.parse.unquote(raw_id)
            client_secret = urllib.parse.unquote(raw_secret)
        except (ValueError, UnicodeDecodeError):
            return None
        expected = self._creds.get(client_id)
        if expected is None:
            return None
        if not hmac.compare_digest(client_secret.encode("utf-8"), expected.encode("utf-8")):
            return None
        return client_id

    def resolve_subject_token(self, raw_token: str) -> VerifiedSubject | None:
        t_hash = token_lookup_key(self._pepper, raw_token)
        now = self._clock()
        with self._lock:
            if t_hash in self._revoked_hashes:
                return None
            human = self._human_subjects.get(t_hash)
            if human is not None:
                return None if human.exp <= now else human
            stored = self._delegations.get(t_hash)
            if stored is None or stored.revoked or stored.exp <= now:
                return None
            return VerifiedSubject(
                iss="menshen-local",
                sub=stored.sub,
                exp=stored.exp,
                consent_exp=stored.exp,
                token_hash=stored.token_hash,
                parent_delegation_depth=stored.delegation.delegation_depth,
                parent_act=stored.act,
                parent_resource_ids=stored.delegation.resource_ids,
                parent_audience=stored.aud,
                parent_granted_scopes=frozenset(stored.scopes),
            )

    def perform_exchange(
        self,
        *,
        source_service: str,
        request: TokenExchangeRequest,
    ) -> TokenExchangeResponse:
        subject = self.resolve_subject_token(request.subject_token)
        if subject is None:
            raise AttenuationError(
                "invalid_grant", "Subject token is unknown, expired, or revoked."
            )
        minted = self._engine.exchange(
            source_service=source_service,
            request=request,
            subject=subject,
        )
        record = StoredDelegation(
            token_hash=minted.token_hash,
            parent_token_hash=minted.parent_token_hash,
            jti=minted.jti,
            sub=minted.sub,
            aud=minted.aud,
            scopes=minted.scopes,
            iat=minted.iat,
            nbf=minted.nbf,
            exp=minted.exp,
            client_id=minted.client_id,
            act=minted.act,
            delegation=minted.delegation,
        )
        now = self._clock()
        with self._lock:
            # Atomic re-check prevents TOCTOU race if parent was revoked during exchange()
            parent_h = minted.parent_token_hash
            parent_deleg = self._delegations.get(parent_h)
            if parent_h in self._revoked_hashes or (
                parent_deleg is not None and (parent_deleg.revoked or parent_deleg.exp <= now)
            ):
                raise AttenuationError("invalid_grant", "Parent token was revoked during exchange.")
            self._delegations[minted.token_hash] = record

        return TokenExchangeResponse(
            access_token=minted.access_token,
            expires_in=minted.expires_in,
            scope=" ".join(minted.scopes),
        )

    def perform_introspect(self, *, target_service: str, raw_token: str) -> IntrospectionResponse:
        t_hash = token_lookup_key(self._pepper, raw_token)
        now = self._clock()
        with self._lock:
            stored = self._delegations.get(t_hash)
            if (
                stored is None
                or stored.revoked
                or t_hash in self._revoked_hashes
                or stored.exp <= now
                or stored.aud != target_service
            ):
                return IntrospectionResponse(active=False)
            return IntrospectionResponse(
                active=True,
                sub=stored.sub,
                aud=stored.aud,
                scope=" ".join(stored.scopes),
                exp=stored.exp,
                iat=stored.iat,
                nbf=stored.nbf,
                jti=stored.jti,
                client_id=stored.client_id,
                act=stored.act,
                wc_delegation=stored.delegation,
            )

    def perform_revoke(self, *, caller_service: str, raw_token: str) -> tuple[int, dict[str, str]]:
        t_hash = token_lookup_key(self._pepper, raw_token)
        with self._lock:
            stored = self._delegations.get(t_hash)
            if stored is None:
                return 200, {"status": "revoked"}
            if stored.client_id != caller_service:
                return 403, {
                    "error": "access_denied",
                    "error_description": "Only the requesting source service may revoke.",
                }
        self._cascade_revoke_hash(t_hash)
        return 200, {"status": "revoked"}


def create_menshen_app(state: MenshenReferenceState) -> FastAPI:
    """Create FastAPI app exposing exact Menshen token exchange, introspect, and revoke routes."""
    app = FastAPI(title="Menshen Reference Harness", docs_url=None, redoc_url=None)
    no_store_headers = {"Cache-Control": "no-store", "Pragma": "no-cache"}

    @app.post("/auth/token/exchange/")
    def exchange_endpoint(
        request: Request,
        grant_type: str = Form(...),
        subject_token: str = Form(...),
        subject_token_type: str = Form(...),
        actor_token: str = Form(...),
        actor_token_type: str = Form(...),
        audience: str = Form(...),
        scope: str = Form(...),
        resource_ids: str | None = Form(default=None),
        requested_ttl: int | None = Form(default=None),
    ) -> JSONResponse:
        if state.simulate_outage:
            return JSONResponse({"error": "temporarily_unavailable"}, status_code=503)
        caller = state.authenticate_service(request.headers.get("authorization"))
        if caller is None:
            return JSONResponse(
                {"error": "invalid_client"},
                status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="menshen"'},
            )
        try:
            req_model = TokenExchangeRequest(
                grant_type=grant_type,
                subject_token=subject_token,
                subject_token_type=subject_token_type,
                actor_token=actor_token,
                actor_token_type=actor_token_type,
                audience=audience,
                scope=scope,
                resource_ids=resource_ids,
                requested_ttl=requested_ttl,
            )
            resp = state.perform_exchange(source_service=caller, request=req_model)
        except ValueError as exc:
            return JSONResponse(
                {"error": "invalid_request", "error_description": str(exc)},
                status_code=400,
                headers=no_store_headers,
            )
        except AttenuationError as exc:
            return JSONResponse(
                {"error": exc.error, "error_description": exc.description},
                status_code=exc.status_code,
                headers=no_store_headers,
            )
        return JSONResponse(resp.model_dump(), status_code=200, headers=no_store_headers)

    @app.post("/auth/token/introspect/")
    def introspect_endpoint(
        request: Request,
        token: str = Form(...),
    ) -> JSONResponse:
        if state.simulate_outage:
            return JSONResponse({"error": "temporarily_unavailable"}, status_code=503)
        caller = state.authenticate_service(request.headers.get("authorization"))
        if caller is None:
            return JSONResponse(
                {"error": "invalid_client"},
                status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="menshen"'},
            )
        resp = state.perform_introspect(target_service=caller, raw_token=token)
        return JSONResponse(
            resp.model_dump(exclude_none=True), status_code=200, headers=no_store_headers
        )

    @app.post("/auth/token/revoke/")
    def revoke_endpoint(
        request: Request,
        token: str = Form(...),
    ) -> JSONResponse:
        if state.simulate_outage:
            return JSONResponse({"error": "temporarily_unavailable"}, status_code=503)
        caller = state.authenticate_service(request.headers.get("authorization"))
        if caller is None:
            return JSONResponse(
                {"error": "invalid_client"},
                status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="menshen"'},
            )
        status_code, payload = state.perform_revoke(caller_service=caller, raw_token=token)
        return JSONResponse(payload, status_code=status_code, headers=no_store_headers)

    return app
