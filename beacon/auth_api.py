"""Closed-by-default production OIDC login endpoints, without customer data routes."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from uuid import UUID

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.base import RequestResponseEndpoint

from beacon.auth_claims import InvalidIdentity
from beacon.auth_config import OidcSettings
from beacon.entra_setup_http import install_deployment_status
from beacon.inventory import TrustedPrincipal, authorize
from beacon.local_auth_api import LocalAuthApiSettings, register_local_login
from beacon.local_recovery_http import register_recovery_http
from beacon.oidc import OidcSourceError, authorization_url, exchange_code, load_provider
from beacon.sessions import (
    COOKIE_NAME,
    CSRF_COOKIE_NAME,
    begin_oauth,
    complete_login,
    consume_oauth,
    create_session,
    new_oauth_request,
    revoke_session,
    session_scope,
    set_csrf_cookie,
    set_session_cookie,
    verify_csrf,
)
from beacon.sign_in_access import active_identity, require_identity


@dataclass(frozen=True)
class AuthApiSettings:
    environment: str
    database_url: str
    oidc: OidcSettings
    recovery_origin: str | None = None

    @classmethod
    def from_env(cls) -> AuthApiSettings:
        return cls(os.environ.get("BEACON_ENV", ""),
                   os.environ.get("BEACON_DATABASE_URL", ""), OidcSettings.from_env())


def create_auth_app(
    settings: AuthApiSettings | None = None,
    client_factory: Callable[[], httpx.Client] = httpx.Client,
) -> FastAPI:
    settings = settings or AuthApiSettings.from_env()
    if settings.environment != "production" or os.environ.get("BEACON_DEV_AUTH") == "1":
        raise RuntimeError("production authentication forbids development auth")
    if not settings.database_url.startswith("postgresql+psycopg://"):
        raise RuntimeError("production authentication requires PostgreSQL")
    engine = create_engine(settings.database_url, pool_pre_ping=True, hide_parameters=True)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            if settings.oidc.emergency is not None:
                from beacon.session_policy import enforce_deployment_cap

                cap = settings.oidc.emergency.deployment_maximum_minutes
                if cap is not None:
                    with engine.begin() as conn:
                        enforce_deployment_cap(conn, cap)
            yield
        finally:
            engine.dispose()

    app = FastAPI(title="Beacon authentication", lifespan=lifespan)

    install_deployment_status(app, engine, settings.oidc)
    if settings.oidc.emergency:
        local = LocalAuthApiSettings(settings.database_url, settings.oidc.emergency)
        register_local_login(app, engine, local, emergency=settings.oidc)
        if settings.recovery_origin is not None and settings.oidc.emergency.bootstrap_database_credential:
            register_recovery_http(
                app, engine, settings.oidc.emergency, settings.recovery_origin, mode="hybrid",
            )

    @app.middleware("http")
    async def no_cache(request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.exception_handler(SQLAlchemyError)
    async def database_error(_request: Request, _exc: SQLAlchemyError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"error": {"code": "DATABASE_UNAVAILABLE"}})

    @app.get("/auth/login")
    def login(request: Request, customer_tenant_id: UUID | None = None) -> Response:
        workspace_id = settings.oidc.default_workspace_id or customer_tenant_id
        if workspace_id is None or customer_tenant_id not in {None, workspace_id}:
            return JSONResponse(status_code=400, content={"error": {"code": "INVALID_WORKSPACE"}})
        if settings.oidc.emergency and active_identity(
            engine, settings.oidc, request.cookies.get(COOKIE_NAME, ""),
        ):
            return RedirectResponse("/", status_code=303)
        try:
            with client_factory() as client:
                provider = load_provider(client, settings.oidc)
        except OidcSourceError:
            return RedirectResponse("/?microsoft=unavailable", status_code=303)
        tokens = create_session(engine, settings.oidc.session_key)
        oauth = new_oauth_request()
        begin_oauth(engine, settings.oidc.session_key, tokens.cookie, oauth.state,
                    oauth.nonce, oauth.code_verifier, workspace_id)
        response = RedirectResponse(authorization_url(settings.oidc, provider, oauth), status_code=302)
        set_session_cookie(response, tokens.cookie)
        return response

    @app.get("/auth/callback")
    def callback(request: Request) -> Response:
        params = request.query_params
        codes = params.getlist("code")
        states = params.getlist("state")
        cookie = request.cookies.get(COOKIE_NAME, "")
        if len(codes) != 1 or len(states) != 1 or not cookie:
            return JSONResponse(status_code=401, content={"error": {"code": "LOGIN_FAILED"}})
        try:
            nonce, verifier, customer_tenant_id = consume_oauth(
                engine, settings.oidc.session_key, cookie, states[0],
            )
            with client_factory() as client:
                provider = load_provider(client, settings.oidc)
                identity = exchange_code(client, settings.oidc, provider, codes[0], verifier, nonce)
            if settings.oidc.viewer_id is not None:
                if identity.tenant_id != settings.oidc.tenant_id:
                    raise PermissionError
                with engine.begin() as connection:
                    require_identity(connection, settings.oidc, identity.tenant_id,
                                     identity.principal_id, customer_tenant_id)
            tokens = complete_login(engine, settings.oidc.session_key, cookie, identity,
                                    settings.oidc.tenant_id, customer_tenant_id,
                                    minutes=(settings.oidc.emergency.deployment_maximum_minutes
                                             if settings.oidc.emergency is not None else None))
        except (PermissionError, ValueError, OidcSourceError, InvalidIdentity):
            return JSONResponse(status_code=401, content={"error": {"code": "LOGIN_FAILED"}})
        response = RedirectResponse("/", status_code=303)
        set_session_cookie(response, tokens.cookie, seconds=tokens.cookie_seconds)
        set_csrf_cookie(response, tokens.csrf, seconds=tokens.cookie_seconds)
        return response

    @app.get("/auth/session")
    def session(request: Request) -> dict[str, object]:
        cookie = request.cookies.get(COOKIE_NAME, "")
        scope = session_scope(engine, settings.oidc.session_key, cookie)
        signed_out: dict[str, object] = {"authenticated": False}
        if settings.oidc.default_workspace_id is not None:
            signed_out["auth_mode"] = "entra"
        if settings.oidc.emergency:
            signed_out["local_available"] = True
        if scope is None:
            return signed_out
        try:
            with engine.begin() as connection:
                require_identity(connection, settings.oidc, scope[0].tenant_id,
                                 scope[0].principal_id, scope[1])
                if scope[0].tenant_id.int == 0 and settings.oidc.emergency:
                    return {"authenticated": True, "auth_mode": "local", "customer_tenant_id": scope[1],
                            "username": settings.oidc.emergency.username, "can_manage_sso": True,
                            "can_manage_security": True,
                            **({"can_change_password": True} if settings.oidc.emergency.can_change_password
                               else {})}
                if settings.oidc.viewer_id is None:
                    authorize(connection, TrustedPrincipal(scope[0].principal_id), scope[1])
        except PermissionError:
            return signed_out
        result: dict[str, object] = {"authenticated": True, "customer_tenant_id": scope[1]}
        if scope[0].username is not None:
            result["username"] = scope[0].username
        if scope[0].account_label is not None:
            result["account_label"] = scope[0].account_label
        return result

    @app.post("/auth/logout")
    def logout(request: Request) -> Response:
        cookie = request.cookies.get(COOKIE_NAME, "")
        csrf = request.headers.get("X-CSRF-Token", "")
        try:
            verify_csrf(engine, settings.oidc.session_key, cookie, csrf,
                        request.headers.get("Origin"), settings.oidc.public_origin)
        except PermissionError:
            return JSONResponse(status_code=403, content={"error": {"code": "CSRF_DENIED"}})
        revoke_session(engine, settings.oidc.session_key, cookie)
        response = Response(status_code=204)
        response.delete_cookie(COOKIE_NAME, path="/", secure=True, httponly=True, samesite="lax")
        response.delete_cookie(CSRF_COOKIE_NAME, path="/", secure=True, samesite="lax")
        return response

    return app


def create_app_from_env() -> FastAPI:
    return create_auth_app()
