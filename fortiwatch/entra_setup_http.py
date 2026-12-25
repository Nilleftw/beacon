"""Install-scoped setup and optional Entra login alongside unchanged local auth."""

from __future__ import annotations

import hmac
import json
import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import Connection, Engine, select, text
from starlette.concurrency import run_in_threadpool

from fortiwatch.audit import record_audit
from fortiwatch.auth_claims import EntraIdentity, InvalidIdentity, beacon_app_role
from fortiwatch.auth_config import OidcSettings
from fortiwatch.db import ManagedLocalAccount
from fortiwatch.entra_refresh_crypto import RefreshMaterial
from fortiwatch.entra_session_refresh import activity as renew_activity
from fortiwatch.entra_session_refresh import discard_replaced
from fortiwatch.entra_settings import EntraRegistration, EntraSettingsError, EntraStore
from fortiwatch.inventory import TrustedPrincipal, authorize, global_role
from fortiwatch.local_auth import LocalAuthSettings
from fortiwatch.managed_accounts import account_name, is_account_operator
from fortiwatch.oidc import OidcSourceError, authorization_url, exchange_code_result, load_provider
from fortiwatch.sessions import (
    COOKIE_NAME,
    _digest,
    active_local_session,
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

SETTINGS_PATH = "/api/settings/entra"
FLOW_COOKIE = "__Host-fortiwatch-entra-flow"
ACTIVATION_COOKIE = "__Host-fortiwatch-entra-activation"


def redirect_origin(local: LocalAuthSettings) -> str | None:
    origin = local.proxy_origin or local.public_origin
    p = urlsplit(origin)
    if p.scheme != "https" or not p.hostname or p.hostname in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
        return None
    return origin


def _oidc(local: LocalAuthSettings, registration: EntraRegistration) -> OidcSettings:
    origin = redirect_origin(local)
    if origin is None:
        raise PermissionError
    return OidcSettings(registration.tenant_id, registration.client_id, origin,
                        registration.client_secret, local.session_key, local.customer_tenant_id)


def _problem(status: int, code: str) -> HTTPException:
    return HTTPException(status, detail={"code": code})


def available_login(store: EntraStore, local: LocalAuthSettings) -> bool:
    try:
        return redirect_origin(local) is not None and store.read().active is not None
    except EntraSettingsError:
        # A bad or unavailable settings volume must not take local login down.
        return False


def require_entra_identity(connection: Connection, local: LocalAuthSettings,
                          principal: UUID, workspace: UUID) -> None:
    if (principal.int == 0 or workspace != local.customer_tenant_id
        or local.username_for(principal) is not None
        or connection.scalar(select(ManagedLocalAccount.principal_id).where(
            ManagedLocalAccount.principal_id == principal,
        )) is not None):
        raise PermissionError


def require_managed_entra(engine: Engine, store: EntraStore, local: LocalAuthSettings,
                          request: Request, identity: EntraIdentity, workspace: UUID) -> None:
    try:
        settings = store.read()
    except EntraSettingsError as exc:
        raise PermissionError from exc
    if (settings.active is None or settings.activation_id is None
        or identity.tenant_id != settings.active.tenant_id):
        raise PermissionError
    cookie = request.cookies.get(COOKIE_NAME, "")
    supplied = request.cookies.get(ACTIVATION_COOKIE, "")
    expected = _digest(local.session_key, f"entra-active:{settings.activation_id}:{cookie}")
    if not supplied.isascii() or not hmac.compare_digest(supplied, expected):
        raise PermissionError
    with engine.begin() as connection:
        require_entra_identity(connection, local, identity.principal_id, workspace)
        if identity.authorized_role not in {"viewer", "analyst", "admin"}:
            raise PermissionError
        authorize(connection, TrustedPrincipal(identity.principal_id,
                  entra_session_hash=_digest(local.session_key, cookie)), workspace)


class OperatorCsrfDenied(PermissionError):
    """The Operator exists, but this request lacks a valid CSRF proof."""


def operator_session_valid(connection: Connection, local: LocalAuthSettings,
                           principal: TrustedPrincipal, cookie: str) -> bool:
    if principal.entra_session_hash is not None:
        role = connection.scalar(select(global_role(principal.id, principal.entra_session_hash)))
        return (hmac.compare_digest(principal.entra_session_hash, _digest(local.session_key, cookie))
                and role == "admin")
    return (active_local_session(connection, local.session_key, cookie, principal.id)
            and is_account_operator(connection, local, principal.id))


def require_operator_principal(engine: Engine, store: EntraStore, local: LocalAuthSettings,
                               request: Request, *, write: bool = False) -> TrustedPrincipal:
    """One server-authorized Operator role, irrespective of sign-in method."""
    cookie = request.cookies.get(COOKIE_NAME, "")
    scope = session_scope(engine, local.session_key, cookie)
    if scope is None:
        raise PermissionError
    identity, workspace = scope
    if identity.tenant_id.int:
        require_managed_entra(engine, store, local, request, identity, workspace)
        actor = TrustedPrincipal(identity.principal_id, entra_session_hash=_digest(local.session_key, cookie))
    else:
        actor = TrustedPrincipal(identity.principal_id)
    with engine.begin() as conn:
        if not operator_session_valid(conn, local, actor, cookie):
            raise PermissionError
    if write:
        try:
            verify_csrf(engine, local.session_key, cookie, request.headers.get("X-CSRF-Token", ""),
                        request.headers.get("Origin"), local.allowed_origins)
        except PermissionError as exc:
            raise OperatorCsrfDenied from exc
    return actor


def _browser_response(response: Response) -> Response:
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _flow_result(test: bool, result: str) -> Response:
    target = ("/?entra-test=" + result + "#/settings/sso") if test else (
        "/" if result == "passed" else "/?microsoft=renewal-unavailable"
        if result == "renewal-unavailable" else "/?microsoft=unavailable"
    )
    response = RedirectResponse(target, status_code=303)
    response.delete_cookie(FLOW_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return _browser_response(response)


async def _body(request: Request, allowed: set[str]) -> dict[str, object]:
    try:
        if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/json":
            raise ValueError
        raw = await request.body()
        if len(raw) > 8192:
            raise ValueError
        result = json.loads(raw)
        if not isinstance(result, dict) or set(result) != allowed:
            raise ValueError
    except (ValueError, RecursionError, UnicodeError):
        raise _problem(422, "ENTRA_INVALID_SETTINGS") from None
    return result


def _uuid(value: object) -> UUID:
    try:
        if not isinstance(value, str) or len(value) != 36:
            raise ValueError
        result = UUID(value)
        if not result.int or str(result) != value.lower():
            raise ValueError
        return result
    except ValueError:
        raise _problem(422, "ENTRA_INVALID_SETTINGS") from None


def install_managed_routes(app: FastAPI, engine: Engine, local: LocalAuthSettings,
                           store: EntraStore, client_factory: Callable[[], httpx.Client]) -> None:
    def operator(request: Request, *, write: bool = False) -> TrustedPrincipal:
        try:
            return require_operator_principal(engine, store, local, request, write=write)
        except OperatorCsrfDenied as exc:
            raise _problem(403, "CSRF_DENIED") from exc
        except PermissionError as exc:
            raise _problem(403, "OPERATOR_REQUIRED") from exc

    def audit(request: Request, actor: TrustedPrincipal, action: str) -> None:
        if operator(request) != actor:
            raise _problem(403, "OPERATOR_REQUIRED")
        with engine.begin() as connection:
            if authorize(connection, actor, local.customer_tenant_id, write=True).role != "admin":
                raise _problem(403, "OPERATOR_REQUIRED")
            record_audit(connection, local.customer_tenant_id, actor.id, action, local.customer_tenant_id)

    def state_response() -> dict[str, object]:
        state = store.status()
        origin = redirect_origin(local)
        available = state["can_manage"] and origin is not None
        with engine.begin() as conn:
            sync_status = conn.scalar(text("SELECT public.entra_sync_status()"))
        return {"managed": False, "available": available, "active": state["active"] is not None,
                "redirect_uri": origin + "/auth/callback" if origin else None,
                "draft": state["draft"], "active_config": state["active"], "advisory_sync": sync_status}

    graph_path = SETTINGS_PATH + "/advisory-sync"
    graph_dir = os.environ.get("FW_ENTRA_GRAPH_SETTINGS_DIR")
    graph = EntraStore(Path(graph_dir) if graph_dir else None,
                       installation_managed=os.environ.get("BEACON_ENTRA_SYNC_AVAILABLE") != "1")

    def graph_state() -> dict[str, object]:
        state = graph.status()
        with engine.begin() as conn:
            status = conn.scalar(text("SELECT public.entra_graph_config_status()"))
        draft = state["draft"]
        matching = isinstance(draft, dict) and status.get("revision") == draft["revision"]
        return {"available": bool(state["can_manage"] and store.read().active),
                "draft": draft, "matching": matching, "enabled": matching and status.get("enabled", False),
                "test": status.get("test") if matching else None,
                "test_fresh": matching and status.get("test_fresh", False),
                "worker_ready": matching and status.get("worker_ready", False),
                "candidates": status.get("candidates", [])}

    @app.get(graph_path)
    def graph_status(request: Request) -> dict[str, object]:
        operator(request)
        return graph_state()

    def graph_mutation(request: Request, actor: TrustedPrincipal, action: str,
                       data: dict[str, object]) -> dict[str, object]:
        active = store.read()
        if not graph_state()["available"] or active.active is None or active.activation_id is None:
            raise _problem(409, "ENTRA_GRAPH_UNAVAILABLE")
        with store.active_login(active.activation_id):
            audit(request, actor, action)
            if action == "ENTRA_GRAPH_DRAFT_SAVED":
                client = _uuid(data["client_id"])
                expected = _uuid(data["revision"]) if data["revision"] is not None else None
                secret = data["client_secret"]
                if (client == active.active.client_id or not isinstance(secret, str)
                    or len(secret)>4096 or any(not 33 <= ord(c) <= 126 for c in secret)):
                    raise _problem(422, "ENTRA_INVALID_SETTINGS")
                previous = graph.read().draft
                if (previous.revision if previous else None) != expected:
                    raise _problem(409, "ENTRA_DRAFT_CHANGED")
                if not secret and (previous is None or previous.client_id != client
                                   or previous.tenant_id != active.active.tenant_id):
                    raise _problem(422, "ENTRA_SECRET_REQUIRED")
                if secret and len(secret) < 32:
                    raise _problem(422, "ENTRA_INVALID_SETTINGS")
                # Stop the previous revision before writing a separate protected file.
                with engine.begin() as conn:
                    if not conn.scalar(text("SELECT public.configure_entra_graph(:activation,NULL)"),
                                       {"activation": active.activation_id}):
                        raise _problem(409, "ENTRA_ACTIVE_CHANGED")
                saved = graph.save_draft(tenant_id=active.active.tenant_id,client_id=client,
                                         client_secret=secret or None,expected_revision=expected)
                assert saved.draft is not None
                with engine.begin() as conn:
                    if not conn.scalar(text("SELECT public.configure_entra_graph(:activation,:revision)"),
                                       {"activation": active.activation_id,"revision": saved.draft.revision}):
                        raise _problem(409, "ENTRA_ACTIVE_CHANGED")
            else:
                revision = _uuid(data["revision"])
                draft = graph.read().draft
                if not draft or draft.revision != revision or draft.tenant_id != active.active.tenant_id:
                    raise _problem(409, "ENTRA_DRAFT_CHANGED")
                args = {"activation": active.activation_id,"revision": revision}
                if action == "ENTRA_GRAPH_TEST_REQUESTED":
                    args["person"] = _uuid(data["person"])
                    statement = "SELECT public.request_entra_graph_test(:activation,:revision,:person)"
                elif action == "ENTRA_GRAPH_ENABLED":
                    statement = "SELECT public.enable_entra_graph(:activation,:revision)"
                else:
                    statement = "SELECT public.configure_entra_graph(:activation,:revision)"
                with engine.begin() as conn:
                    if not conn.scalar(text(statement),args):
                        raise _problem(409, "ENTRA_GRAPH_TEST_REQUIRED")
            return graph_state()

    @app.put(graph_path)
    async def graph_save(request: Request) -> dict[str, object]:
        actor = await run_in_threadpool(operator,request,write=True)
        data = await _body(request,{"client_id","client_secret","revision"})
        return await run_in_threadpool(graph_mutation,request,actor,"ENTRA_GRAPH_DRAFT_SAVED",data)

    @app.post(graph_path + "/{operation}")
    async def graph_action(operation: str,request: Request) -> dict[str, object]:
        actor = await run_in_threadpool(operator,request,write=True)
        if operation not in {"test","enable","disable"}:
            raise _problem(404,"ENTRA_GRAPH_UNAVAILABLE")
        data = await _body(request,{"revision","person"} if operation=="test" else {"revision"})
        action = {"test":"ENTRA_GRAPH_TEST_REQUESTED","enable":"ENTRA_GRAPH_ENABLED",
                  "disable":"ENTRA_GRAPH_DISABLED"}[operation]
        return await run_in_threadpool(graph_mutation,request,actor,action,data)

    def guard() -> None:
        if not state_response()["available"]:
            raise _problem(503, "ENTRA_SETTINGS_UNAVAILABLE")

    @app.exception_handler(EntraSettingsError)
    def settings_error(_request: Request, error: EntraSettingsError) -> JSONResponse:
        status = 503 if error.code == "ENTRA_SETTINGS_UNAVAILABLE" else 409
        return JSONResponse({"detail": {"code": error.code}}, status_code=status)

    @app.get(SETTINGS_PATH)
    def status(request: Request) -> dict[str, object]:
        operator(request)
        return state_response()

    @app.put(SETTINGS_PATH)
    async def save(request: Request) -> dict[str, object]:
        actor = await run_in_threadpool(operator, request, write=True)
        data = await _body(request, {"tenant_id", "client_id", "client_secret", "expected_revision"})
        tenant, client = _uuid(data["tenant_id"]), _uuid(data["client_id"])
        expected = _uuid(data["expected_revision"]) if data["expected_revision"] is not None else None
        secret = data["client_secret"]
        if not isinstance(secret, str) or len(secret) > 4096 or any(not 33 <= ord(c) <= 126 for c in secret):
            raise _problem(422, "ENTRA_INVALID_SETTINGS")
        def update() -> dict[str, object]:
            guard()
            audit(request, actor, "ENTRA_SETUP_DRAFT_SUBMITTED")
            store.save_draft(tenant_id=tenant, client_id=client, client_secret=secret or None,
                             expected_revision=expected)
            return state_response()
        return await run_in_threadpool(update)

    def start(request: Request, config: OidcSettings, revision: UUID,
              *, test: bool, renewable: bool = False) -> tuple[str, str]:
        with client_factory() as client:
            metadata = load_provider(client, config)
        oauth = new_oauth_request()
        oauth = replace(oauth, state=("test-" if test else "login-" if renewable else "fixed-") + oauth.state)
        cookie = create_session(engine, local.session_key).cookie
        binder = request.cookies.get(COOKIE_NAME, "") if test else ""
        begin_oauth(engine, local.session_key, cookie, f"{oauth.state}:{revision}:{binder}",
                    oauth.nonce, oauth.code_verifier, local.customer_tenant_id)
        return authorization_url(config, metadata, oauth, renewable=renewable), cookie

    @app.post(SETTINGS_PATH + "/test")
    async def test_start(request: Request) -> Response:
        await run_in_threadpool(operator, request, write=True)
        revision = _uuid((await _body(request, {"revision"}))["revision"])
        def prepare() -> Response:
            guard()
            if request.headers.get("Origin") != redirect_origin(local):
                raise _problem(409, "ENTRA_SETUP_ORIGIN_REQUIRED")
            draft = store.read().draft
            if draft is None or draft.revision != revision:
                raise _problem(409, "ENTRA_DRAFT_CHANGED")
            try:
                url, cookie = start(request, _oidc(local, draft), revision, test=True)
            except OidcSourceError:
                raise _problem(503, "ENTRA_PROVIDER_UNAVAILABLE") from None
            response = JSONResponse({"url": url})
            response.set_cookie(FLOW_COOKIE, cookie, max_age=600, path="/",
                                secure=True, httponly=True, samesite="lax")
            return _browser_response(response)
        return await run_in_threadpool(prepare)

    def invalidate_managed_sessions() -> None:
        # Commit before file replacement. Even a failed write leaves delivery
        # disabled until a fresh sign-in, operator approval and mailbox proof.
        with engine.begin() as conn:
            conn.execute(text("SELECT public.invalidate_entra_mail(NULL)"))
            conn.execute(text("DELETE FROM auth_sessions WHERE entra_app_role IS NOT NULL"))

    @app.post(SETTINGS_PATH + "/enable")
    async def enable(request: Request) -> dict[str, object]:
        actor = await run_in_threadpool(operator, request, write=True)
        revision = _uuid((await _body(request, {"revision"}))["revision"])
        def activate() -> dict[str, object]:
            guard()
            audit(request, actor, "ENTRA_SETUP_ACTIVATION_REQUESTED")
            store.enable(revision, invalidate=invalidate_managed_sessions)
            return state_response()
        return await run_in_threadpool(activate)

    @app.post(SETTINGS_PATH + "/disable")
    async def disable(request: Request) -> dict[str, object]:
        actor = await run_in_threadpool(operator, request, write=True)
        revision = _uuid((await _body(request, {"revision"}))["revision"])
        def deactivate() -> dict[str, object]:
            guard()
            audit(request, actor, "ENTRA_SETUP_DEACTIVATION_REQUESTED")
            store.disable(revision, invalidate=invalidate_managed_sessions)
            return state_response()
        return await run_in_threadpool(deactivate)

    def has_valid_sign_in(request: Request) -> bool:
        scope = session_scope(engine, local.session_key, request.cookies.get(COOKIE_NAME, ""))
        if scope is None:
            return False
        identity, workspace = scope
        try:
            if identity.tenant_id.int:
                require_managed_entra(engine, store, local, request, identity, workspace)
            else:
                with engine.begin() as connection:
                    if account_name(connection, local, identity.principal_id) is None:
                        return False
                    authorize(connection, TrustedPrincipal(identity.principal_id), workspace)
        except PermissionError:
            return False
        return True

    @app.get("/auth/login")
    def login(request: Request, renewal: str | None = None) -> Response:
        if renewal not in {None, "off"} or set(request.query_params) - {"renewal"}:
            return Response(status_code=400)
        if has_valid_sign_in(request):
            return RedirectResponse("/", status_code=303)
        try:
            state = store.read()
            if state.active is None or state.activation_id is None:
                raise PermissionError
            url, cookie = start(request, _oidc(local, state.active), state.activation_id, test=False,
                                renewable=renewal != "off")
        except (EntraSettingsError, OidcSourceError, PermissionError):
            return _flow_result(False, "failed")
        response = RedirectResponse(url, status_code=302)
        response.set_cookie(FLOW_COOKIE, cookie, max_age=600, path="/",
                            secure=True, httponly=True, samesite="lax")
        return _browser_response(response)

    @app.get("/auth/callback")
    def callback(request: Request) -> Response:
        codes, states = request.query_params.getlist("code"), request.query_params.getlist("state")
        test = bool(states and states[0].startswith("test-"))
        pending = request.cookies.get(FLOW_COOKIE, "")
        errors = request.query_params.getlist("error")
        if (len(states) != 1 or not 32 <= len(states[0]) <= 64 or not pending
            or (len(codes) != 1 and len(errors) != 1) or (codes and errors)):
            return _flow_result(test, "failed")
        renewable = not test and states[0].startswith("login-")
        try:
            if test:
                actor = operator(request)
            elif not states[0].startswith(("login-", "fixed-")) or has_valid_sign_in(request):
                raise PermissionError
            state = store.read()
            config = state.draft if test else state.active
            revision = config.revision if config and test else state.activation_id
            if config is None or revision is None:
                raise PermissionError
            settings = _oidc(local, config)
            binder = request.cookies.get(COOKIE_NAME, "") if test else ""
            nonce, verifier, workspace = consume_oauth(
                engine, local.session_key, pending, f"{states[0]}:{revision}:{binder}",
            )
            if errors:
                revoke_session(engine, local.session_key, pending)
                return _flow_result(test, "renewal-unavailable" if renewable else "failed")
            with client_factory() as client:
                metadata = load_provider(client, settings)
                result = exchange_code_result(client, settings, metadata, codes[0], verifier, nonce,
                                              renewable=renewable)
                identity = result.identity
            if identity.tenant_id != config.tenant_id:
                raise PermissionError
            with engine.begin() as connection:
                require_entra_identity(connection, local, identity.principal_id, workspace)
            role = beacon_app_role(identity)

            def bind_mail(cookie: str | None) -> None:
                with engine.begin() as conn:
                    if cookie:
                        conn.execute(text("SELECT public.bind_entra_sync_context("
                                          ":directory,:app,:activation)"),
                                     {"directory": identity.tenant_id, "app": config.client_id,
                                      "activation": revision})
                    conn.execute(text("""
                        SELECT public.bind_entra_advisory(:directory,:person,:registration,:session)
                    """), {"directory": identity.tenant_id, "person": identity.principal_id,
                           "registration": revision,
                           "session": _digest(local.session_key, cookie) if cookie else None})

            if role is None:
                if not test:
                    with store.active_login(revision):
                        bind_mail(None)
                revoke_session(engine, local.session_key, pending)
                return _flow_result(test, "missing-role" if test else "failed")
            if test:
                if operator(request) != actor:
                    raise PermissionError
                audit(request, actor, "ENTRA_SETUP_TEST_VERIFIED")
                store.mark_tested(config.revision)
                revoke_session(engine, local.session_key, pending)
                return _flow_result(True, "passed")
            renewal_data = None
            if (result.refresh_token is not None and identity.subject is not None
                and identity.issued_at is not None):
                renewal_data = (config.client_id, revision, RefreshMaterial(
                    result.refresh_token, nonce, identity.subject, identity.issued_at, identity.auth_time,
                ))
            with store.active_login(revision):
                tokens = complete_login(
                    engine, local.session_key, pending, identity, config.tenant_id, workspace,
                    managed_app_role=role, renewal=renewal_data, minutes=local.session_minutes,
                )
                bind_mail(tokens.cookie)
                discard_replaced(engine, local, state, request)
            response = _flow_result(False, "passed")
            minutes = local.session_minutes if renewal_data is not None else min(30, local.session_minutes)
            set_session_cookie(response, tokens.cookie, minutes=minutes)
            set_csrf_cookie(response, tokens.csrf, minutes=minutes)
            response.set_cookie(ACTIVATION_COOKIE, _digest(local.session_key,
                                f"entra-active:{revision}:{tokens.cookie}"), max_age=minutes * 60,
                                path="/", secure=True, httponly=True, samesite="lax")
            return response
        except OidcSourceError:
            return _flow_result(test, "renewal-unavailable" if renewable else "failed")
        except (EntraSettingsError, HTTPException, PermissionError, ValueError, InvalidIdentity):
            return _flow_result(test, "failed")

    @app.post("/auth/entra/activity")
    async def activity(request: Request) -> Response:
        if request.query_params:
            return Response(status_code=400)
        await _body(request, set())
        return await run_in_threadpool(renew_activity, engine, store, local, request, client_factory, _oidc)


def install_deployment_status(app: FastAPI, engine: Engine, oidc: OidcSettings) -> None:
    @app.get(SETTINGS_PATH)
    def deployment_status(request: Request) -> dict[str, object]:
        scope = session_scope(engine, oidc.session_key, request.cookies.get(COOKIE_NAME, ""))
        if oidc.emergency is None or scope is None or scope[0].tenant_id.int:
            raise _problem(403, "OPERATOR_REQUIRED")
        with engine.begin() as connection:
            if not is_account_operator(connection, oidc.emergency, scope[0].principal_id):
                raise _problem(403, "OPERATOR_REQUIRED")
        return {"managed": True, "available": False, "active": True, "redirect_uri": oidc.redirect_uri,
                "draft": None,
                "active_config": {"tenant_id": str(oidc.tenant_id), "client_id": str(oidc.client_id)}}
