"""Explicit local production login using database-backed attempt throttling."""

from __future__ import annotations

import json
import os
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal, cast
from uuid import UUID

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Connection, Engine, create_engine, delete, func, select, text, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from beacon import login_protection
from beacon.account_invitations import cancel_invitation, queue_invitation
from beacon.audit import record_audit, record_failed_login
from beacon.auth_config import OidcSettings
from beacon.bootstrap_credential import (
    BootMode,
    bind_mature_login,
    bootstrap_login_credential,
    change_password,
)
from beacon.db import AuthSession
from beacon.db import ManagedLocalAccount as Account
from beacon.entra_session_refresh import renewal_candidate, revoke_renewable
from beacon.entra_settings import EntraSettingsError, EntraStore
from beacon.entra_setup_http import (
    ACTIVATION_COOKIE,
    OperatorCsrfDenied,
    available_login,
    install_managed_routes,
    operator_session_valid,
    redirect_origin,
    require_managed_entra,
    require_operator_principal,
)
from beacon.inventory import TrustedPrincipal, authorize
from beacon.local_auth import LocalAuthSettings, hash_password, verify_password
from beacon.local_login_admission import admit, reserve_hash_lane, serialize_name
from beacon.local_recovery import _validate_origin
from beacon.local_recovery_http import (
    _submit_reset_intake,
    managed_recovery_ready,
    register_recovery_http,
)
from beacon.managed_accounts import (
    AccountProfileFieldError,
    account_name,
    administrative_recovery,
    assign_api_access,
    assign_roles,
    change_account,
    create_account,
    create_invited_account,
    create_role,
    custom_roles,
    edit_account,
    is_account_operator,
    list_accounts,
    lock_account_changes,
)
from beacon.password_policy import PasswordPolicyError, origin_context, validate_new_password
from beacon.session_policy import policy_for_login
from beacon.sessions import (
    COOKIE_NAME,
    CSRF_COOKIE_NAME,
    SessionTokens,
    active_local_session,
    issue_local_login,
    record_local_activity,
    revoke_session,
    session_scope,
    set_csrf_cookie,
    set_session_cookie,
    verify_csrf,
)
from beacon.sessions import (
    _digest as session_digest,
)
from beacon.sign_in_access import active_identity, require_bootstrap
from beacon.user_teams import list_user_teams, set_entra_account_comment, set_user_team


@dataclass(frozen=True)
class LocalAuthApiSettings:
    database_url: str
    auth: LocalAuthSettings
    recovery_origin: str | None = None


class Activity(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AccountRoles(BaseModel):
    model_config = ConfigDict(extra="forbid")
    roles: list[str] = Field(min_length=1, max_length=16)


class UserTeamChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["local", "entra"]
    expected_team: str | None = Field(max_length=120)
    team: str | None = Field(max_length=120)


class EntraMailPermission(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved: bool = Field(strict=True)
    revision: UUID


class EntraAccountComment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_comment: str | None = Field(max_length=80)
    comment: str | None = Field(max_length=240)


class ApiAccessChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


class ApiTokenCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    scopes: list[str] = Field(min_length=1, max_length=6)
    days: Literal[30, 90, 180, 365] = 30


class RoleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    permissions: list[str] = Field(min_length=1, max_length=16)


class AccountCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=80)
    recovery_email: str | None = Field(default=None, max_length=254)


class AccountInvite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=80)
    recovery_email: str = Field(min_length=3, max_length=254)
    role: Literal["viewer", "technician", "operator"]


class AccountEdit(AccountCreate):
    model_config = ConfigDict(extra="forbid")
    expected_username: str = Field(min_length=3, max_length=80)
    expected_comment: str | None = Field(max_length=240)
    comment: str | None = Field(max_length=240)
    expected_recovery_email: str | None = Field(default=None, max_length=254)


class AccountRemovalConfirmation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=80)


def create_local_auth_app(
    settings: LocalAuthApiSettings, client_factory: Callable[[], httpx.Client] = httpx.Client,
) -> FastAPI:
    if not settings.database_url.startswith("postgresql+psycopg://"):
        raise RuntimeError("local auth requires PostgreSQL")
    engine = create_engine(settings.database_url, pool_pre_ping=True, hide_parameters=True)
    app = FastAPI(title="Beacon local authentication")

    @app.exception_handler(SQLAlchemyError)
    async def database_error(_request: Request, _exc: SQLAlchemyError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"error": {"code": "DATABASE_UNAVAILABLE"}})

    entra = EntraStore.from_env(os.environ)
    register_local_login(app, engine, settings, entra=entra)
    install_managed_routes(app, engine, settings.auth, entra, client_factory)
    if settings.recovery_origin is not None:
        register_recovery_http(app, engine, settings.auth, settings.recovery_origin)

    @app.get("/auth/session")
    def session(request: Request) -> dict[str, object]:
        scope = session_scope(engine, settings.auth.session_key, request.cookies.get(COOKIE_NAME, ""))
        def signed_out() -> dict[str, object]:
            if available_login(entra, settings.auth):
                return {"authenticated": False, "auth_mode": "entra", "local_available": True,
                        "microsoft_login_url": f"{redirect_origin(settings.auth)}/auth/login"}
            return {"authenticated": False, "auth_mode": "local"}

        if scope is None:
            result = signed_out()
            if renewal_candidate(engine, entra, settings.auth, request):
                result["renewal_required"] = True
            return result
        if scope[0].tenant_id.int:
            try:
                require_managed_entra(engine, entra, settings.auth, request, *scope)
            except PermissionError:
                return signed_out()
            renewable = renewal_candidate(engine, entra, settings.auth, request)
            return {"authenticated": True, "auth_mode": "entra", "local_available": True,
                    "customer_tenant_id": scope[1], "username": scope[0].username,
                    "account_label": scope[0].account_label, "entra_role": scope[0].authorized_role,
                    **({"renewable": True} if renewable else {}),
                    **({"can_manage_accounts": True, "can_manage_sso": True}
                       if scope[0].authorized_role == "admin" else {})}
        principal = scope[0].principal_id
        try:
            with engine.begin() as connection:
                username = account_name(connection, settings.auth, principal)
                if username is None:
                    return signed_out()
                authorize(connection, TrustedPrincipal(principal), scope[1])
                operator = is_account_operator(connection, settings.auth, principal)
                from beacon.feature_permissions import account_features
                access = (account_features(connection, principal)
                          if settings.auth.username_for(principal) is None else None)
        except PermissionError:
            return signed_out()
        return {"authenticated": True, "auth_mode": "local", "customer_tenant_id": scope[1],
                "username": username,
                **({"can_change_password": True} if settings.auth.username_for(principal) is None
                   or (operator and principal == settings.auth.principal_id
                       and settings.auth.can_change_password) else {}),
                **({"can_manage_accounts": True} if operator else {}),
                **({"api_tokens_available": True} if access is not None else {}),
                **({"feature_permissions": sorted(access.permissions),
                    "restricted_features": not access.legacy_read}
                   if access is not None and not access.unrestricted_write else {})}

    def account_actor(request: Request, *, write: bool = False) -> TrustedPrincipal:
        try:
            return require_operator_principal(engine, entra, settings.auth, request, write=write)
        except OperatorCsrfDenied as exc:
            raise HTTPException(status_code=403, detail={"code": "CSRF_DENIED"}) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail={"code": "ACCOUNT_ADMIN_DENIED"}) from exc

    def check_operator(connection: Connection, request: Request, actor: TrustedPrincipal) -> None:
        cookie = request.cookies.get(COOKIE_NAME, "")
        if ((actor.entra_session_hash is not None and account_actor(request) != actor)
                or not operator_session_valid(connection, settings.auth, actor, cookie)):
            raise HTTPException(status_code=403, detail={"code": "ACCOUNT_ADMIN_DENIED"})

    def own_token_actor(request: Request, *, write: bool = False) -> UUID:
        cookie = request.cookies.get(COOKIE_NAME, "")
        if request.headers.getlist("authorization"):
            raise HTTPException(403, detail={"code": "API_SCOPE_DENIED"})
        scope = session_scope(engine, settings.auth.session_key, cookie)
        if scope is None or scope[0].tenant_id.int:
            raise HTTPException(403, detail={"code": "API_TOKENS_UNAVAILABLE"})
        principal = scope[0].principal_id
        if settings.auth.username_for(principal) is not None:
            raise HTTPException(403, detail={"code": "API_TOKENS_UNAVAILABLE"})
        if write:
            verify_csrf(engine, settings.auth.session_key, cookie,
                        request.headers.get("X-CSRF-Token", ""), request.headers.get("Origin"),
                        settings.auth.allowed_origins)
        return principal

    def check_token_owner(connection: Connection, request: Request, principal: UUID) -> None:
        # Keep the account row locked across issuance/revocation. Gate changes,
        # password reset and blocking serialize against this same row.
        valid = connection.scalar(select(Account.principal_id).where(
            Account.principal_id == principal, Account.blocked_at.is_(None),
            Account.removed_at.is_(None), Account.temporary_until.is_(None),
        ).with_for_update())
        if valid is None or not active_local_session(
            connection, settings.auth.session_key, request.cookies.get(COOKIE_NAME, ""), principal,
        ):
            raise HTTPException(403, detail={"code": "API_TOKENS_UNAVAILABLE"})

    @app.get("/api/account/api-tokens")
    def own_api_tokens(request: Request) -> dict[str, object]:
        from beacon.api_tokens import metadata

        principal = own_token_actor(request)
        with engine.begin() as connection:
            check_token_owner(connection, request, principal)
            return metadata(connection, principal)

    @app.post("/api/account/api-tokens", status_code=201)
    def create_api_token(request: Request, body: ApiTokenCreate) -> dict[str, object]:
        from beacon.api_tokens import create

        principal = own_token_actor(request, write=True)
        with engine.begin() as connection:
            lock_account_changes(connection)
            check_token_owner(connection, request, principal)
            token, item = create(connection, principal, body.name, body.scopes, body.days)
            authorize(connection, TrustedPrincipal(principal), settings.auth.customer_tenant_id)
            record_audit(connection, settings.auth.customer_tenant_id, principal,
                         "API_TOKEN_CREATED", cast(UUID, item["id"]))
        return {"token": token, "item": item}

    @app.delete("/api/account/api-tokens/{identifier}", status_code=204)
    def revoke_own_api_token(request: Request, identifier: UUID) -> Response:
        from beacon.api_tokens import revoke

        principal = own_token_actor(request, write=True)
        with engine.begin() as connection:
            check_token_owner(connection, request, principal)
            if revoke(connection, principal, identifier):
                authorize(connection, TrustedPrincipal(principal), settings.auth.customer_tenant_id)
                record_audit(connection, settings.auth.customer_tenant_id, principal,
                             "API_TOKEN_REVOKED", identifier)
        return Response(status_code=204)

    @app.get("/api/system/accounts/{principal}/api-tokens")
    def managed_api_tokens(request: Request, principal: UUID) -> dict[str, object]:
        from beacon.api_tokens import metadata

        actor = account_actor(request)
        with engine.begin() as connection:
            check_operator(connection, request, actor)
            username = connection.scalar(select(Account.username).where(
                Account.principal_id == principal,
            ))
            if username is None:
                raise HTTPException(404, detail={"code": "ACCOUNT_ACTION_NOT_FOUND"})
            return {**metadata(connection, principal), "account_name": username}

    @app.delete("/api/system/accounts/{principal}/api-tokens/{identifier}", status_code=204)
    def revoke_managed_api_token(request: Request, principal: UUID, identifier: UUID) -> Response:
        from beacon.api_tokens import revoke

        actor = account_actor(request, write=True)
        with engine.begin() as connection:
            lock_account_changes(connection)
            check_operator(connection, request, actor)
            account = connection.scalar(select(Account.principal_id).where(
                Account.principal_id == principal,
            ).with_for_update())
            if account is None:
                raise HTTPException(404, detail={"code": "ACCOUNT_ACTION_NOT_FOUND"})
            if revoke(connection, principal, identifier):
                authorize(connection, actor, settings.auth.customer_tenant_id)
                record_audit(connection, settings.auth.customer_tenant_id, actor.id,
                             "API_TOKEN_REVOKED", identifier)
        return Response(status_code=204)

    def team_directory() -> UUID | None:
        try:
            return entra.read().pinned_tenant_id
        except EntraSettingsError:
            return None

    @app.get("/api/system/team-memberships")
    def team_memberships(request: Request) -> dict[str, object]:
        actor = account_actor(request)
        with engine.begin() as connection:
            check_operator(connection, request, actor)
            directory = team_directory()
            result = list_user_teams(connection, settings.auth, directory)
            if directory is not None:
                state = entra.read()
                permissions = {row.person: {"approved": row.approved, "revision": row.revision}
                               for row in connection.execute(text("""
                    SELECT * FROM public.entra_mail_permissions(:directory,:activation)
                """), {"directory": directory, "activation": state.activation_id})}
                for item in cast(list[dict[str, object]], result["items"]):
                    if item["provider"] == "entra":
                        item["advisory_mail"] = permissions.get(cast(UUID, item["id"]))
            return result

    @app.put("/api/system/microsoft-accounts/{principal}/advisory-mail", status_code=204)
    def change_mail_access(request: Request, principal: UUID, body: EntraMailPermission) -> Response:
        from beacon.db import EntraAssignmentProfile
        from beacon.entra_assignment_profiles import profile_scope

        actor = account_actor(request, write=True)
        state = entra.read()
        if state.active is None or state.activation_id is None:
            raise HTTPException(409, detail={"code": "ENTRA_MAIL_CHANGED"})
        directory = state.active.tenant_id
        with entra.active_login(state.activation_id), engine.begin() as connection:
            lock_account_changes(connection)
            check_operator(connection, request, actor)
            profile_scope(connection, directory)
            role = connection.scalar(select(EntraAssignmentProfile.last_verified_role).where(
                EntraAssignmentProfile.entra_tenant_id == directory,
                EntraAssignmentProfile.principal_id == principal,
            ).with_for_update())
            if body.approved and role not in {"admin", "analyst", "viewer"}:
                raise HTTPException(409, detail={"code": "ENTRA_MAIL_CHANGED"})
            if not connection.scalar(text("""
                SELECT public.set_entra_mail_permission(:directory,:activation,:person,:expected,:approved)
            """), {"directory": directory, "activation": state.activation_id, "person": principal,
                   "expected": body.revision, "approved": body.approved}):
                raise HTTPException(409, detail={"code": "ENTRA_MAIL_CHANGED"})
            authorize(connection, actor, settings.auth.customer_tenant_id)
            record_audit(connection, settings.auth.customer_tenant_id, actor.id,
                         "ENTRA_MAIL_APPROVED" if body.approved else "ENTRA_MAIL_REVOKED", principal)
        return Response(status_code=204)

    @app.put("/api/system/team-memberships/{principal}", status_code=204)
    def change_user_team(request: Request, principal: UUID, body: UserTeamChange) -> Response:
        actor = account_actor(request, write=True)
        try:
            with engine.begin() as connection:
                lock_account_changes(connection)
                check_operator(connection, request, actor)
                set_user_team(connection, settings.auth, actor, team_directory(), body.provider,
                              principal, body.expected_team, body.team)
        except LookupError as exc:
            raise HTTPException(404, detail={"code": str(exc)}) from exc
        except RuntimeError as exc:
            raise HTTPException(409, detail={"code": str(exc)}) from exc
        except ValueError as exc:
            raise HTTPException(422, detail={"code": str(exc)}) from exc
        return Response(status_code=204)

    @app.put("/api/system/microsoft-accounts/{principal}/comment", status_code=204)
    def change_entra_comment(request: Request, principal: UUID, body: EntraAccountComment) -> Response:
        actor = account_actor(request, write=True)
        try:
            with engine.begin() as connection:
                lock_account_changes(connection)
                check_operator(connection, request, actor)
                set_entra_account_comment(connection, settings.auth, actor, team_directory(), principal,
                                         body.expected_comment, body.comment)
        except LookupError as exc:
            raise HTTPException(404, detail={"code": str(exc)}) from exc
        except RuntimeError as exc:
            raise HTTPException(409, detail={"code": str(exc)}) from exc
        except ValueError as exc:
            raise HTTPException(422, detail={"code": str(exc)}) from exc
        return Response(status_code=204)

    @app.get("/api/system/accounts")
    def accounts(request: Request, limit: int = Query(50, ge=1, le=100),
                 offset: int = Query(0, ge=0, le=10000)) -> dict[str, object]:
        actor = account_actor(request)
        with engine.begin() as connection:
            check_operator(connection, request, actor)
            rows = list_accounts(connection, settings.auth, limit=limit, offset=offset, actor=actor.id)
        return {"items": rows[:limit], "has_more": len(rows) > limit}

    @app.post("/api/system/accounts", status_code=201)
    def create(request: Request, body: AccountCreate) -> dict[str, str]:
        actor = account_actor(request, write=True)
        try:
            with engine.begin() as connection:
                lock_account_changes(connection)
                check_operator(connection, request, actor)
                token = create_account(connection, settings.auth, actor, body.username, body.recovery_email)
        except AccountProfileFieldError as exc:
            raise HTTPException(status_code=422, detail={"code": str(exc)}) from exc
        except (IntegrityError, ValueError) as exc:
            raise HTTPException(status_code=409, detail={"code": "ACCOUNT_NAME_UNAVAILABLE"}) from exc
        return {"temporary_password": token}

    def invitations_ready() -> bool:
        if settings.recovery_origin is None:
            return False
        try:
            origin = _validate_origin(settings.recovery_origin)
            if origin not in {_validate_origin(value) for value in settings.auth.allowed_origins}:
                return False
        except ValueError:
            return False
        return managed_recovery_ready(engine, origin)

    @app.post("/api/system/accounts/invite", status_code=201)
    def invite(request: Request, body: AccountInvite) -> Response:
        actor = account_actor(request, write=True)
        try:
            with engine.begin() as connection:
                lock_account_changes(connection)
                check_operator(connection, request, actor)
                if not invitations_ready():
                    raise HTTPException(409, detail={"code": "ACCOUNT_RECOVERY_UNAVAILABLE"})
                identifier = create_invited_account(connection, settings.auth, actor, body.username,
                                                    body.recovery_email, body.role)
        except AccountProfileFieldError as exc:
            raise HTTPException(422, detail={"code": str(exc)}) from exc
        except RuntimeError as exc:
            raise HTTPException(409, detail={"code": "INVITATION_RATE_LIMIT"}) from exc
        except (IntegrityError, ValueError) as exc:
            raise HTTPException(409, detail={"code": "ACCOUNT_NAME_UNAVAILABLE"}) from exc
        return JSONResponse({"invitation_requested": True, "id": str(identifier)}, status_code=201,
                            headers={"Cache-Control": "no-store"})

    @app.get("/api/system/roles")
    def roles_catalog(request: Request) -> dict[str, object]:
        actor = account_actor(request)
        with engine.begin() as connection:
            check_operator(connection, request, actor)
            return {"items": custom_roles(connection)}

    @app.post("/api/system/roles", status_code=201)
    def role_create(request: Request, body: RoleCreate) -> dict[str, object]:
        actor = account_actor(request, write=True)
        try:
            with engine.begin() as connection:
                lock_account_changes(connection)
                check_operator(connection, request, actor)
                return create_role(connection, settings.auth, actor, body.name, body.permissions)
        except (IntegrityError, ValueError) as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_CUSTOM_ROLE"}) from exc

    @app.put("/api/system/accounts/{principal}/roles", status_code=204)
    def roles(request: Request, principal: UUID, body: AccountRoles) -> Response:
        actor = account_actor(request, write=True)
        try:
            with engine.begin() as connection:
                lock_account_changes(connection)
                check_operator(connection, request, actor)
                assign_roles(connection, settings.auth, actor, principal, body.roles)
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail={"code": "ACCOUNT_PROTECTED"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_ACCOUNT_ROLES"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "ACCOUNT_ACTION_NOT_FOUND"}) from exc
        return Response(status_code=204)

    @app.put("/api/system/accounts/{principal}/api-access", status_code=204)
    def api_access(request: Request, principal: UUID, body: ApiAccessChange) -> Response:
        actor = account_actor(request, write=True)
        try:
            with engine.begin() as connection:
                lock_account_changes(connection)
                check_operator(connection, request, actor)
                assign_api_access(connection, settings.auth, actor, principal, body.enabled)
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail={"code": "ACCOUNT_PROTECTED"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "ACCOUNT_ACTION_NOT_FOUND"}) from exc
        return Response(status_code=204)

    @app.put("/api/system/accounts/{principal}/profile", status_code=204)
    def account_profile(request: Request, principal: UUID, body: AccountEdit) -> Response:
        actor = account_actor(request, write=True)
        try:
            with engine.begin() as connection:
                lock_account_changes(connection)
                check_operator(connection, request, actor)
                edit_account(connection, settings.auth, actor, principal,
                             update_recovery_email="recovery_email" in body.model_fields_set,
                             **body.model_dump())
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail={"code": "ACCOUNT_PROTECTED"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "ACCOUNT_ACTION_NOT_FOUND"}) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail={"code": "ACCOUNT_PROFILE_CHANGED"}) from exc
        except AccountProfileFieldError as exc:
            code = str(exc)
            raise HTTPException(status_code=409 if code == "ACCOUNT_USERNAME_TAKEN" else 422,
                                detail={"code": code}) from exc
        except IntegrityError as exc:
            if getattr(getattr(exc.orig, "diag", None), "constraint_name", None) == (
                "managed_local_accounts_username_key"
            ):
                raise HTTPException(status_code=409, detail={"code": "ACCOUNT_USERNAME_TAKEN"}) from exc
            raise HTTPException(status_code=409, detail={"code": "ACCOUNT_PROFILE_INVALID"}) from exc
        return Response(status_code=204)

    @app.post("/api/system/accounts/{principal}/{action}")
    def change(
        request: Request, principal: UUID, action: str,
        confirmation: AccountRemovalConfirmation | None = None,
    ) -> Response:
        actor = account_actor(request, write=True)
        try:
            with engine.begin() as connection:
                lock_account_changes(connection)
                check_operator(connection, request, actor)
                if action in {"resend-invitation", "cancel-invitation"}:
                    if action == "resend-invitation":
                        if not invitations_ready():
                            raise HTTPException(409, detail={"code": "ACCOUNT_RECOVERY_UNAVAILABLE"})
                        queue_invitation(connection, settings.auth, actor, principal, resend=True)
                        return JSONResponse({"invitation_requested": True}, status_code=202,
                                            headers={"Cache-Control": "no-store"})
                    cancel_invitation(connection, settings.auth, actor, principal)
                    return Response(status_code=204)
                if action == "reset":
                    method, value = administrative_recovery(connection, settings.auth, actor, principal)
                    if method == "email":
                        if not managed_recovery_ready(engine, settings.recovery_origin):
                            raise HTTPException(409, detail={"code": "ACCOUNT_RECOVERY_UNAVAILABLE"})
                        _submit_reset_intake(
                            connection, settings.auth, value, request.client.host if request.client else None,
                            managed=True,
                        )
                        record_audit(connection, settings.auth.customer_tenant_id, actor.id,
                                     "ACCOUNT_RECOVERY_REQUESTED", principal)
                        return JSONResponse({"reset_requested": True}, status_code=202,
                                            headers={"Cache-Control": "no-store"})
                    return JSONResponse({"temporary_password": value}, headers={"Cache-Control": "no-store"})
                change_account(
                    connection, settings.auth, actor, principal, action,
                    confirmation=confirmation.username if confirmation is not None else None,
                )
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail={"code": "ACCOUNT_PROTECTED"}) from exc
        except RuntimeError as exc:
            raise HTTPException(409, detail={"code": "INVITATION_RATE_LIMIT"}) from exc
        except ValueError as exc:
            if action == "remove":
                raise HTTPException(422, detail={"code": "ACCOUNT_CONFIRMATION_MISMATCH"}) from exc
            raise HTTPException(status_code=404, detail={"code": "ACCOUNT_ACTION_NOT_FOUND"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "ACCOUNT_ACTION_NOT_FOUND"}) from exc
        return Response(status_code=204)

    @app.post("/auth/logout")
    def logout(request: Request) -> Response:
        cookie = request.cookies.get(COOKIE_NAME, "")
        if not revoke_renewable(engine, entra, settings.auth, request):
            try:
                verify_csrf(engine, settings.auth.session_key, cookie,
                            request.headers.get("X-CSRF-Token", ""),
                            request.headers.get("Origin"), settings.auth.allowed_origins)
            except PermissionError:
                return JSONResponse(status_code=403, content={"error": {"code": "CSRF_DENIED"}})
            revoke_session(engine, settings.auth.session_key, cookie)
        response = Response(status_code=204)
        response.delete_cookie(COOKIE_NAME, path="/", secure=True, httponly=True, samesite="lax")
        response.delete_cookie(CSRF_COOKIE_NAME, path="/", secure=True, samesite="lax")
        response.delete_cookie(ACTIVATION_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        return response

    return app


def register_local_login(
    app: FastAPI, engine: Engine, settings: LocalAuthApiSettings, *, emergency: OidcSettings | None = None,
    entra: EntraStore | None = None,
) -> None:
    dummy_password_hash = hash_password(secrets.token_urlsafe(32))

    def change_username(cookie: str) -> str | None:
        scope = session_scope(engine, settings.auth.session_key, cookie)
        if scope is None or scope[0].tenant_id.int:
            return None
        with engine.connect() as conn:
            return account_name(conn, settings.auth, scope[0].principal_id)

    def lock_managed_session(connection: Connection, cookie: str, principal: UUID) -> bool:
        identifier = session_digest(settings.auth.session_key, cookie)
        row = connection.execute(select(AuthSession.expires_at, AuthSession.absolute_expires_at).where(
            AuthSession.id_hash == identifier, AuthSession.principal_id == principal,
            AuthSession.entra_tenant_id == UUID(int=0),
        ).with_for_update()).one_or_none()
        now = connection.scalar(select(func.clock_timestamp()))
        return bool(row and row.expires_at > now
                    and (row.absolute_expires_at is None or row.absolute_expires_at > now))

    def check_credentials(
        username: str, password: str, new_password: str | None, change_cookie: str | None,
        peer: str | None,
    ) -> SessionTokens | str | None:
        change = change_cookie is not None
        if not admit(engine, settings.auth.session_key, username, peer, change=change):
            return None
        account = settings.auth.account_for(username)
        with engine.begin() as connection:
            if not reserve_hash_lane(connection, change=change):
                return None
            serialize_name(connection, settings.auth.session_key, username)
            if emergency and (account is None or account.principal_id != settings.auth.principal_id):
                verify_password(password, dummy_password_hash)
                return None
            managed = None if account else connection.execute(select(
                Account.principal_id, Account.username, Account.password_hash, Account.blocked_at,
                Account.temporary_until,
            ).where(Account.username == username.lower()).with_for_update()).one_or_none()
            identity = account or managed
            if identity is None or (managed and managed.blocked_at):
                verify_password(password, dummy_password_hash)
                return None
            encoded = identity.password_hash
            if managed and encoded == "!":
                verify_password(password, dummy_password_hash)
                return None
            if not login_protection.available(connection, identity.username):
                verify_password(password, dummy_password_hash)
                return None
            now = datetime.now(UTC)
            primary = account is not None and account.principal_id == settings.auth.principal_id
            mode: BootMode = "hybrid" if emergency else "local"
            initial = None
            initial_valid = False
            if primary:
                encoded, initial, initial_valid = bootstrap_login_credential(connection, settings.auth, mode)
            if change_cookie is not None:
                # Match the policy setter's policy->session lock order before
                # password rotation can lock/delete an existing browser session.
                policy_for_login(connection, settings.auth.deployment_maximum_minutes)
                if managed:
                    if managed.temporary_until is not None or not lock_managed_session(
                        connection, change_cookie, identity.principal_id,
                    ):
                        raise PermissionError
                elif (not primary or not settings.auth.can_change_password
                      or not active_local_session(connection, settings.auth.session_key, change_cookie,
                                                  settings.auth.principal_id)):
                    raise PermissionError
            if encoded.startswith("scrypt:32768:8:1:"):
                # Legacy hashes use one work unit. Match the three-unit dummy and current profiles.
                legacy_dummy = dummy_password_hash.replace(":8:3:", ":8:1:", 1)
                verify_password(password, legacy_dummy)
                verify_password(password, legacy_dummy)
            valid = (verify_password(password, encoded)
                     and (initial != encoded or initial_valid)
                     and not (managed and managed.temporary_until and managed.temporary_until <= now))
            if not login_protection.result(connection, identity.username, valid):
                return None
            tenant = account.customer_tenant_id if account else settings.auth.customer_tenant_id
            # Initial setup and temporary-password rotation can also revoke
            # old sessions. Acquire the shared policy lock before mutations.
            policy_for_login(connection, settings.auth.deployment_maximum_minutes)
            if primary and (initial == encoded or change_cookie is not None):
                if new_password is None:
                    return "PASSWORD_SETUP_REQUIRED"
                if (new_password == password
                        or (initial and verify_password(new_password, initial))):
                    return "CHOOSE_DIFFERENT_PASSWORD"
                change_password(connection, settings.auth, mode, encoded, new_password, change_cookie)
            elif managed and managed.temporary_until:
                if new_password is None:
                    return "PASSWORD_SETUP_REQUIRED"
                if new_password == password:
                    return "CHOOSE_DIFFERENT_PASSWORD"
                validate_new_password(new_password, username=identity.username,
                                      context=origin_context(*settings.auth.allowed_origins))
                connection.execute(update(Account).where(Account.principal_id == identity.principal_id)
                                   .values(password_hash=hash_password(new_password), temporary_until=None))
                authorize(connection, TrustedPrincipal(identity.principal_id), tenant)
                record_audit(
                    connection, tenant, identity.principal_id, "ACCOUNT_PASSWORD_CHANGED",
                    identity.principal_id,
                )
            elif managed and change_cookie is not None:
                if new_password is None or new_password == password:
                    return "CHOOSE_DIFFERENT_PASSWORD"
                authorize(connection, TrustedPrincipal(identity.principal_id), tenant)
                validate_new_password(new_password, username=identity.username,
                                      context=origin_context(*settings.auth.allowed_origins))
                connection.execute(update(Account).where(Account.principal_id == identity.principal_id)
                                   .values(password_hash=hash_password(new_password)))
                connection.execute(delete(AuthSession).where(
                    AuthSession.principal_id == identity.principal_id,
                    AuthSession.entra_tenant_id == UUID(int=0),
                ))
                record_audit(connection, tenant, identity.principal_id, "ACCOUNT_PASSWORD_CHANGED",
                             identity.principal_id)
            elif new_password is not None:
                return None
            elif primary and settings.auth.bootstrap_database_credential:
                bind_mature_login(connection, settings.auth, mode, encoded)
            if emergency:
                require_bootstrap(connection, settings.auth, identity.principal_id, tenant)
            return issue_local_login(connection, settings.auth.session_key,
                                     identity.principal_id, tenant,
                                     minutes=settings.auth.deployment_maximum_minutes)

    @app.post("/auth/local/password")
    @app.post("/auth/local/login")
    async def login(request: Request) -> Response:
        if request.headers.get("Origin") not in settings.auth.allowed_origins:
            return JSONResponse(status_code=403, content={"error": {"code": "ORIGIN_DENIED"}})
        if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/json":
            return JSONResponse(status_code=415, content={"error": {"code": "CONTENT_TYPE_DENIED"}})
        change = request.url.path == "/auth/local/password"
        cookie = request.cookies.get(COOKIE_NAME, "")
        if change:
            try:
                await run_in_threadpool(
                    verify_csrf, engine, settings.auth.session_key, cookie,
                    request.headers.get("X-CSRF-Token", ""), request.headers.get("Origin"),
                    settings.auth.allowed_origins,
                )
            except PermissionError:
                return Response(status_code=403)
        elif emergency is not None and await run_in_threadpool(
            active_identity, engine, emergency, request.cookies.get(COOKIE_NAME, ""),
        ):
            return JSONResponse(status_code=409, content={"error": {"code": "SIGN_OUT_FIRST"}})
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > 4096:
                return JSONResponse(status_code=413, content={"error": {"code": "LOGIN_TOO_LARGE"}})
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            body = None
        if change:
            if not isinstance(body, dict) or set(body) != {"password", "new_password"}:
                return Response(status_code=400)
            username = await run_in_threadpool(change_username, cookie)
            if username is None:
                return Response(status_code=403)
            body["username"] = username
        if (not isinstance(body, dict) or not {"username", "password"} <= set(body)
            or set(body) - {"username", "password", "new_password"}
            or not isinstance(body["username"], str)
            or not isinstance(body["password"], str)
            or not 1 <= len(body["username"]) <= 80
            or not body["username"].isprintable()
            or not 1 <= len(body["password"]) <= 1024
            or ("new_password" in body and (not isinstance(body["new_password"], str)
                                           or not 16 <= len(body["new_password"]) <= 1024))):
            return JSONResponse(status_code=401, content={"error": {"code": "LOGIN_FAILED"}})
        try:
            tokens = await run_in_threadpool(
                check_credentials, body["username"], body["password"], body.get("new_password"),
                cookie if change else None, request.client.host if request.client else None,
            )
        except PasswordPolicyError as exc:
            # Only reached after a valid setup credential or current password.
            # No password input or digest is reflected to the caller.
            return JSONResponse(status_code=422, content={"error": {"code": exc.code}})
        except PermissionError:
            tokens = None
        if tokens is None:
            if not change:
                await run_in_threadpool(record_failed_login, engine, settings.auth.customer_tenant_id)
            return JSONResponse(status_code=401, content={"error": {"code": "LOGIN_FAILED"}})
        if change and isinstance(tokens, str):
            return Response(status_code=400)
        if isinstance(tokens, str):
            return JSONResponse(status_code=200, content={"login_state": tokens})
        if entra is not None and not change:
            await run_in_threadpool(lambda: revoke_renewable(engine, entra, settings.auth,
                                                            request, replacement=True))
        response = Response(status_code=204)
        set_session_cookie(response, tokens.cookie, seconds=tokens.cookie_seconds)
        set_csrf_cookie(response, tokens.csrf, seconds=tokens.cookie_seconds)
        return response

    @app.post("/auth/local/activity")
    def activity(request: Request, body: Activity) -> Response:
        if request.query_params:
            raise HTTPException(status_code=400, detail={"code": "INVALID_ACTIVITY"})
        cookie = request.cookies.get(COOKIE_NAME, "")
        scope = session_scope(engine, settings.auth.session_key, cookie)
        if scope is None or scope[0].tenant_id != UUID(int=0):
            return Response(status_code=401)
        try:
            verify_csrf(engine, settings.auth.session_key, cookie,
                        request.headers.get("X-CSRF-Token", ""),
                        request.headers.get("Origin"), settings.auth.allowed_origins)
            principal = scope[0].principal_id
            with engine.begin() as connection:
                if emergency:
                    require_bootstrap(connection, settings.auth, principal, scope[1])
                elif settings.auth.username_for(principal) is None:
                    enabled = connection.scalar(select(Account.principal_id).where(
                        Account.principal_id == principal, Account.blocked_at.is_(None),
                        Account.temporary_until.is_(None),
                    ))
                    if enabled is None:
                        return Response(status_code=403)
                authorize(connection, TrustedPrincipal(principal), scope[1])
                if not record_local_activity(connection, settings.auth.session_key, cookie, principal):
                    return Response(status_code=401)
        except PermissionError:
            return Response(status_code=403)
        return Response(status_code=204)
