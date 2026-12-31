"""Managed Entra renewal: explicit browser activity plus fresh signed role evidence.

The existing expires_at column remains the hard authorization deadline. A
separate idle deadline permits *only* renewal/logout after roles become stale.
External calls happen outside locks; a bounded claim serializes each session.
"""
from __future__ import annotations

import hmac
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import UUID, uuid4

import httpx
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import Connection, Engine, RowMapping, delete, func, select, text, update

from beacon.audit import record_audit
from beacon.auth_claims import InvalidIdentity, beacon_app_role
from beacon.auth_config import OidcSettings
from beacon.db import AuthSession
from beacon.entra_assignment_profiles import record_verified_profile
from beacon.entra_refresh_crypto import RefreshBinding, RefreshMaterial, open_refresh, seal_refresh
from beacon.entra_settings import EntraRegistration, EntraSettingsError, EntraState, EntraStore
from beacon.inventory import TrustedPrincipal, authorize
from beacon.local_auth import LocalAuthSettings
from beacon.oidc import OidcReauthenticationRequired, OidcSourceError, exchange_refresh, load_provider
from beacon.session_policy import ACTIVITY_SECONDS
from beacon.sessions import (
    COOKIE_NAME,
    ENTRA_RENEW_BEFORE,
    ENTRA_ROLE_MAX,
    _digest,
    _new_tokens,
    set_csrf_cookie,
    set_session_cookie,
)

# Three provider calls, each with a bounded 15-s response and 5-s I/O timeout.
# A retry can only take over after a conservative lease; old claims cannot commit.
CLAIM_TTL = timedelta(minutes=2)
RETRY_DELAY = timedelta(seconds=30)
ACTIVITY_WRITE_INTERVAL = timedelta(seconds=ACTIVITY_SECONDS)
LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class Claim:
    binding: RefreshBinding
    identifier: UUID
    material: RefreshMaterial = field(repr=False)
    started_at: datetime
    was_authorized: bool


def _now(connection: Connection) -> datetime:
    return cast(datetime, connection.execute(select(func.clock_timestamp())).scalar_one())


def _activation_digest(local: LocalAuthSettings, state: EntraState, cookie: str) -> str:
    return _digest(local.session_key, f"entra-active:{state.activation_id}:{cookie}")


def _identity_row(connection: Connection, local: LocalAuthSettings, state: EntraState,
                  request: Request, *, lock: bool, csrf: bool) -> RowMapping | None:
    # Only managed Entra renewal with the same current deployment activation.
    # The helper deliberately does not authorize ordinary API data requests.
    from beacon.entra_setup_http import ACTIVATION_COOKIE, require_entra_identity

    cookie = request.cookies.get(COOKIE_NAME, "")
    activation = request.cookies.get(ACTIVATION_COOKIE, "")
    if state.active is None or state.activation_id is None or not activation.isascii():
        return None
    try:
        identifier = _digest(local.session_key, cookie)
        if not hmac.compare_digest(activation, _activation_digest(local, state, cookie)):
            return None
        if csrf:
            if request.headers.get("Origin") not in local.allowed_origins:
                raise PermissionError("invalid activity origin")
            supplied = _digest(local.session_key, request.headers.get("X-CSRF-Token", ""))
        else:
            supplied = ""
    except ValueError:
        if csrf:
            raise PermissionError("invalid activity proof") from None
        return None
    query = select(AuthSession.__table__).where(
        AuthSession.id_hash == identifier, AuthSession.entra_tenant_id == state.active.tenant_id,
        AuthSession.entra_app_role.in_(("admin", "analyst", "viewer")),
        AuthSession.entra_refresh_ciphertext.is_not(None),
    )
    if lock:
        query = query.with_for_update()
    row = connection.execute(query).mappings().one_or_none()
    now = _now(connection)
    if (row is None or row["principal_id"] is None or row["selected_customer_tenant_id"] is None
        or row["absolute_expires_at"] is None or row["entra_idle_expires_at"] is None
        or row["idle_timeout_minutes"] is None or row["last_activity_at"] is None
        or min(row["absolute_expires_at"], row["entra_idle_expires_at"]) <= now):
        return None
    if csrf and not hmac.compare_digest(row["csrf_hash"], supplied):
        raise PermissionError("invalid activity proof")
    require_entra_identity(connection, local, row["principal_id"], row["selected_customer_tenant_id"])
    return row


def renewal_candidate(engine: Engine, store: EntraStore, local: LocalAuthSettings,
                      request: Request, *, csrf: bool = False) -> bool:
    """Does this browser have an idle/absolute-valid refresh-only session? No network or renewal."""
    try:
        with engine.connect() as conn:
            return _identity_row(conn, local, store.read(), request, lock=False, csrf=csrf) is not None
    except (PermissionError, EntraSettingsError, ValueError):
        return False


def _begin(engine: Engine, store: EntraStore, local: LocalAuthSettings,
           state: EntraState, request: Request) -> Claim | Response:
    assert state.active is not None and state.activation_id is not None
    with store.active_login(state.activation_id), engine.begin() as conn:
        row = _identity_row(conn, local, state, request, lock=True, csrf=True)
        if row is None:
            return Response(status_code=401)
        now = _now(conn)
        currently_authorized = row["expires_at"] > now
        if currently_authorized:
            authorize(conn, TrustedPrincipal(row["principal_id"], entra_session_hash=row["id_hash"]),
                      row["selected_customer_tenant_id"])
        timeout = timedelta(minutes=row["idle_timeout_minutes"])
        idle = min(now + timeout, row["absolute_expires_at"])
        values: dict[str, object] = {}
        last_activity = row["last_activity_at"]
        if currently_authorized and (last_activity is None or now - last_activity >= ACTIVITY_WRITE_INTERVAL):
            values = {"entra_idle_expires_at": idle, "expires_at": min(idle, row["entra_role_expires_at"]),
                      "last_activity_at": now}
        if row["entra_refresh_after"] > now:
            if values:
                conn.execute(update(AuthSession).where(
                    AuthSession.id_hash == row["id_hash"],
                ).values(**values))
            # A second tab may be waiting for the same provider request. Never
            # claim success if authorization is stale; the caller can retry.
            return Response(status_code=204 if currently_authorized else 409)
        binding = RefreshBinding(row["id_hash"], state.active.tenant_id, state.active.client_id,
                                 row["principal_id"], state.activation_id)
        try:
            material = open_refresh(local.session_key, binding, row["entra_refresh_ciphertext"])
        except ValueError:
            conn.execute(delete(AuthSession).where(AuthSession.id_hash == row["id_hash"]))
            return Response(status_code=401)
        claim = Claim(binding, uuid4(), material, now, currently_authorized)
        conn.execute(update(AuthSession).where(AuthSession.id_hash == row["id_hash"]).values(
            **values, entra_refresh_claim=claim.identifier, entra_refresh_after=now + CLAIM_TTL,
        ))
        return claim


def activity(engine: Engine, store: EntraStore, local: LocalAuthSettings, request: Request,
             client_factory: Callable[[], httpx.Client],
             oidc_factory: Callable[[LocalAuthSettings, EntraRegistration], OidcSettings]) -> Response:
    """Process a real user event; never renew from a polling/read endpoint."""
    from beacon.entra_setup_http import ACTIVATION_COOKIE

    try:
        state = store.read()
        if state.active is None or state.activation_id is None:
            return Response(status_code=401)
        begin = _begin(engine, store, local, state, request)
        if isinstance(begin, Response):
            return begin
        claim = begin
        settings = oidc_factory(local, state.active)
        result = None
        revoke = False
        try:
            with client_factory() as client:
                provider = load_provider(client, settings)
                result = exchange_refresh(client, settings, provider, claim.material.token,
                                          claim.material.nonce, claim.material.subject,
                                          claim.binding.person, claim.material.issued_at,
                                          claim.material.auth_time, int(claim.started_at.timestamp()))
        except OidcReauthenticationRequired:
            LOGGER.warning("Entra renewal: provider requires interactive sign-in")
            revoke = True
        except InvalidIdentity as exc:
            # InvalidIdentity messages are fixed validation categories, never claims or tokens.
            LOGGER.warning("Entra renewal: %s", exc)
            revoke = True
        except OidcSourceError:
            LOGGER.warning("Entra renewal: provider response temporarily unavailable")
            pass  # Existing authorization may remain live until its original deadline.
        with store.active_login(state.activation_id), engine.begin() as conn:
            row = _identity_row(conn, local, state, request, lock=True, csrf=True)
            if (row is None or row["id_hash"] != claim.binding.session_hash
                or row["entra_refresh_claim"] != claim.identifier):
                return Response(status_code=401)
            now = _now(conn)
            role = beacon_app_role(result.identity) if result is not None else None
            if revoke or (result is not None and role is None):
                if result is not None and role is None:
                    # A fresh signed token explicitly lacks Beacon access. Shut
                    # off the existing mail entitlement and all this identity's sessions.
                    conn.execute(text(
                        "SELECT public.bind_entra_advisory(:directory,:person,:registration,NULL)"),
                                 {"directory": claim.binding.directory, "person": claim.binding.person,
                                  "registration": claim.binding.activation})
                    conn.execute(delete(AuthSession).where(
                        AuthSession.entra_tenant_id == claim.binding.directory,
                        AuthSession.principal_id == claim.binding.person,
                    ))
                else:
                    conn.execute(delete(AuthSession).where(AuthSession.id_hash == row["id_hash"]))
                return Response(status_code=401)
            if result is None:
                conn.execute(update(AuthSession).where(AuthSession.id_hash == row["id_hash"]).values(
                    entra_refresh_claim=None, entra_refresh_after=now + RETRY_DELAY,
                ))
                return Response(status_code=204 if row["expires_at"] > now else 409)
            identity = result.identity
            if identity.issued_at is None or identity.expires_at is None or result.refresh_token is None:
                raise PermissionError("incomplete refreshed identity")
            role_deadline = min(row["absolute_expires_at"], now + ENTRA_ROLE_MAX,
                                datetime.fromtimestamp(identity.issued_at, UTC) + ENTRA_ROLE_MAX,
                                datetime.fromtimestamp(identity.expires_at, UTC))
            if role_deadline <= now:
                return Response(status_code=401)
            # Provider latency is not activity. A successful stale-role renewal
            # can credit the original real browser event, never its completion.
            # A second tab may have recorded newer authorized activity meanwhile.
            last_activity = row["last_activity_at"] or claim.started_at
            if not claim.was_authorized:
                last_activity = max(last_activity, claim.started_at)
            timeout = timedelta(minutes=row["idle_timeout_minutes"])
            idle = min(last_activity + timeout, row["absolute_expires_at"])
            if claim.was_authorized:
                # The event was already credited by _begin, or coalesced.
                # Preserve a concurrent policy clamp or newer event exactly.
                idle = min(idle, row["entra_idle_expires_at"])
            if idle <= now:
                return Response(status_code=401)
            changed_role = role != row["entra_app_role"]
            # Only a role change rotates the local cookie and CSRF; this avoids
            # invalidating unrelated forms or cross-tab requests on routine renewal.
            tokens = _new_tokens() if changed_role else None
            identifier = _digest(local.session_key, tokens.cookie) if tokens else row["id_hash"]
            binding = RefreshBinding(identifier, claim.binding.directory, claim.binding.application,
                                     claim.binding.person, claim.binding.activation)
            material = RefreshMaterial(result.refresh_token, claim.material.nonce, claim.material.subject,
                                       identity.issued_at, claim.material.auth_time)
            values: dict[str, object] = {
                "id_hash": identifier, "entra_app_role": role, "entra_username": identity.username,
                "entra_account_label": identity.account_label, "expires_at": min(idle, role_deadline),
                "entra_role_expires_at": role_deadline, "entra_idle_expires_at": idle,
                "last_activity_at": last_activity,
                "entra_refresh_after": (role_deadline if role_deadline == row["absolute_expires_at"]
                                        else max(now + RETRY_DELAY, role_deadline - ENTRA_RENEW_BEFORE)),
                "entra_refresh_claim": None,
                "entra_refresh_ciphertext": seal_refresh(local.session_key, binding, material),
            }
            if tokens:
                values["csrf_hash"] = _digest(local.session_key, tokens.csrf)
            conn.execute(update(AuthSession).where(
                AuthSession.id_hash == row["id_hash"], AuthSession.entra_refresh_claim == claim.identifier,
            ).values(**values))
            scope = authorize(conn, TrustedPrincipal(identity.principal_id, entra_session_hash=identifier),
                              row["selected_customer_tenant_id"])
            record_verified_profile(conn, identity, effective_role=scope.role)
            response: Response = (JSONResponse({"role_changed": True}) if changed_role
                                  else Response(status_code=204))
            if tokens:
                seconds = max(0, int((row["absolute_expires_at"] - now).total_seconds()))
                set_session_cookie(response, tokens.cookie, seconds=seconds)
                set_csrf_cookie(response, tokens.csrf, seconds=seconds)
                response.set_cookie(ACTIVATION_COOKIE, _activation_digest(local, state, tokens.cookie),
                                    max_age=seconds, path="/", secure=True, httponly=True, samesite="lax")
            return response
    except (PermissionError, ValueError, EntraSettingsError):
        return Response(status_code=403)


def _revoke_bound(engine: Engine, local: LocalAuthSettings, state: EntraState,
                  request: Request, *, csrf: bool) -> bool:
    with engine.begin() as conn:
        row = _identity_row(conn, local, state, request, lock=True, csrf=csrf)
        if row is None:
            return False
        conn.execute(delete(AuthSession).where(AuthSession.id_hash == row["id_hash"]))
        workspace, principal = row["selected_customer_tenant_id"], row["principal_id"]
        conn.execute(select(func.set_config("beacon.tenant_id", str(workspace), True)))
        record_audit(conn, workspace, principal, "LOGOUT_SUCCEEDED", principal)
        return True


def discard_replaced(engine: Engine, local: LocalAuthSettings, state: EntraState, request: Request) -> bool:
    """After successful replacement credentials, remove only the old browser-bound row.

    Call under the current activation lock. The old activation binder is still
    required; the newly authenticated login (and its origin or OAuth state)
    replaces the old CSRF proof. A previously rotated hash is already invalid.
    """
    return _revoke_bound(engine, local, state, request, csrf=False)


def revoke_renewable(engine: Engine, store: EntraStore, local: LocalAuthSettings, request: Request,
                     *, replacement: bool = False) -> bool:
    """Lock and remove the current renewable session atomically, even with stale roles."""
    try:
        state = store.read()
        if state.active is None or state.activation_id is None:
            return False
        with store.active_login(state.activation_id):
            return _revoke_bound(engine, local, state, request, csrf=not replacement)
    except (PermissionError, EntraSettingsError, ValueError):
        return False
