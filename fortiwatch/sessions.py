"""Opaque PostgreSQL sessions and one-time OAuth/CSRF state primitives."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import Response
from sqlalchemy import ColumnElement, Connection, Engine, delete, func, insert, select, update

from fortiwatch.auth_claims import EntraIdentity, beacon_app_role
from fortiwatch.db import AuthSession

COOKIE_NAME = "__Host-fortiwatch"
CSRF_COOKIE_NAME = "__Host-fortiwatch-csrf"
SESSION_MINUTES = 30
LOCAL_IDLE = timedelta(minutes=30)
LOCAL_MAX_MINUTES = 8 * 60


@dataclass(frozen=True)
class SessionTokens:
    cookie: str
    csrf: str


@dataclass(frozen=True)
class OAuthRequest:
    state: str
    nonce: str
    code_verifier: str
    code_challenge: str


def new_oauth_request() -> OAuthRequest:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return OAuthRequest(secrets.token_urlsafe(32), secrets.token_urlsafe(32),
                        verifier, challenge)


def _digest(key: str, value: str) -> str:
    if len(key) < 32 or len(value) < 16:
        raise ValueError("invalid session material")
    return hmac.new(key.encode(), value.encode(), hashlib.sha256).hexdigest()


def _new_tokens() -> SessionTokens:
    return SessionTokens(secrets.token_urlsafe(32), secrets.token_urlsafe(32))


def create_session(engine: Engine, key: str) -> SessionTokens:
    tokens = _new_tokens()
    with engine.begin() as connection:
        connection.execute(insert(AuthSession).values(
            id_hash=_digest(key, tokens.cookie), csrf_hash=_digest(key, tokens.csrf),
            expires_at=datetime.now(UTC) + timedelta(minutes=SESSION_MINUTES),
        ))
    return tokens


def begin_oauth(
    engine: Engine, key: str, cookie: str,
    state: str, nonce: str, code_verifier: str, customer_tenant_id: UUID,
) -> None:
    if not 32 <= len(state) <= 256 or not 16 <= len(nonce) <= 256 or not 43 <= len(code_verifier) <= 128:
        raise ValueError("invalid OAuth request material")
    with engine.begin() as connection:
        changed = connection.execute(update(AuthSession).where(
            AuthSession.id_hash == _digest(key, cookie),
            AuthSession.expires_at > datetime.now(UTC),
            AuthSession.principal_id.is_(None),
            AuthSession.oauth_state_hash.is_(None),
            AuthSession.oauth_consumed_at.is_(None),
        ).values(oauth_state_hash=_digest(key, state), nonce=nonce,
                 selected_customer_tenant_id=customer_tenant_id,
                 code_verifier=code_verifier).returning(AuthSession.id_hash)).scalar_one_or_none()
        if changed is None:
            raise PermissionError("OAuth session unavailable")


def consume_oauth(engine: Engine, key: str, cookie: str, state: str) -> tuple[str, str, UUID]:
    """Return nonce, verifier and customer once; wrong state leaves the request intact."""
    with engine.begin() as connection:
        row = connection.execute(select(
            AuthSession.nonce, AuthSession.code_verifier, AuthSession.selected_customer_tenant_id,
        ).where(
            AuthSession.id_hash == _digest(key, cookie),
            AuthSession.expires_at > datetime.now(UTC),
            AuthSession.principal_id.is_(None),
            AuthSession.oauth_state_hash == _digest(key, state),
        ).with_for_update()).one_or_none()
        if (row is None or row.nonce is None or row.code_verifier is None
            or row.selected_customer_tenant_id is None):
            raise PermissionError("OAuth state invalid or consumed")
        connection.execute(update(AuthSession).where(
            AuthSession.id_hash == _digest(key, cookie),
        ).values(oauth_state_hash=None, nonce=None, code_verifier=None,
                 oauth_consumed_at=datetime.now(UTC)))
        return row.nonce, row.code_verifier, row.selected_customer_tenant_id


def complete_login(
    engine: Engine, key: str, cookie: str, identity: EntraIdentity,
    expected_tenant_id: UUID, customer_tenant_id: UUID, *, managed_app_role: str | None = None,
) -> SessionTokens:
    """Require a customer grant and rotate the cookie after token verification."""
    if identity.tenant_id != expected_tenant_id:
        raise PermissionError("identity tenant mismatch")
    if managed_app_role is not None and managed_app_role != beacon_app_role(identity):
        raise PermissionError("identity app role mismatch")
    tokens = _new_tokens()
    with engine.begin() as connection:
        from fortiwatch.audit import record_audit
        from fortiwatch.inventory import TrustedPrincipal, authorize

        if managed_app_role is None:
            scope = authorize(connection, TrustedPrincipal(identity.principal_id), customer_tenant_id)
        removed = connection.execute(delete(AuthSession).where(
            AuthSession.id_hash == _digest(key, cookie),
            AuthSession.expires_at > datetime.now(UTC),
            AuthSession.principal_id.is_(None),
            AuthSession.oauth_state_hash.is_(None),
            AuthSession.nonce.is_(None), AuthSession.code_verifier.is_(None),
            AuthSession.oauth_consumed_at.is_not(None),
            AuthSession.selected_customer_tenant_id == customer_tenant_id,
        ).returning(AuthSession.id_hash)).scalar_one_or_none()
        if removed is None:
            raise PermissionError("OAuth session unavailable")
        connection.execute(insert(AuthSession).values(
            id_hash=_digest(key, tokens.cookie), csrf_hash=_digest(key, tokens.csrf),
            principal_id=identity.principal_id, entra_tenant_id=identity.tenant_id,
            entra_username=identity.username, entra_account_label=identity.account_label,
            entra_app_role=managed_app_role,
            selected_customer_tenant_id=customer_tenant_id,
            expires_at=datetime.now(UTC) + timedelta(minutes=SESSION_MINUTES),
        ))
        if managed_app_role is not None:
            scope = authorize(connection, TrustedPrincipal(identity.principal_id,
                              entra_session_hash=_digest(key, tokens.cookie)), customer_tenant_id)
        from fortiwatch.entra_assignment_profiles import record_verified_profile

        record_verified_profile(connection, identity, effective_role=scope.role)
        record_audit(connection, customer_tenant_id, identity.principal_id,
                     "LOGIN_SUCCEEDED", identity.principal_id)
    return tokens


def complete_local_login(engine: Engine, key: str, principal_id: UUID,
                         customer_tenant_id: UUID, *, minutes: int = LOCAL_MAX_MINUTES) -> SessionTokens:
    """Create a fresh local session only after an explicit tenant grant check."""
    with engine.begin() as connection:
        return issue_local_login(connection, key, principal_id, customer_tenant_id, minutes=minutes)


def issue_local_login(
    connection: Connection, key: str, principal_id: UUID, customer_tenant_id: UUID, *, minutes: int,
) -> SessionTokens:
    from fortiwatch.audit import record_audit
    from fortiwatch.inventory import TrustedPrincipal, authorize

    tokens = _new_tokens()
    authorize(connection, TrustedPrincipal(principal_id), customer_tenant_id)
    now = connection.execute(select(func.clock_timestamp())).scalar_one()
    absolute = now + timedelta(minutes=min(minutes, LOCAL_MAX_MINUTES))
    connection.execute(insert(AuthSession).values(
        id_hash=_digest(key, tokens.cookie), csrf_hash=_digest(key, tokens.csrf),
        principal_id=principal_id, entra_tenant_id=UUID(int=0),
        selected_customer_tenant_id=customer_tenant_id,
        created_at=now, expires_at=min(now + LOCAL_IDLE, absolute), absolute_expires_at=absolute,
    ))
    record_audit(connection, customer_tenant_id, principal_id, "LOGIN_SUCCEEDED", principal_id)
    return tokens


def record_local_activity(connection: Connection, key: str, cookie: str, principal_id: UUID) -> bool:
    """Serialize with logout and revocation. Sample database time *after* waiting."""
    identifier = _digest(key, cookie)
    row = connection.execute(select(
        AuthSession.expires_at, AuthSession.absolute_expires_at,
    ).where(
        AuthSession.id_hash == identifier, AuthSession.principal_id == principal_id,
        AuthSession.entra_tenant_id == UUID(int=0),
    ).with_for_update()).one_or_none()
    if row is None:
        return False
    now = connection.execute(select(func.clock_timestamp())).scalar_one()
    if row.expires_at <= now:
        return False
    if row.absolute_expires_at is None:
        return True  # Pre-upgrade sessions retain their fixed deadline.
    deadline = min(now + LOCAL_IDLE, row.absolute_expires_at)
    if deadline <= now:
        return False
    connection.execute(update(AuthSession).where(
        AuthSession.id_hash == identifier,
    ).values(expires_at=deadline))
    return True


def _session_is_live() -> ColumnElement[bool]:
    # PostgreSQL LEAST ignores NULL for legacy and Entra rows.
    return func.least(AuthSession.expires_at, AuthSession.absolute_expires_at) > func.clock_timestamp()


def active_local_session(connection: Connection, key: str, cookie: str, principal_id: UUID) -> bool:
    try:
        identifier = _digest(key, cookie)
    except ValueError:
        return False
    return connection.scalar(select(AuthSession.id_hash).where(
        AuthSession.id_hash == identifier, _session_is_live(),
        AuthSession.principal_id == principal_id, AuthSession.entra_tenant_id == UUID(int=0),
    )) is not None


def session_scope(engine: Engine, key: str, cookie: str) -> tuple[EntraIdentity, UUID] | None:
    try:
        identifier = _digest(key, cookie)
    except ValueError:
        return None
    with engine.connect() as connection:
        row = connection.execute(select(
            AuthSession.entra_tenant_id, AuthSession.principal_id,
            AuthSession.selected_customer_tenant_id, AuthSession.entra_username,
            AuthSession.entra_account_label, AuthSession.entra_app_role,
        ).where(AuthSession.id_hash == identifier,
                _session_is_live())).one_or_none()
    if (row is None or row.entra_tenant_id is None or row.principal_id is None
        or row.selected_customer_tenant_id is None):
        return None
    identity = EntraIdentity(
        row.entra_tenant_id, row.principal_id, row.entra_username, row.entra_account_label,
        authorized_role=row.entra_app_role,
    )
    return identity, row.selected_customer_tenant_id


def session_identity(engine: Engine, key: str, cookie: str) -> EntraIdentity | None:
    scope = session_scope(engine, key, cookie)
    return scope[0] if scope is not None else None


def verify_csrf(
    engine: Engine, key: str, cookie: str, csrf: str,
    request_origin: str | None, expected_origin: str | tuple[str, ...],
) -> None:
    origins = (expected_origin,) if isinstance(expected_origin, str) else expected_origin
    if request_origin not in origins:
        raise PermissionError("request origin invalid")
    try:
        identifier = _digest(key, cookie)
        supplied = _digest(key, csrf)
    except ValueError as exc:
        raise PermissionError("CSRF token invalid") from exc
    with engine.connect() as connection:
        row = connection.execute(select(
            AuthSession.csrf_hash, AuthSession.principal_id,
        ).where(AuthSession.id_hash == identifier,
                _session_is_live())).one_or_none()
    if row is None or row.principal_id is None or not hmac.compare_digest(row.csrf_hash, supplied):
        raise PermissionError("CSRF token invalid")


def revoke_session(engine: Engine, key: str, cookie: str) -> None:
    try:
        identifier = _digest(key, cookie)
    except ValueError:
        return
    with engine.begin() as connection:
        row = connection.execute(select(
            AuthSession.selected_customer_tenant_id, AuthSession.principal_id,
        ).where(AuthSession.id_hash == identifier).with_for_update()).one_or_none()
        connection.execute(delete(AuthSession).where(AuthSession.id_hash == identifier))
        if row is not None and row.selected_customer_tenant_id and row.principal_id:
            from fortiwatch.audit import record_audit

            connection.execute(select(func.set_config(
                "fortiwatch.tenant_id", str(row.selected_customer_tenant_id), True,
            )))
            record_audit(connection, row.selected_customer_tenant_id, row.principal_id,
                         "LOGOUT_SUCCEEDED", row.principal_id)


def cleanup_expired_sessions(engine: Engine, limit: int = 1000) -> int:
    if not 1 <= limit <= 1000:
        raise ValueError("invalid cleanup limit")
    with engine.begin() as connection:
        identifiers = connection.scalars(select(AuthSession.id_hash).where(
            AuthSession.expires_at <= datetime.now(UTC),
        ).order_by(AuthSession.expires_at).with_for_update(skip_locked=True).limit(limit)).all()
        if identifiers:
            connection.execute(delete(AuthSession).where(AuthSession.id_hash.in_(identifiers)))
        return len(identifiers)


def set_session_cookie(response: Response, cookie: str, *, minutes: int = SESSION_MINUTES) -> None:
    response.set_cookie(COOKIE_NAME, cookie, max_age=minutes * 60,
                        path="/", secure=True, httponly=True, samesite="lax")


def set_csrf_cookie(response: Response, csrf: str, *, minutes: int = SESSION_MINUTES) -> None:
    response.set_cookie(CSRF_COOKIE_NAME, csrf, max_age=minutes * 60,
                        path="/", secure=True, httponly=False, samesite="lax")
