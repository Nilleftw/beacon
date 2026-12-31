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

from beacon.auth_claims import EntraIdentity, beacon_app_role
from beacon.db import AuthSession
from beacon.entra_refresh_crypto import RefreshBinding, RefreshMaterial, seal_refresh
from beacon.session_policy import ACTIVITY_SECONDS, policy_for_login

COOKIE_NAME = "__Host-beacon"
CSRF_COOKIE_NAME = "__Host-beacon-csrf"
SESSION_MINUTES = 30
ENTRA_ROLE_MAX = timedelta(minutes=30)
ENTRA_RENEW_BEFORE = timedelta(minutes=10)
LOCAL_IDLE = timedelta(minutes=30)
LOCAL_MAX_MINUTES = 8 * 60


@dataclass(frozen=True)
class SessionTokens:
    cookie: str
    csrf: str
    cookie_seconds: int | None = None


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
    renewal: tuple[UUID, UUID, RefreshMaterial] | None = None, minutes: int | None = None,
) -> SessionTokens:
    """Require a customer grant and rotate the cookie after token verification."""
    if identity.tenant_id != expected_tenant_id:
        raise PermissionError("identity tenant mismatch")
    if managed_app_role is not None and managed_app_role != beacon_app_role(identity):
        raise PermissionError("identity app role mismatch")
    tokens = _new_tokens()
    with engine.begin() as connection:
        from beacon.audit import record_audit
        from beacon.inventory import TrustedPrincipal, authorize
        from beacon.session_policy import policy_for_login

        policy = policy_for_login(connection, minutes)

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
        now = connection.execute(select(func.clock_timestamp())).scalar_one()
        session_hash = _digest(key, tokens.cookie)
        # Fixed OIDC never becomes renewable just because the local policy permits
        # a longer session. Its hard bound also respects signed token freshness.
        fixed_deadline = now + timedelta(minutes=min(
            SESSION_MINUTES, policy.effective_idle_minutes, policy.effective_maximum_minutes,
        ))
        if identity.issued_at is not None and identity.expires_at is not None:
            fixed_deadline = min(fixed_deadline,
                                 datetime.fromtimestamp(identity.issued_at, UTC) + ENTRA_ROLE_MAX,
                                 datetime.fromtimestamp(identity.expires_at, UTC))
        if fixed_deadline <= now:
            raise PermissionError("role freshness unavailable")
        cookie_deadline = fixed_deadline
        deadlines: dict[str, object] = {"expires_at": fixed_deadline, "absolute_expires_at": fixed_deadline}
        if renewal is not None:
            if managed_app_role is None or identity.expires_at is None or identity.issued_at is None:
                raise PermissionError("renewal requires verified managed identity")
            application, activation, material = renewal
            if (material.subject != identity.subject or material.issued_at != identity.issued_at
                or material.auth_time != identity.auth_time):
                raise PermissionError("renewal identity mismatch")
            absolute = now + timedelta(minutes=policy.effective_maximum_minutes)
            cookie_deadline = absolute
            idle = min(now + timedelta(minutes=policy.effective_idle_minutes), absolute)
            role = min(absolute, now + ENTRA_ROLE_MAX,
                       datetime.fromtimestamp(identity.issued_at, UTC) + ENTRA_ROLE_MAX,
                       datetime.fromtimestamp(identity.expires_at, UTC))
            if role <= now:
                raise PermissionError("role freshness unavailable")
            binding = RefreshBinding(session_hash, identity.tenant_id, application,
                                     identity.principal_id, activation)
            deadlines = {"expires_at": min(idle, role), "absolute_expires_at": absolute,
                         "entra_idle_expires_at": idle, "entra_role_expires_at": role,
                         "entra_refresh_after": (role if role == absolute else
                                                 max(now, role - ENTRA_RENEW_BEFORE)),
                         "entra_refresh_ciphertext": seal_refresh(key, binding, material)}
        connection.execute(insert(AuthSession).values(
            id_hash=_digest(key, tokens.cookie), csrf_hash=_digest(key, tokens.csrf),
            principal_id=identity.principal_id, entra_tenant_id=identity.tenant_id,
            entra_username=identity.username, entra_account_label=identity.account_label,
            entra_app_role=managed_app_role,
            selected_customer_tenant_id=customer_tenant_id,
            created_at=now, idle_timeout_minutes=policy.effective_idle_minutes,
            last_activity_at=now, **deadlines,
        ))
        if managed_app_role is not None:
            scope = authorize(connection, TrustedPrincipal(identity.principal_id,
                              entra_session_hash=_digest(key, tokens.cookie)), customer_tenant_id)
        from beacon.entra_assignment_profiles import record_verified_profile

        record_verified_profile(connection, identity, effective_role=scope.role)
        record_audit(connection, customer_tenant_id, identity.principal_id,
                     "LOGIN_SUCCEEDED", identity.principal_id)
    return SessionTokens(tokens.cookie, tokens.csrf,
                         max(0, int((cookie_deadline - now).total_seconds())))


def complete_local_login(engine: Engine, key: str, principal_id: UUID,
                         customer_tenant_id: UUID, *, minutes: int | None = None) -> SessionTokens:
    """Create a fresh local session only after an explicit tenant grant check."""
    with engine.begin() as connection:
        return issue_local_login(connection, key, principal_id, customer_tenant_id, minutes=minutes)


def issue_local_login(
    connection: Connection, key: str, principal_id: UUID, customer_tenant_id: UUID, *, minutes: int | None,
) -> SessionTokens:
    from beacon.audit import record_audit
    from beacon.inventory import TrustedPrincipal, authorize

    tokens = _new_tokens()
    authorize(connection, TrustedPrincipal(principal_id), customer_tenant_id)
    policy = policy_for_login(connection, minutes)
    now = connection.execute(select(func.clock_timestamp())).scalar_one()
    absolute = now + timedelta(minutes=policy.effective_maximum_minutes)
    connection.execute(insert(AuthSession).values(
        id_hash=_digest(key, tokens.cookie), csrf_hash=_digest(key, tokens.csrf),
        principal_id=principal_id, entra_tenant_id=UUID(int=0),
        selected_customer_tenant_id=customer_tenant_id,
        created_at=now, expires_at=min(now + timedelta(minutes=policy.effective_idle_minutes), absolute),
        absolute_expires_at=absolute, idle_timeout_minutes=policy.effective_idle_minutes,
        last_activity_at=now,
    ))
    record_audit(connection, customer_tenant_id, principal_id, "LOGIN_SUCCEEDED", principal_id)
    return SessionTokens(tokens.cookie, tokens.csrf, policy.effective_maximum_minutes * 60)


def record_local_activity(connection: Connection, key: str, cookie: str, principal_id: UUID) -> bool:
    """Serialize with logout and revocation. Sample database time *after* waiting."""
    identifier = _digest(key, cookie)
    row = connection.execute(select(
        AuthSession.expires_at, AuthSession.absolute_expires_at,
        AuthSession.idle_timeout_minutes, AuthSession.last_activity_at,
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
    if row.absolute_expires_at <= now:
        return False
    if row.idle_timeout_minutes is None or row.last_activity_at is None:
        return True  # No trustworthy idle state; retain the fixed existing deadline.
    if now - row.last_activity_at < timedelta(seconds=ACTIVITY_SECONDS):
        return True  # Coalesce simultaneous or repeated client events server-side.
    deadline = min(now + timedelta(minutes=row.idle_timeout_minutes), row.absolute_expires_at)
    if deadline <= now:
        return False
    connection.execute(update(AuthSession).where(
        AuthSession.id_hash == identifier,
    ).values(expires_at=deadline, last_activity_at=now))
    return True


def _session_is_live() -> ColumnElement[bool]:
    # PostgreSQL LEAST ignores NULL for legacy and Entra rows.
    return func.least(AuthSession.expires_at, AuthSession.absolute_expires_at) > func.clock_timestamp()


def require_current_session(
    connection: Connection, key: str, cookie: str, csrf: str, principal_id: UUID,
) -> None:
    """Revalidate a sensitive setting request after acquiring its policy lock."""
    try:
        identifier, supplied = _digest(key, cookie), _digest(key, csrf)
    except ValueError as exc:
        raise PermissionError("session unavailable") from exc
    row = connection.execute(select(
        AuthSession.expires_at, AuthSession.absolute_expires_at, AuthSession.csrf_hash,
    ).where(AuthSession.id_hash == identifier, AuthSession.principal_id == principal_id)
        .with_for_update(read=True)).one_or_none()
    now = connection.execute(select(func.clock_timestamp())).scalar_one()
    if (row is None or row.expires_at <= now
            or (row.absolute_expires_at is not None and row.absolute_expires_at <= now)
            or not hmac.compare_digest(row.csrf_hash, supplied)):
        raise PermissionError("session unavailable")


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
            from beacon.audit import record_audit

            connection.execute(select(func.set_config(
                "beacon.tenant_id", str(row.selected_customer_tenant_id), True,
            )))
            record_audit(connection, row.selected_customer_tenant_id, row.principal_id,
                         "LOGOUT_SUCCEEDED", row.principal_id)


def cleanup_expired_sessions(engine: Engine, limit: int = 1000) -> int:
    if not 1 <= limit <= 1000:
        raise ValueError("invalid cleanup limit")
    with engine.begin() as connection:
        identifiers = connection.scalars(select(AuthSession.id_hash).where(
            func.least(func.coalesce(AuthSession.entra_idle_expires_at, AuthSession.expires_at),
                       AuthSession.absolute_expires_at) <= func.clock_timestamp(),
        ).order_by(AuthSession.expires_at).with_for_update(skip_locked=True).limit(limit)).all()
        if identifiers:
            connection.execute(delete(AuthSession).where(AuthSession.id_hash.in_(identifiers)))
        return len(identifiers)


def set_session_cookie(response: Response, cookie: str, *, minutes: int = SESSION_MINUTES,
                       seconds: int | None = None) -> None:
    response.set_cookie(COOKIE_NAME, cookie, max_age=minutes * 60 if seconds is None else seconds,
                        path="/", secure=True, httponly=True, samesite="lax")


def set_csrf_cookie(response: Response, csrf: str, *, minutes: int = SESSION_MINUTES,
                    seconds: int | None = None) -> None:
    response.set_cookie(CSRF_COOKIE_NAME, csrf, max_age=minutes * 60 if seconds is None else seconds,
                        path="/", secure=True, httponly=False, samesite="lax")
