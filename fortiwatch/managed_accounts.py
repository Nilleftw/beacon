"""Lifecycle for database-managed local accounts. Configured accounts are protected."""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import Connection, delete, func, insert, select, text, update

from fortiwatch.account_invitations import queue_invitation
from fortiwatch.audit import record_audit
from fortiwatch.db import AuthSession, ManagedLocalAccount, ManagedLocalRole, MspGrant, UserTeamMembership
from fortiwatch.feature_permissions import GRANTABLE_PERMISSIONS, normalized_permissions
from fortiwatch.inventory import TrustedPrincipal, authorize, global_role, managed_account_access
from fortiwatch.local_auth import LocalAuthSettings, hash_password
from fortiwatch.local_recovery import LocalRecoveryAddress
from fortiwatch.smtp_delivery import valid_mailbox

Account = ManagedLocalAccount
PRESET_ROLES = {"operator", "technician", "viewer"}

ROLE_PERMISSIONS = GRANTABLE_PERMISSIONS | {"edit_devices"}


def is_account_operator(connection: Connection, auth: LocalAuthSettings, principal: UUID) -> bool:
    if auth.username_for(principal) is not None:
        return auth.can_write(principal) and connection.scalar(
            select(MspGrant.role).where(MspGrant.principal_id == principal),
        ) == "admin"
    return connection.scalar(
        select(global_role(principal)).where(managed_account_access(principal)),
    ) == "admin"


def lock_account_changes(connection: Connection) -> None:
    connection.execute(select(func.pg_advisory_xact_lock(13486, 42)))


def keep_usable_operator(connection: Connection, auth: LocalAuthSettings) -> None:
    configured = [principal for principal, _ in auth.configured_identities() if auth.can_write(principal)]
    if connection.scalar(select(MspGrant.principal_id).where(
        MspGrant.principal_id.in_(configured), MspGrant.role == "admin",
    ).limit(1)) is not None:
        return
    if connection.scalar(select(Account.principal_id).where(
        Account.roles.contains(["operator"]), Account.blocked_at.is_(None), Account.temporary_until.is_(None),
    ).limit(1)) is None:
        raise PermissionError("last usable Operator is protected")


def account_name(connection: Connection, auth: LocalAuthSettings, principal: UUID) -> str | None:
    return auth.username_for(principal) or connection.scalar(
        select(Account.username).where(Account.principal_id == principal),
    )


def list_accounts(
    connection: Connection, auth: LocalAuthSettings, *, limit: int, offset: int, actor: UUID | None = None,
) -> list[dict[str, object]]:
    configured = [
        {"id": principal, "username": name, "status": "Protected", "protected": True,
         "built_in_admin": is_account_operator(connection, auth, principal),
         "api_access": is_account_operator(connection, auth, principal)}
        for principal, name in auth.configured_identities()
    ]
    rows = connection.execute(select(
        Account.principal_id, Account.username, Account.blocked_at,
        Account.temporary_until, Account.roles, Account.comment,
        Account.recovery_email_hint, Account.api_access,
        LocalRecoveryAddress.verified_email,
    ).outerjoin(LocalRecoveryAddress, Account.principal_id == LocalRecoveryAddress.principal_id)
        .where(Account.removed_at.is_(None))
        .order_by(Account.username).offset(max(0, offset - len(configured))).limit(limit + 1)).all()
    invitations = {row.principal_id: row for row in connection.execute(text("""
      SELECT principal_id, CASE WHEN status IN ('PENDING','RUNNING','ACCEPTED','UNCERTAIN')
            AND expires_at<=clock_timestamp() THEN 'EXPIRED'
        WHEN status='RUNNING' AND lease_until<=clock_timestamp() THEN 'UNCERTAIN' ELSE status END AS status
      FROM account_invitations WHERE status<>'REDEEMED' AND principal_id=ANY(CAST(:ids AS uuid[]))
    """), {"ids": [row.principal_id for row in rows]})}
    now = datetime.now(UTC)
    return configured[offset:][: limit + 1] + [
        {
            "id": row.principal_id,
            "username": row.username,
            "protected": False,
            "roles": row.roles,
            "is_self": row.principal_id == actor,
            "comment": row.comment,
            "api_access": row.api_access,
            "recovery_email": row.verified_email or row.recovery_email_hint,
            "recovery_email_verified": row.verified_email is not None,
            "invitation_status": invitations[row.principal_id].status
            if row.principal_id in invitations
            else None,
            "status": (
                "Blocked"
                if row.blocked_at
                else {
                    "PENDING": "Invitation queued",
                    "RUNNING": "Sending invitation",
                    "ACCEPTED": "Invitation sent",
                    "UNCERTAIN": "Invitation delivery uncertain",
                    "FAILED": "Invitation failed",
                    "CANCELLED": "Invitation revoked",
                    "EXPIRED": "Invitation expired",
                }.get(invitations[row.principal_id].status, "Invitation pending")
                if row.principal_id in invitations
                else "Active"
                if row.temporary_until is None
                else "One-time password expired"
                if row.temporary_until <= now
                else "Password setup required"
            ),
        }
        for row in rows
    ]


class AccountProfileFieldError(ValueError):
    """A safe, field-specific validation code for an account profile."""


def _email_hint(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    address = value.strip()
    if not valid_mailbox(address):
        raise AccountProfileFieldError("ACCOUNT_EMAIL_INVALID")
    local, domain = address.rsplit("@", 1)
    return f"{local}@{domain.lower()}"


def create_account(connection: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal, username: str,
                   recovery_email: str | None = None) -> str:
    name = username.strip()
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,20}", name):
        raise AccountProfileFieldError("ACCOUNT_USERNAME_INVALID")
    name = name.lower()
    if name in {value.lower() for _, value in auth.configured_identities()}:
        raise ValueError("username unavailable")
    principal = uuid4()
    token = secrets.token_urlsafe(24)
    connection.execute(insert(Account).values(
        principal_id=principal, username=name, password_hash=hash_password(token),
        recovery_email_hint=_email_hint(recovery_email),
        temporary_until=datetime.now(UTC) + timedelta(hours=24),
    ))
    _audit(connection, auth, actor, "ACCOUNT_CREATED", principal)
    return token


def create_invited_account(connection: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal,
                           username: str, email: str, role: str) -> UUID:
    name = username.strip()
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,20}", name):
        raise AccountProfileFieldError("ACCOUNT_USERNAME_INVALID")
    name = name.lower()
    if name in {value.lower() for _, value in auth.configured_identities()}:
        raise ValueError("username unavailable")
    address = _email_hint(email)
    if address is None:
        raise AccountProfileFieldError("ACCOUNT_EMAIL_INVALID")
    if role not in PRESET_ROLES:
        raise AccountProfileFieldError("INVALID_ACCOUNT_ROLES")
    principal = uuid4()
    connection.execute(insert(Account).values(principal_id=principal, username=name, password_hash="!",
        roles=[role], recovery_email_hint=address, temporary_until=datetime.now(UTC)))
    _audit(connection, auth, actor, "ACCOUNT_CREATED", principal)
    queue_invitation(connection, auth, actor, principal)
    return principal


def _username_taken(connection: Connection, name: str, principal: UUID) -> bool:
    return bool(connection.scalar(select(select(Account.principal_id).where(
        Account.username == name, Account.principal_id != principal,
    ).exists())))


def edit_account(
    connection: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal, principal: UUID,
    *, username: str, comment: str | None, expected_username: str, expected_comment: str | None,
    recovery_email: str | None = None, expected_recovery_email: str | None = None,
    update_recovery_email: bool = False,
) -> None:
    if auth.username_for(principal) is not None:
        raise PermissionError("protected account")
    row = connection.execute(select(Account.username, Account.comment, Account.recovery_email_hint)
                             .where(Account.principal_id == principal, Account.removed_at.is_(None))
                             .with_for_update()).one_or_none()
    if row is None:
        raise LookupError("account not found")
    if (row.username, row.comment) != (expected_username, expected_comment):
        raise RuntimeError("account changed")
    name = username.strip()
    # Do not lock out an older account or force users to discard an existing note.
    # Only new or changed values must meet the tightened limits.
    if name != row.username:
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,20}", name):
            raise AccountProfileFieldError("ACCOUNT_USERNAME_INVALID")
        name = name.lower()
        if name in {configured.lower() for _, configured in auth.configured_identities()} or _username_taken(
            connection, name, principal,
        ):
            raise AccountProfileFieldError("ACCOUNT_USERNAME_TAKEN")
    note = (comment or "").strip() or None
    if note != row.comment and note is not None and (len(note) > 80 or not note.isprintable()):
        raise AccountProfileFieldError("ACCOUNT_COMMENT_INVALID")
    hint = row.recovery_email_hint
    if update_recovery_email:
        verified = connection.scalar(select(LocalRecoveryAddress.verified_email).where(
            LocalRecoveryAddress.principal_id == principal,
        ))
        if verified is not None:
            raise PermissionError("verified recovery address belongs to the account owner")
        if hint != expected_recovery_email:
            raise RuntimeError("account changed")
        hint = _email_hint(recovery_email)
    if (name, note, hint) != (row.username, row.comment, row.recovery_email_hint):
        connection.execute(update(Account).where(Account.principal_id == principal)
                           .values(username=name, comment=note, recovery_email_hint=hint))
        if name != row.username:
            # The account row is locked before its attempts, as in password verification.
            connection.execute(text("""
                INSERT INTO public.local_login_attempts(username, failures, locked_until)
                SELECT :new, failures, locked_until FROM public.local_login_attempts WHERE username=:old
                ON CONFLICT (username) DO UPDATE SET
                    failures=excluded.failures, locked_until=excluded.locked_until
            """), {"old": row.username, "new": name})
            connection.execute(text("""
                UPDATE public.local_login_attempts SET failures=0, locked_until=NULL WHERE username=:old
            """), {"old": row.username})
        _audit(connection, auth, actor, "ACCOUNT_EDITED", principal)


def change_account(
    connection: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal, principal: UUID, action: str,
    *, confirmation: str | None = None,
) -> None:
    if action not in {"block", "unblock", "remove"}:
        raise ValueError("invalid account action")
    authorize(connection, actor, auth.customer_tenant_id)
    if auth.username_for(principal) is not None or actor.id == principal and action in {"block", "remove"}:
        raise PermissionError("protected account")
    row = connection.execute(select(Account.username, Account.blocked_at, Account.removed_at)
                             .where(Account.principal_id == principal)
                             .with_for_update()).one_or_none()
    if row is None or row.removed_at is not None:
        raise LookupError("account not found")
    if row.blocked_at is not None and action == "block":
        return
    if row.blocked_at is None and action == "unblock":
        raise PermissionError("account state does not permit this action")
    now = datetime.now(UTC)
    if action == "block":
        changes: dict[str, object] = {"blocked_at": now}
        event = "ACCOUNT_BLOCKED"
    elif action == "unblock":
        changes = {"blocked_at": None}
        event = "ACCOUNT_UNBLOCKED"
    elif action == "remove":
        if confirmation != row.username:
            raise ValueError("account confirmation mismatch")
        changes = {
            "removed_at": now, "blocked_at": now, "password_hash": "!", "roles": ["viewer"],
            "temporary_until": None, "recovery_email_hint": None,
        }
        connection.execute(delete(UserTeamMembership).where(
            UserTeamMembership.directory_id == UUID(int=0), UserTeamMembership.principal_id == principal,
        ))
        event = "ACCOUNT_REMOVED"
    else:
        raise ValueError("invalid account action")
    connection.execute(update(Account).where(Account.principal_id == principal).values(**changes))
    connection.execute(delete(AuthSession).where(
        AuthSession.principal_id == principal, AuthSession.entra_tenant_id == UUID(int=0),
    ))
    keep_usable_operator(connection, auth)
    if action == "remove":
        connection.execute(text(
            "UPDATE local_login_attempts SET failures = 0, locked_until = NULL WHERE username = :username"
        ), {"username": row.username})
    record_audit(connection, auth.customer_tenant_id, actor.id, event, principal)


def administrative_recovery(
    connection: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal, principal: UUID,
) -> tuple[str, str]:
    """Lock the account; never expose or overwrite verified-address recovery."""
    if auth.username_for(principal) is not None or actor.id == principal:
        raise PermissionError("protected account")
    authorize(connection, actor, auth.customer_tenant_id)
    row = connection.execute(
        select(Account.username, Account.blocked_at, Account.removed_at, Account.password_hash)
        .where(Account.principal_id == principal)
        .with_for_update()
    ).one_or_none()
    if row is None or row.removed_at is not None:
        raise LookupError("account not found")
    if row.blocked_at is not None or row.password_hash == "!":
        raise PermissionError("blocked or invited account")
    verified = connection.scalar(select(LocalRecoveryAddress.verified_email).where(
        LocalRecoveryAddress.principal_id == principal,
    ))
    if verified is not None:
        return "email", row.username
    token = secrets.token_urlsafe(24)
    connection.execute(update(Account).where(Account.principal_id == principal).values(
        password_hash=hash_password(token), temporary_until=datetime.now(UTC) + timedelta(hours=24),
    ))
    connection.execute(delete(AuthSession).where(
        AuthSession.principal_id == principal, AuthSession.entra_tenant_id == UUID(int=0),
    ))
    keep_usable_operator(connection, auth)
    connection.execute(text(
        "UPDATE local_login_attempts SET failures=0, locked_until=NULL WHERE username=:username"
    ), {"username": row.username})
    _audit(connection, auth, actor, "ACCOUNT_PASSWORD_RESET", principal)
    return "temporary_password", token


def custom_roles(connection: Connection) -> list[dict[str, object]]:
    return [dict(row) for row in connection.execute(select(
        ManagedLocalRole.id, ManagedLocalRole.name, ManagedLocalRole.permissions,
    ).order_by(ManagedLocalRole.name)).mappings()]


def create_role(
    connection: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal,
    name: str, permissions: list[str],
) -> dict[str, object]:
    name = name.strip()
    if (not name or not name.isprintable() or name.lower() in PRESET_ROLES
            or not set(permissions) <= ROLE_PERMISSIONS):
        raise ValueError("invalid role")
    if not permissions or len(set(permissions)) != len(permissions):
        raise ValueError("invalid permissions")
    if connection.scalar(select(ManagedLocalRole.id).where(
        func.lower(ManagedLocalRole.name) == name.lower(),
    )):
        raise ValueError("role name unavailable")
    if (connection.scalar(select(func.count()).select_from(ManagedLocalRole)) or 0) >= 100:
        raise ValueError("custom role limit reached")
    identifier = uuid4()
    role: dict[str, object] = {
        "id": str(identifier), "name": name, "permissions": sorted(normalized_permissions(set(permissions))),
    }
    connection.execute(insert(ManagedLocalRole).values(**role))
    _audit(connection, auth, actor, "ACCOUNT_ROLE_CREATED", identifier)
    return role


def assign_roles(
    connection: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal,
    principal: UUID, roles: list[str],
) -> None:
    if auth.username_for(principal) is not None:
        raise PermissionError("configured accounts are protected")
    custom = set(roles) - PRESET_ROLES
    existing = set(connection.scalars(select(ManagedLocalRole.id).where(ManagedLocalRole.id.in_(custom))))
    if not roles or len(set(roles)) != len(roles) or existing != custom:
        raise ValueError("invalid roles")
    updated = connection.execute(update(Account).where(
        Account.principal_id == principal, Account.blocked_at.is_(None),
    ).values(roles=sorted(roles)).returning(Account.principal_id)).scalar_one_or_none()
    if updated is None:
        raise LookupError("account not found")
    keep_usable_operator(connection, auth)
    _audit(connection, auth, actor, "ACCOUNT_ROLES_CHANGED", principal)


def assign_api_access(connection: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal,
                      principal: UUID, enabled: bool) -> None:
    if auth.username_for(principal) is not None:
        raise PermissionError("configured accounts are protected")
    existing = connection.scalar(select(Account.api_access).where(
        Account.principal_id == principal, Account.removed_at.is_(None),
    ).with_for_update())
    if existing is None:
        raise LookupError("account not found")
    if existing != enabled:
        connection.execute(
            update(Account).where(Account.principal_id == principal).values(api_access=enabled),
        )
        _audit(connection, auth, actor, "ACCOUNT_API_ACCESS_CHANGED", principal)


def _audit(
    connection: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal, action: str, principal: UUID,
) -> None:
    authorize(connection, actor, auth.customer_tenant_id)
    record_audit(connection, auth.customer_tenant_id, actor.id, action, principal)
