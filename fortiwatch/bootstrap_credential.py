"""Owner-only cutover primitives and fail-closed reads for the primary local Operator."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from typing import Literal
from uuid import UUID

from sqlalchemy import Connection, delete, text

from fortiwatch.db import AuthSession
from fortiwatch.local_auth import LocalAuthSettings, _valid_hash, hash_password, verify_password
from fortiwatch.password_policy import origin_context, validate_new_password
from fortiwatch.sessions import _digest
from fortiwatch.sign_in_access import require_bootstrap

BootMode = Literal["local", "hybrid"]
LOCAL = UUID(int=0)

BINDING = text("""
    SELECT principal_id, workspace_id, username, auth_mode, state, password_hash, tombstone_hash, backup_id,
        initial_hash, COALESCE(initial_expires_at > clock_timestamp(), false) AS initial_valid
    FROM public.bootstrap_local_credential WHERE singleton = true
""")


@dataclass(frozen=True)
class CutoverPlan:
    """The inert config marker is the only value the offline host adapter needs to write."""

    marker: str = field(repr=False)


class BootstrapCredentialUnavailable(PermissionError):
    """Do not reveal identity, state, or credential material at the sign-in boundary."""


def bootstrap_password_hash(conn: Connection, local: LocalAuthSettings, mode: BootMode) -> str:
    """Resolve the credential for installation health and recovery flows."""
    return bootstrap_login_credential(conn, local, mode)[0]


def bootstrap_login_credential(
    conn: Connection, local: LocalAuthSettings, mode: BootMode,
) -> tuple[str, str | None, bool]:
    """Read the credential and setup state atomically, including after host renewal."""
    row = conn.execute(BINDING).one_or_none()
    if row is None:
        if local.bootstrap_database_credential:
            raise BootstrapCredentialUnavailable
        return local.password_hash, None, False
    if (
        not local.bootstrap_database_credential
        or row.state != "ACTIVE"
        or row.auth_mode != mode
        or row.principal_id != local.principal_id
        or row.workspace_id != local.customer_tenant_id
        or row.username != local.username
        or row.tombstone_hash != local.password_hash
        or row.password_hash == row.tombstone_hash
        or not _valid_hash(row.password_hash)
    ):
        raise BootstrapCredentialUnavailable
    require_bootstrap(conn, local, local.principal_id, local.customer_tenant_id)
    return str(row.password_hash), row.initial_hash, row.initial_valid


def _lock_owner(conn: Connection) -> None:
    # The application has SELECT only on this table. Fail early before running password work.
    if not conn.scalar(text(
        "SELECT relowner = (SELECT oid FROM pg_roles WHERE rolname=current_user) "
        "FROM pg_class WHERE oid='public.bootstrap_local_credential'::regclass"
    )):
        raise PermissionError("Bootstrap cutover requires the trusted database owner")
    conn.execute(text("SELECT pg_advisory_xact_lock(13486, 45)"))


def begin_cutover(
    conn: Connection, local: LocalAuthSettings, *, mode: BootMode, verified_backup_id: UUID,
    current_password: str, new_password: str,
) -> CutoverPlan:
    """Offline owner transaction. The caller must stop web instances and verify a restorable backup first."""
    _lock_owner(conn)
    if (mode not in ("local", "hybrid") or not verified_backup_id.int
            or not local.principal_id.int or not local.customer_tenant_id.int
            or local.bootstrap_database_credential or conn.execute(BINDING).one_or_none() is not None):
        raise BootstrapCredentialUnavailable
    require_bootstrap(conn, local, local.principal_id, local.customer_tenant_id)
    if not verify_password(current_password, local.password_hash) or new_password == current_password:
        raise BootstrapCredentialUnavailable
    validate_new_password(new_password, username=local.username,
                          context=origin_context(*local.allowed_origins))
    new_hash = hash_password(new_password)
    # The input for this valid legacy-format hash is random, never kept or shown.
    marker = hash_password(secrets.token_urlsafe(48))
    conn.execute(text("""
        INSERT INTO public.bootstrap_local_credential
            (singleton, principal_id, workspace_id, username, auth_mode, state, password_hash, tombstone_hash,
             backup_id)
        VALUES (true, :principal, :workspace, :name, :mode, 'PENDING', :password_hash, :marker, :backup_id)
    """), {"principal": local.principal_id, "workspace": local.customer_tenant_id, "name": local.username,
           "mode": mode, "password_hash": new_hash, "marker": marker, "backup_id": verified_backup_id})
    conn.execute(delete(AuthSession).where(
        AuthSession.principal_id == local.principal_id, AuthSession.entra_tenant_id == LOCAL,
    ))
    return CutoverPlan(marker)


def activate_cutover(
    conn: Connection, local: LocalAuthSettings, *, mode: BootMode, verified_backup_id: UUID,
) -> None:
    """Offline owner transaction after canonical config and all projections hold the marker."""
    _lock_owner(conn)
    row = conn.execute(BINDING).one_or_none()
    if (row is None or not local.bootstrap_database_credential or row.auth_mode != mode
            or row.principal_id != local.principal_id or row.workspace_id != local.customer_tenant_id
            or row.username != local.username or row.tombstone_hash != local.password_hash
            or row.backup_id != verified_backup_id):
        raise BootstrapCredentialUnavailable
    require_bootstrap(conn, local, local.principal_id, local.customer_tenant_id)
    if row.state == "ACTIVE":
        return
    if row.state != "PENDING" or not _valid_hash(row.password_hash):
        raise BootstrapCredentialUnavailable
    conn.execute(text("UPDATE public.bootstrap_local_credential "
                      "SET state='ACTIVE', activated_at=clock_timestamp() WHERE singleton=true"))
    conn.execute(delete(AuthSession).where(
        AuthSession.principal_id == local.principal_id, AuthSession.entra_tenant_id == LOCAL,
    ))


def initial_password_hash(conn: Connection) -> str | None:
    value = conn.scalar(text("SELECT initial_hash FROM public.bootstrap_local_credential WHERE singleton"))
    return str(value) if value else None


def change_password(conn: Connection, local: LocalAuthSettings, mode: BootMode,
                    current_hash: str, replacement: str, cookie: str | None) -> None:
    if not local.can_change_password:
        raise BootstrapCredentialUnavailable
    validate_new_password(replacement, username=local.username,
                          context=origin_context(*local.allowed_origins))
    if not conn.scalar(text(
        "SELECT public.change_operator_password(:actor,:workspace,:username,:mode,:marker,"
        ":prior,:replacement,:key,:session)"
    ), {
        "actor": local.principal_id, "workspace": local.customer_tenant_id,
        "username": local.username, "mode": mode,
        "marker": hashlib.sha256(local.password_hash.encode()).hexdigest(),
        "prior": current_hash, "replacement": hash_password(replacement), "key": local.change_key,
        "session": _digest(local.session_key, cookie) if cookie else None,
    }):
        raise BootstrapCredentialUnavailable


def bind_mature_login(conn: Connection, local: LocalAuthSettings, mode: BootMode,
                      verified_hash: str) -> None:
    """Hold the credential lock until session issuance commits, or reject a stale read."""
    if not conn.scalar(text(
        "SELECT public.lock_operator_login_credential(:actor,:workspace,:username,:mode,:marker,:prior)"
    ), {
        "actor": local.principal_id, "workspace": local.customer_tenant_id,
        "username": local.username, "mode": mode,
        "marker": hashlib.sha256(local.password_hash.encode()).hexdigest(),
        "prior": hashlib.sha256(verified_hash.encode()).hexdigest(),
    }):
        raise BootstrapCredentialUnavailable
