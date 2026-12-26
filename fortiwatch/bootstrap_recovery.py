"""Private active-only bootstrap recovery boundary and typed enrollment producer."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import Connection, text

from fortiwatch.bootstrap_credential import BootMode, bootstrap_password_hash, initial_password_hash
from fortiwatch.local_auth import LocalAuthSettings, hash_password, verify_password
from fortiwatch.local_recovery import RecoveryPasswordReuse, _digest, _token_digest
from fortiwatch.login_protection import available, lock_attempts, result
from fortiwatch.password_policy import PasswordPolicyError, origin_context, validate_new_password
from fortiwatch.smtp_delivery import valid_mailbox


def _context(local: LocalAuthSettings, mode: BootMode) -> dict[str, object]:
    return {
        "principal": local.principal_id,
        "workspace": local.customer_tenant_id,
        "username": local.username,
        "mode": mode,
        "marker": _digest(local.password_hash),
    }


def bootstrap_recovery_eligible(conn: Connection, local: LocalAuthSettings, mode: BootMode) -> bool:
    """Never infer eligibility from a configured account or an emergency identity alone."""
    if not local.bootstrap_database_credential:
        return False
    try:
        bootstrap_password_hash(conn, local, mode)
    except PermissionError:
        return False
    return True


def verify_bootstrap_recovery_email(
    conn: Connection,
    local: LocalAuthSettings,
    *,
    mode: BootMode,
    token: str,
) -> bool:
    """Redeem account-bound mailbox proof issued after authenticated enrollment."""
    digest = _token_digest(token)
    if digest is None or not bootstrap_recovery_eligible(conn, local, mode):
        return False
    return (
        conn.scalar(
            text(
                "SELECT public.confirm_bootstrap_recovery_email("
                ":principal,:workspace,:username,:mode,:marker,:digest,:session)"
            ),
            {**_context(local, mode), "digest": digest, "session": None},
        )
        is True
    )


def redeem_bootstrap_recovery(
    conn: Connection,
    local: LocalAuthSettings,
    *,
    mode: BootMode,
    token: str,
    new_password: str,
    explain_reuse: bool = False,
) -> bool:
    """Call only behind the normal recovery rate limits; do not make a cookie or change roles."""
    digest = _token_digest(token)
    if digest is None or not local.bootstrap_database_credential or not 16 <= len(new_password) <= 1024:
        return False
    # Match sign-in lock order before the proof check locks the credential.
    # Recovery remains available even when password verification is disabled.
    lock_attempts(conn, local.username)
    try:
        current = bootstrap_password_hash(conn, local, mode)
    except PermissionError:
        return False
    params = {**_context(local, mode), "digest": digest}
    if (
        conn.scalar(
            text(
                "SELECT public.probe_bootstrap_recovery_reset("
                ":principal,:workspace,:username,:mode,:marker,:digest)"
            ),
            params,
        )
        is not True
    ):
        return False
    initial = initial_password_hash(conn)
    if verify_password(new_password, current) or (initial and verify_password(new_password, initial)):
        if explain_reuse:
            raise RecoveryPasswordReuse
        return False
    try:
        validate_new_password(new_password, username=local.username,
                              context=origin_context(*local.allowed_origins))
    except PasswordPolicyError:
        if explain_reuse:
            raise
        return False
    return (
        conn.scalar(
            text(
                "SELECT public.redeem_bootstrap_recovery_reset("
                ":principal,:workspace,:username,:mode,:marker,:digest,:current,:new_hash)"
            ),
            {**params, "current": _digest(current), "new_hash": hash_password(new_password)},
        )
        is True
    )

def enqueue_bootstrap_enrollment(
    conn: Connection,
    local: LocalAuthSettings,
    *,
    mode: BootMode,
    verified_session_hash: str,
    current_password: str,
    proposed_email: str,
    request_id: UUID,
) -> bool:
    """Trusted CSRF-checked local enrollment, with live-session recheck during enqueue and claim."""
    if (
        not local.bootstrap_database_credential
        or not 16 <= len(current_password) <= 1024
        or not valid_mailbox(proposed_email)
    ):
        return False
    if not available(conn, local.username):
        return False
    try:
        current = bootstrap_password_hash(conn, local, mode)
    except PermissionError:
        return False
    if not result(conn, local.username, verify_password(current_password, current)):
        return False
    mailbox, domain = proposed_email.rsplit("@", 1)
    return (
        conn.scalar(
            text(
                "SELECT public.queue_bootstrap_enrollment("
                ":principal,:workspace,:username,:mode,:marker,:session,:stamp,:email,:job)"
            ),
            {
                **_context(local, mode),
                "session": verified_session_hash,
                "stamp": _digest(current),
                "email": f"{mailbox}@{domain.lower()}",
                "job": request_id,
            },
        )
        is True
    )
