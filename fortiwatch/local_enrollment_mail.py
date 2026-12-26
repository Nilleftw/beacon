"""Private managed-local recovery-address enrollment job and session binding."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import Connection, delete, select, text

from fortiwatch.db import AuthSession, ManagedLocalAccount
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.local_recovery import (
    LOCAL,
    LocalRecoveryChallenge,
    _digest,
    _now,
    _token_digest,
    verify_enrollment,
)
from fortiwatch.login_protection import verify_enrollment_password
from fortiwatch.smtp_delivery import valid_mailbox

Account = ManagedLocalAccount


def _lock_session(conn: Connection, principal: UUID, session_hash: str) -> bool:
    now = _now(conn)
    return (
        conn.scalar(
            select(AuthSession.id_hash)
            .where(
                AuthSession.id_hash == session_hash,
                AuthSession.principal_id == principal,
                AuthSession.entra_tenant_id == LOCAL,
                AuthSession.expires_at > now,
                AuthSession.absolute_expires_at.is_(None) | (AuthSession.absolute_expires_at > now),
            )
            .with_for_update(read=True, key_share=True)
        )
        is not None
    )


def enqueue_managed_enrollment(
    conn: Connection,
    *,
    principal: UUID,
    session_hash: str,
    current_password: str,
    proposed_email: str,
    request_id: UUID,
) -> None:
    """Trusted request boundary; caller supplies CSRF and a server-derived session identifier."""
    if not valid_mailbox(proposed_email):
        return
    local, domain = proposed_email.rsplit("@", 1)
    proposed_email = f"{local}@{domain.lower()}"
    account = conn.execute(
        select(Account.password_hash, Account.username)
        .where(
            Account.principal_id == principal,
            Account.blocked_at.is_(None),
            Account.temporary_until.is_(None),
        )
        .with_for_update()
    ).one_or_none()
    if (
        account is None
        or not _lock_session(conn, principal, session_hash)
        or not verify_enrollment_password(
            conn, account.username, current_password, account.password_hash,
        )
    ):
        return
    stamp = _digest(account.password_hash)
    challenge = LocalRecoveryChallenge
    active_address = conn.scalar(
        select(challenge.email).where(
            challenge.principal_id == principal,
            challenge.purpose == "verify",
            challenge.credential_stamp == stamp,
            challenge.expires_at > _now(conn),
        )
    )
    if (
        active_address == proposed_email
        and conn.scalar(
            text(
                "SELECT principal_id FROM public.local_enrollment_mail_jobs "
                "WHERE principal_id = :principal AND session_hash = :sid"
            ),
            {"principal": principal, "sid": session_hash},
        )
        is not None
    ):
        return
    queued = conn.scalar(
        text("""
        INSERT INTO public.local_enrollment_mail_jobs AS j
            (job_id, principal_id, session_hash, status, proposed_email, credential_stamp, expires_at)
        VALUES (:id, :principal, :sid, 'PENDING', :email, :stamp, clock_timestamp() + interval '2 minutes')
        ON CONFLICT (principal_id) DO UPDATE SET
            job_id = EXCLUDED.job_id, session_hash = EXCLUDED.session_hash, status = 'PENDING',
            proposed_email = EXCLUDED.proposed_email, credential_stamp = EXCLUDED.credential_stamp,
            expires_at = EXCLUDED.expires_at, lease_until = NULL
        WHERE j.job_id <> EXCLUDED.job_id AND
             (j.status <> 'PENDING' OR j.expires_at <= clock_timestamp() OR
              j.proposed_email IS DISTINCT FROM EXCLUDED.proposed_email OR
              j.session_hash <> EXCLUDED.session_hash OR j.credential_stamp <> EXCLUDED.credential_stamp)
        RETURNING principal_id
    """),
        {
            "id": request_id,
            "principal": principal,
            "sid": session_hash,
            "email": proposed_email,
            "stamp": stamp,
        },
    )
    if queued is not None:
        conn.execute(
            delete(challenge).where(
                challenge.principal_id == principal,
                challenge.purpose == "verify",
            )
        )


def confirm_queued_enrollment(
    conn: Connection,
    *,
    token: str,
    tenant: UUID,
) -> bool:
    """Confirm a mailed, account-bound proof, independently of browser sessions."""
    digest = _token_digest(token)
    if digest is None:
        return False
    principal = conn.scalar(
        select(LocalRecoveryChallenge.principal_id).where(
            LocalRecoveryChallenge.digest == digest,
            LocalRecoveryChallenge.purpose == "verify",
        )
    )
    if principal is None:
        return False
    if (
        conn.scalar(
            select(Account.principal_id)
            .where(
                Account.principal_id == principal,
                Account.blocked_at.is_(None),
                Account.temporary_until.is_(None),
            )
            .with_for_update()
        )
        is None
    ):
        return False
    if (
        conn.scalar(
            text(
                "SELECT principal_id FROM public.local_enrollment_mail_jobs "
                "WHERE principal_id = :principal AND status <> 'PENDING'"
            ),
            {"principal": principal},
        )
        is None
    ):
        return False
    authorize(conn, TrustedPrincipal(principal), tenant)
    return verify_enrollment(conn, principal=principal, token=token, tenant=tenant)
