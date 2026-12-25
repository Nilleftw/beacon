"""Invitation state isolated from existing sign-in and recovery credentials."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, insert, select, text, update

from fortiwatch.audit import record_audit
from fortiwatch.db import ManagedLocalAccount
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.local_auth import LocalAuthSettings, hash_password
from fortiwatch.local_recovery import LocalRecoveryAddress, _digest, _token_digest, _validate_origin
from fortiwatch.password_policy import origin_context, validate_new_password
from fortiwatch.smtp_delivery import SMTPDeliveryError, SMTPSettings, send_text

Account = ManagedLocalAccount


def queue_invitation(
    conn: Connection,
    auth: LocalAuthSettings,
    actor: TrustedPrincipal,
    principal: UUID,
    *,
    resend: bool = False,
) -> None:
    account = conn.execute(
        select(
            Account.username,
            Account.password_hash,
            Account.blocked_at,
            Account.removed_at,
            Account.temporary_until,
            Account.recovery_email_hint,
        )
        .where(Account.principal_id == principal)
        .with_for_update()
    ).one_or_none()
    if (
        account is None
        or account.password_hash != "!"
        or account.blocked_at is not None
        or account.removed_at is not None
    ):
        raise PermissionError("ACCOUNT_PROTECTED")
    if not account.recovery_email_hint:
        raise ValueError("ACCOUNT_EMAIL_INVALID")
    prev = conn.execute(
        text("SELECT status,requested_at FROM account_invitations WHERE principal_id=:id FOR UPDATE"),
        {"id": principal},
    ).one_or_none()
    if resend and (prev is None or prev.status == "REDEEMED"):
        raise PermissionError("ACCOUNT_PROTECTED")
    recent = conn.scalar(
        text(
            "SELECT count(*) FROM account_invitations "
            "WHERE requested_at>clock_timestamp()-interval '10 minutes'"
        )
    )
    if recent is not None and recent >= 20:
        raise RuntimeError("INVITATION_RATE_LIMIT")
    if prev and (datetime.now(UTC) - prev.requested_at).total_seconds() < 60:
        raise RuntimeError("INVITATION_RATE_LIMIT")
    conn.execute(
        text("""
      INSERT INTO account_invitations(principal_id,job_id,recipient,status,expires_at)
      VALUES(:id,:job,:email,'PENDING',clock_timestamp()+interval '24 hours')
      ON CONFLICT(principal_id) DO UPDATE SET job_id=excluded.job_id,recipient=excluded.recipient,
        status='PENDING',digest=NULL,requested_at=clock_timestamp(),expires_at=excluded.expires_at,lease_until=NULL
    """),
        {"id": principal, "job": uuid4(), "email": account.recovery_email_hint},
    )
    authorize(conn, actor, auth.customer_tenant_id)
    record_audit(conn, auth.customer_tenant_id, actor.id, "ACCOUNT_INVITATION_REQUESTED", principal)


def cancel_invitation(
    conn: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal, principal: UUID
) -> None:
    conn.execute(select(Account.principal_id).where(Account.principal_id == principal).with_for_update())
    changed = conn.execute(
        text(
            "UPDATE account_invitations SET status='CANCELLED',digest=NULL,lease_until=NULL "
            "WHERE principal_id=:id AND status<>'REDEEMED' RETURNING principal_id"
        ),
        {"id": principal},
    ).scalar_one_or_none()
    if changed is None:
        raise PermissionError("ACCOUNT_PROTECTED")
    authorize(conn, actor, auth.customer_tenant_id)
    record_audit(conn, auth.customer_tenant_id, actor.id, "ACCOUNT_INVITATION_CANCELLED", principal)


def invitation_principal(conn: Connection, token: str) -> UUID | None:
    digest = _token_digest(token)
    if digest is None:
        return None
    value = conn.scalar(
        text("SELECT principal_id FROM account_invitations WHERE digest=:digest"), {"digest": digest}
    )
    return value if isinstance(value, UUID) else None


def redeem_invitation(conn: Connection, auth: LocalAuthSettings, token: str, password: str) -> bool:
    digest = _token_digest(token)
    principal = invitation_principal(conn, token)
    if digest is None or principal is None:
        return False
    account = conn.execute(
        select(
            Account.username,
            Account.password_hash,
            Account.blocked_at,
            Account.removed_at,
            Account.temporary_until,
            Account.recovery_email_hint,
        )
        .where(Account.principal_id == principal)
        .with_for_update()
    ).one_or_none()
    job = conn.execute(
        text(
            "SELECT recipient FROM account_invitations WHERE principal_id=:id AND digest=:digest "
            "AND status IN ('RUNNING','ACCEPTED','UNCERTAIN') AND expires_at>clock_timestamp() "
            "FOR UPDATE"
        ),
        {"id": principal, "digest": digest},
    ).one_or_none()
    if (
        account is None
        or job is None
        or account.password_hash != "!"
        or account.temporary_until is None
        or account.blocked_at is not None
        or account.removed_at is not None
        or account.recovery_email_hint != job.recipient
    ):
        return False
    validate_new_password(
        password, username=account.username, context=(*origin_context(*auth.allowed_origins), job.recipient)
    )
    conn.execute(
        update(Account)
        .where(Account.principal_id == principal)
        .values(password_hash=hash_password(password), temporary_until=None)
    )
    conn.execute(
        insert(LocalRecoveryAddress).values(
            principal_id=principal, verified_email=job.recipient, verified_at=datetime.now(UTC)
        )
    )
    conn.execute(
        text(
            "UPDATE account_invitations SET status='REDEEMED',digest=NULL,lease_until=NULL "
            "WHERE principal_id=:id"
        ),
        {"id": principal},
    )
    authorize(conn, TrustedPrincipal(principal), auth.customer_tenant_id)
    record_audit(conn, auth.customer_tenant_id, principal, "ACCOUNT_INVITATION_REDEEMED", principal)
    return True


def deliver_invitation_one(
    worker: Engine,
    *,
    settings: SMTPSettings | None,
    configured_origin: str,
    sender: Callable[..., None] = send_text,
) -> str | None:
    if settings is None:
        return None
    origin = _validate_origin(configured_origin)
    token = secrets.token_urlsafe(32)
    digest = _digest(token)
    with worker.begin() as conn:
        job = conn.execute(
            text("SELECT * FROM public.claim_account_invitation(:digest)"), {"digest": digest}
        ).one_or_none()
    if job is None:
        return None
    try:
        sender(
            settings,
            recipients=[job.recipient],
            subject="Beacon account invitation",
            body=f"Your Beacon administrator invited you to set up the local account {job.username}. "
            "Open this link within 24 hours to set your password and verify your recovery email. "
            "If you did not expect this invitation, contact your administrator.\n\n"
            f"{origin}/#/local-recovery/invite/{token}\n",
        )
        status = "ACCEPTED"
    except SMTPDeliveryError as exc:
        status = "UNCERTAIN" if exc.outcome == "uncertain" else "FAILED"
    except Exception:
        status = "UNCERTAIN"
    with worker.begin() as conn:
        outcome = conn.scalar(
            text("SELECT public.finish_account_invitation(:job,:digest,:status)"),
            {"job": job.job_id, "digest": digest, "status": status},
        )
    return str(outcome) if outcome is not None else "UNCERTAIN"
