"""Private managed reset mail queue, with no HTTP or runtime service registration."""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from typing import Literal
from uuid import UUID

from sqlalchemy import Connection, Engine, text

from fortiwatch.local_recovery import _digest, _validate_origin
from fortiwatch.smtp_delivery import SMTPDeliveryError, SMTPSettings, send_text

DeliveryState = Literal["ACCEPTED", "FAILED", "UNCERTAIN"]


def enqueue_managed_reset(conn: Connection, *, username: str, request_id: UUID) -> None:
    """Trusted request boundary. No result or mail identity is returned to the caller."""
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,80}", username):
        return
    conn.execute(text("""
        INSERT INTO public.local_reset_mail_jobs AS j
            (job_id, principal_id, status, verified_at, credential_stamp, expires_at, next_request_at)
        SELECT :request_id, a.principal_id, 'PENDING', r.verified_at,
               encode(sha256(convert_to(a.password_hash, 'UTF8')), 'hex'),
               clock_timestamp() + interval '2 minutes', clock_timestamp() + interval '15 minutes'
          FROM public.managed_local_accounts AS a
          JOIN public.local_recovery_addresses AS r ON r.principal_id = a.principal_id
         WHERE a.username = :username AND a.blocked_at IS NULL AND a.temporary_until IS NULL
           AND r.verified_at IS NOT NULL
           AND NOT EXISTS (
               SELECT 1 FROM public.local_recovery_challenges AS c
                WHERE c.principal_id = a.principal_id AND c.purpose = 'reset'
                  AND c.expires_at > clock_timestamp()
           )
         FOR UPDATE OF a
        ON CONFLICT (principal_id) DO UPDATE SET
            job_id = EXCLUDED.job_id, status = EXCLUDED.status, verified_at = EXCLUDED.verified_at,
            credential_stamp = EXCLUDED.credential_stamp, expires_at = EXCLUDED.expires_at,
            next_request_at = EXCLUDED.next_request_at, lease_until = NULL
        WHERE j.job_id <> EXCLUDED.job_id AND j.next_request_at <= clock_timestamp()
          AND (j.status IN ('ACCEPTED', 'FAILED', 'UNCERTAIN')
               OR (j.status = 'PENDING' AND j.expires_at <= clock_timestamp()))
    """), {"request_id": request_id, "username": username.lower()})


def deliver_managed_reset_one(
    worker: Engine, *, settings: SMTPSettings | None, configured_origin: str,
    sender: Callable[..., None] = send_text,
) -> DeliveryState | None:
    """Internal worker entry. Runtime must enforce a deadline shorter than the claim lease."""
    return _deliver_one(worker, settings, configured_origin, sender, purpose="reset")


def deliver_managed_enrollment_one(
    worker: Engine, *, settings: SMTPSettings | None, configured_origin: str,
    sender: Callable[..., None] = send_text,
) -> DeliveryState | None:
    """Deliver one address-verification request over the same restricted SMTP transport."""
    return _deliver_one(worker, settings, configured_origin, sender, purpose="verify")


def deliver_bootstrap_enrollment_one(
    worker: Engine, *, settings: SMTPSettings | None, configured_origin: str,
    sender: Callable[..., None] = send_text,
) -> DeliveryState | None:
    """Unwired protected enrollment worker; no new runtime grants."""
    return _deliver_one(worker, settings, configured_origin, sender, purpose="verify", protected=True)


def deliver_bootstrap_reset_one(
    worker: Engine, *, settings: SMTPSettings | None, configured_origin: str,
    sender: Callable[..., None] = send_text,
) -> DeliveryState | None:
    """Resolve one neutral intake and deliver only an eligible protected reset."""
    if settings is None:
        return None
    _validate_origin(configured_origin)
    with worker.begin() as conn:
        conn.execute(text("SELECT public.resolve_bootstrap_reset_intake()"))
    return _deliver_one(worker, settings, configured_origin, sender, purpose="reset", protected=True)


def _deliver_one(
    worker: Engine, settings: SMTPSettings | None, configured_origin: str, sender: Callable[..., None],
    *, purpose: Literal["verify", "reset"], protected: bool = False,
) -> DeliveryState | None:
    if settings is None:
        return None
    origin = _validate_origin(configured_origin)
    token = secrets.token_urlsafe(32)
    digest = _digest(token)
    if protected and purpose == "verify":
        claim = text("SELECT * FROM public.claim_bootstrap_enrollment_mail(:digest)")
        finish = text("SELECT public.finish_bootstrap_enrollment_mail(:job_id, :digest, :state)")
        subject = "Beacon recovery email verification"
        body = "Open this verification link within 15 minutes. You do not need to sign in."
    elif protected:
        claim = text("SELECT * FROM public.claim_bootstrap_reset_mail(:digest)")
        finish = text("SELECT public.finish_bootstrap_reset_mail(:job_id, :digest, :state)")
        subject = "Beacon password reset"
        body = "Open the following link within 15 minutes to reset your local password."
    elif purpose == "verify":
        claim = text("SELECT * FROM public.claim_local_enrollment_mail(:digest)")
        finish = text("SELECT public.finish_local_enrollment_mail(:job_id, :digest, :state)")
        subject = "Beacon recovery email verification"
        body = "Open this verification link within 15 minutes. You do not need to sign in."
    else:
        claim = text("SELECT * FROM public.claim_local_reset_mail(:digest)")
        finish = text("SELECT public.finish_local_reset_mail(:job_id, :digest, :state)")
        subject = "Beacon password reset"
        body = "Open the following link within 15 minutes to reset your local password."
    with worker.begin() as conn:
        job = conn.execute(claim, {"digest": digest}).one_or_none()
    if job is None:
        return None
    try:
        sender(
            settings, recipients=[job.recipient], subject=subject,
            body=(f"{body} If you did not request this, do not use the link.\n\n"
                  f"{origin}/#/local-recovery/{purpose}/{token}\n"),
        )
        state: DeliveryState = "ACCEPTED"
    except SMTPDeliveryError as exc:
        # A fresh user request is required for every subsequent attempt. This typed
        # worker never replays a security email, even after an explicit rejection.
        state = "UNCERTAIN" if exc.outcome == "uncertain" else "FAILED"
    except Exception:  # noqa: BLE001 - reply acceptance is unknowable after an unexpected failure
        state = "UNCERTAIN"
    with worker.begin() as conn:
        outcome = conn.scalar(finish, {"job_id": job.job_id, "digest": digest, "state": state})
    if outcome == "ACCEPTED":
        return "ACCEPTED"
    if outcome == "FAILED":
        return "FAILED"
    return "UNCERTAIN"


def deliver_account_security_notice_one(
    worker: Engine, *, settings: SMTPSettings | None,
    sender: Callable[..., None] = send_text,
) -> DeliveryState | None:
    """Claim once before SMTP. Never replay a notice after an ambiguous SMTP result."""
    if settings is None:
        return None
    with worker.begin() as conn:
        job = conn.execute(text("SELECT * FROM public.claim_account_security_notice()")).one_or_none()
    if job is None:
        return None
    subject, description = {
        "PASSWORD_CHANGED": (
            "Beacon password changed",
            "The password for your local Beacon account was changed.",
        ),
        "RECOVERY_EMAIL_CHANGED": (
            "Beacon recovery email changed",
            "The verified recovery email for your local Beacon account was changed.",
        ),
    }[job.kind]
    try:
        sender(
            settings, recipients=[job.recipient], subject=subject,
            body=f"{description}\n\nIf you did not make this change, contact your Beacon administrator.\n",
        )
    except SMTPDeliveryError as exc:
        return "UNCERTAIN" if exc.outcome == "uncertain" else "FAILED"
    except Exception:  # noqa: BLE001 - reply acceptance is unknowable after an unexpected failure
        return "UNCERTAIN"
    return "ACCEPTED"
