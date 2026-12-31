"""Private managed-local recovery boundary. No HTTP routes or outbound mail."""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import Connection, DateTime, ForeignKey, String, delete, func, select, text, update
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Mapped, mapped_column

from beacon.audit import record_audit
from beacon.db import AuthSession, Base, ManagedLocalAccount
from beacon.inventory import TrustedPrincipal, authorize
from beacon.local_auth import hash_password, verify_password
from beacon.login_protection import verify_enrollment_password
from beacon.password_policy import PasswordPolicyError, validate_new_password
from beacon.smtp_delivery import valid_mailbox

LOCAL = UUID(int=0)
TOKEN_LIFE = timedelta(minutes=15)
Account = ManagedLocalAccount


class RecoveryPasswordReuse(ValueError):
    """Only raised after a live, account-bound reset proof has been established."""


class LocalRecoveryAddress(Base):
    __tablename__ = "local_recovery_addresses"

    principal_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("managed_local_accounts.principal_id", ondelete="CASCADE"),
        primary_key=True,
    )
    verified_email: Mapped[str | None] = mapped_column(String(254))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LocalRecoveryChallenge(Base):
    __tablename__ = "local_recovery_challenges"

    principal_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("managed_local_accounts.principal_id", ondelete="CASCADE"),
        primary_key=True,
    )
    purpose: Mapped[str] = mapped_column(String(6), primary_key=True)
    email: Mapped[str] = mapped_column(String(254))
    digest: Mapped[str] = mapped_column(String(64), unique=True)
    credential_stamp: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


@dataclass(frozen=True)
class RecoveryDelivery:
    """Private, redacted, in-memory envelope; never serialize it or log its fields."""

    address: str = field(repr=False)
    link: str = field(repr=False)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _now(conn: Connection) -> datetime:
    result = conn.scalar(select(func.clock_timestamp(type_=DateTime(timezone=True))))
    if not isinstance(result, datetime):
        raise RuntimeError("RECOVERY_CLOCK_UNAVAILABLE")
    return result


def _token_digest(token: str) -> str | None:
    return _digest(token) if re.fullmatch(r"[a-zA-Z0-9_-]{43}", token) else None


def _validate_origin(origin: str) -> str:
    parsed = urlsplit(origin)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment or parsed.port == 0
            or not re.fullmatch(r"[a-zA-Z0-9.\[\]:-]+", parsed.netloc)):
        raise ValueError("Recovery requires a configured HTTPS origin")
    authority = parsed.netloc.lower()
    if parsed.port == 443:
        authority = authority.rsplit(":", 1)[0]
    return "https://" + authority


def _issue(
    conn: Connection, principal: UUID, stamp: str, purpose: str, email: str, origin: str,
) -> RecoveryDelivery:
    origin = _validate_origin(origin)
    token = secrets.token_urlsafe(32)
    values = {"email": email, "digest": _digest(token),
              "credential_stamp": stamp, "expires_at": _now(conn) + TOKEN_LIFE}
    challenge = LocalRecoveryChallenge
    conn.execute(insert(challenge).values(
        principal_id=principal, purpose=purpose, **values,
    ).on_conflict_do_update(index_elements=[challenge.principal_id, challenge.purpose], set_=values))
    # Fragment contents are not sent in HTTP requests or referrer paths.
    return RecoveryDelivery(email, f"{origin}/#/local-recovery/{purpose}/{token}")


def start_enrollment(
    conn: Connection, *, principal: UUID, current_password: str, email: str, configured_origin: str,
) -> RecoveryDelivery | None:
    """Caller must already have an authenticated managed local session and CSRF proof."""
    if not valid_mailbox(email):
        return None
    local, domain = email.rsplit("@", 1)
    email = f"{local}@{domain.lower()}"
    account = conn.execute(select(Account.password_hash, Account.username).where(
        Account.principal_id == principal, Account.blocked_at.is_(None), Account.temporary_until.is_(None),
    ).with_for_update()).one_or_none()
    if account is None or not verify_enrollment_password(
            conn, account.username, current_password, account.password_hash,
        ):
        return None
    stamp = _digest(account.password_hash)
    if _active_challenge(conn, principal, "verify", stamp):
        return None
    return _issue(conn, principal, stamp, "verify", email, configured_origin)


def _active_challenge(conn: Connection, principal: UUID, purpose: str, stamp: str) -> bool:
    pending = LocalRecoveryChallenge
    return conn.scalar(select(pending.principal_id).where(
        pending.principal_id == principal, pending.purpose == purpose, pending.credential_stamp == stamp,
        pending.expires_at > _now(conn),
    )) is not None


def _consume(
    conn: Connection, token: str, *, purpose: str, principal: UUID | None, new_password: str | None = None,
    explain_reuse: bool = False, tenant: UUID | None = None,
    password_context: tuple[str, ...] = (),
) -> UUID | None:
    """Account-before-challenge lock order, also used by issuance; no bypass of account state."""
    digest = _token_digest(token)
    if digest is None:
        return None
    challenge = LocalRecoveryChallenge
    candidate = conn.scalar(select(challenge.principal_id).where(
        challenge.digest == digest, challenge.purpose == purpose,
    ))
    if candidate is None or (principal is not None and candidate != principal):
        return None
    account = conn.execute(select(Account.password_hash, Account.username).where(
        Account.principal_id == candidate, Account.blocked_at.is_(None), Account.temporary_until.is_(None),
    ).with_for_update()).one_or_none()
    if account is None:
        return None
    conditions = (
        challenge.principal_id == candidate, challenge.digest == digest, challenge.purpose == purpose,
        challenge.expires_at > func.clock_timestamp(),
        challenge.credential_stamp == _digest(account.password_hash),
    )
    if new_password is not None:
        # Never disclose that a candidate password matches an account until the reset proof is live.
        if conn.scalar(select(challenge.email).where(*conditions, select(
            LocalRecoveryAddress.principal_id,
        ).where(LocalRecoveryAddress.principal_id == candidate,
                LocalRecoveryAddress.verified_email == challenge.email,
                LocalRecoveryAddress.verified_at.is_not(None)).exists())) is None:
            return None
        if tenant is not None:
            authorize(conn, TrustedPrincipal(candidate), tenant)
        if verify_password(new_password, account.password_hash):
            if explain_reuse:
                raise RecoveryPasswordReuse
            return None
        try:
            validate_new_password(new_password, username=account.username, context=password_context)
        except PasswordPolicyError:
            if explain_reuse:
                raise
            return None
    email = conn.scalar(delete(challenge).where(*conditions).returning(challenge.email))
    if email is None:
        return None
    if purpose == "verify":
        addresses = LocalRecoveryAddress
        conn.execute(insert(addresses).values(
            principal_id=candidate, verified_email=email, verified_at=_now(conn),
        ).on_conflict_do_update(index_elements=[addresses.principal_id],
                                set_={"verified_email": email, "verified_at": _now(conn)}))
        conn.execute(delete(challenge).where(
            challenge.principal_id == candidate, challenge.purpose == "reset",
        ))
    return candidate


def verify_enrollment(conn: Connection, *, principal: UUID, token: str, tenant: UUID) -> bool:
    """Caller must bind the mailed proof to the authorized account and workspace."""
    consumed = _consume(conn, token, purpose="verify", principal=principal)
    if consumed is None:
        return False
    conn.execute(update(Account).where(Account.principal_id == principal).values(recovery_email_hint=None))
    record_audit(conn, tenant, principal, "ACCOUNT_RECOVERY_EMAIL_VERIFIED", principal)
    return True


def request_reset(
    conn: Connection, *, username: str, configured_origin: str,
) -> RecoveryDelivery | None:
    """Private worker result only; an HTTP caller must always return one generic response."""
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,80}", username):
        return None
    account = conn.execute(select(Account.principal_id, Account.password_hash).where(
        Account.username == username.lower(), Account.blocked_at.is_(None), Account.temporary_until.is_(None),
    ).with_for_update()).one_or_none()
    if account is None:
        return None
    email = conn.scalar(select(LocalRecoveryAddress.verified_email).where(
        LocalRecoveryAddress.principal_id == account.principal_id,
        LocalRecoveryAddress.verified_at.is_not(None),
    ))
    stamp = _digest(account.password_hash)
    if email is None or _active_challenge(conn, account.principal_id, "reset", stamp):
        return None
    return _issue(conn, account.principal_id, stamp, "reset", email, configured_origin)


def redeem_reset(
    conn: Connection, *, token: str, new_password: str, tenant: UUID, check_tenant_grant: bool = False,
    explain_reuse: bool = False, password_context: tuple[str, ...] = (),
) -> bool:
    """Redeem, rotate and revoke in the caller's single transaction; never sign in."""
    if not 16 <= len(new_password) <= 1024:
        return False
    candidate = _consume(conn, token, purpose="reset", principal=None, new_password=new_password,
                         explain_reuse=explain_reuse, tenant=tenant if check_tenant_grant else None,
                         password_context=password_context)
    if candidate is None:
        return False
    if check_tenant_grant:
        authorize(conn, TrustedPrincipal(candidate), tenant)
    conn.execute(update(Account).where(Account.principal_id == candidate)
                 .values(password_hash=hash_password(new_password)))
    conn.execute(delete(LocalRecoveryChallenge).where(LocalRecoveryChallenge.principal_id == candidate))
    conn.execute(delete(AuthSession).where(
        AuthSession.principal_id == candidate, AuthSession.entra_tenant_id == LOCAL,
    ))
    conn.execute(text("UPDATE local_login_attempts SET failures = 0, locked_until = NULL "
                      "WHERE username = (SELECT username FROM managed_local_accounts "
                      "WHERE principal_id = :principal)"), {"principal": candidate})
    record_audit(conn, tenant, candidate, "ACCOUNT_PASSWORD_RECOVERED", candidate)
    return True
