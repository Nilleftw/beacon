"""Private PostgreSQL SMTP queue boundary, currently for host-operated synthetic tests only."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import Connection, DateTime, Engine, Integer, String, func, select, update
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Mapped, mapped_column

from fortiwatch.db import Base
from fortiwatch.mail_templates import external_alert_html
from fortiwatch.smtp_delivery import SMTPDeliveryError, SMTPSettings, send_text, valid_mailbox

MAX_ATTEMPTS = 3
LEASE = timedelta(seconds=60)
RETRY_DELAY = (timedelta(seconds=30), timedelta(minutes=2))
_STATES = ("PENDING", "RUNNING", "ACCEPTED", "FAILED", "UNCERTAIN")


class SMTPTestOutbox(Base):
    __tablename__ = "smtp_test_outbox"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    recipient: Mapped[str | None] = mapped_column(String(254))
    status: Mapped[str] = mapped_column(String(12))
    kind: Mapped[str] = mapped_column(String(12), server_default="smtp")
    attempts: Mapped[int] = mapped_column(Integer)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


@dataclass(frozen=True)
class TestClaim:
    event_id: UUID
    attempt: int
    address: str = field(repr=False)
    kind: str = "smtp"


@dataclass(frozen=True)
class TestStatus:
    state: str
    attempts: int


def enqueue_test(engine: Engine, key: UUID, recipient: str) -> bool:
    """Trusted enqueue; the caller must authorize the console operator and recipient."""
    if not valid_mailbox(recipient):
        raise SMTPDeliveryError("SMTP_INVALID_MESSAGE")
    with engine.begin() as conn:
        return conn.scalar(insert(SMTPTestOutbox).values(
            id=key, recipient=recipient, status="PENDING", attempts=0,
            next_attempt_at=func.clock_timestamp(),
        ).on_conflict_do_nothing(index_elements=[SMTPTestOutbox.id]).returning(SMTPTestOutbox.id)) is not None


def _claim(conn: Connection, now: datetime) -> TestClaim | None:
    table = SMTPTestOutbox
    expired = select(table.id).where(table.status == "RUNNING", table.lease_until <= now).order_by(
        table.lease_until, table.id,
    ).limit(100).with_for_update(skip_locked=True)
    conn.execute(update(table).where(table.id.in_(expired)).values(
        status="UNCERTAIN", recipient=None, lease_until=None,
    ))
    row = conn.execute(select(table.id, table.recipient, table.attempts, table.kind).where(
        table.status == "PENDING", table.next_attempt_at <= now, table.attempts < MAX_ATTEMPTS,
    ).order_by(table.next_attempt_at, table.id).limit(1).with_for_update(skip_locked=True)).one_or_none()
    if row is None:
        return None
    if row.recipient is None:
        raise RuntimeError("SMTP_QUEUE_INVALID_STATE")
    attempt = row.attempts + 1
    conn.execute(update(table).where(table.id == row.id).values(
        status="RUNNING", attempts=attempt, lease_until=now + LEASE,
    ))
    return TestClaim(row.id, attempt, row.recipient, row.kind)


def _finish(conn: Connection, claim: TestClaim, state: str, now: datetime) -> TestStatus:
    table = SMTPTestOutbox
    values: dict[str, object] = {"status": state, "lease_until": None}
    if state == "PENDING":
        values["next_attempt_at"] = now + RETRY_DELAY[claim.attempt - 1]
    else:
        values["recipient"] = None
    if conn.scalar(update(table).where(
        table.id == claim.event_id, table.attempts == claim.attempt, table.status == "RUNNING",
        table.lease_until > now,
    ).values(**values).returning(table.id)) is not None:
        return TestStatus(state, claim.attempt)
    # The worker may have died or exceeded the lease. Never enqueue the event again.
    conn.execute(update(table).where(
        table.id == claim.event_id, table.attempts == claim.attempt, table.status == "RUNNING",
    ).values(status="UNCERTAIN", recipient=None, lease_until=None))
    return TestStatus("UNCERTAIN", claim.attempt)


def _db_clock(conn: Connection) -> datetime:
    now = conn.execute(select(func.clock_timestamp(type_=DateTime(timezone=True)))).scalar_one()
    if not isinstance(now, datetime):
        raise RuntimeError("SMTP_QUEUE_CLOCK_UNAVAILABLE")
    return now


def process_test_one(
    engine: Engine, settings: SMTPSettings | None, *,
    sender: Callable[..., None] = send_text,
    clock: Callable[[Connection], datetime] = _db_clock,
) -> TestStatus | None:
    """A trusted caller must impose a hard deadline shorter than LEASE."""
    if settings is None:
        return None
    with engine.begin() as conn:
        claim = _claim(conn, clock(conn))
    if claim is None:
        return None
    try:
        if claim.kind == "notification":
            title = "Test: New vulnerabilities matched to your devices"
            cve = "CVE-2099-0000"
            product = "Example Firewall 99.0.1 (2 new matches)"
            advisory = "Synthetic authentication bypass"
            description = "An unauthorized user could bypass sign-in protections in this fictional product."
            paragraphs = [
                "Synthetic test notification only. No actual vulnerability or customer data. "
                "No action is required.",
                "Example customer",
                f"{cve}: 2 new matches (Critical 9.8)",
                advisory,
                description,
                f"Affected product / version: {product}",
                "Recommended action (example): Review the affected software and install a compatible, "
                "supported fix.",
                "This test did not create a subscription.",
            ]
            sender(
                settings, recipients=[claim.address], subject=f"Beacon: {title}",
                body="\n\n".join(paragraphs),
                html_body=external_alert_html(
                    "Example customer",
                    [(cve, 2, "Critical", 9.8, False, [(advisory, description, [product])])],
                    None, synthetic=True,
                ),
                message_id=claim.event_id,
            )
        else:
            sender(
                settings, recipients=[claim.address], subject="Beacon SMTP test",
                body="Beacon sent this email to test your SMTP settings.",
                message_id=claim.event_id,
            )
        state = "ACCEPTED"
    except SMTPDeliveryError as exc:
        if exc.outcome == "temporary":
            state = "PENDING" if claim.attempt < MAX_ATTEMPTS else "FAILED"
        elif exc.outcome == "permanent":
            state = "FAILED"
        else:
            state = "UNCERTAIN"
    except Exception:  # noqa: BLE001 - any unexpected send failure is ambiguous
        state = "UNCERTAIN"
    with engine.begin() as conn:
        return _finish(conn, claim, state, clock(conn))


def queue_counts(engine: Engine) -> dict[str, int]:
    """Trusted status reader. Never returns IDs, addresses, message bodies or relay errors."""
    with engine.connect() as conn:
        rows = conn.execute(select(
            SMTPTestOutbox.status, func.count(),
        ).group_by(SMTPTestOutbox.status)).all()
    counts: dict[str, int] = {state: count for state, count in rows}
    return {state.lower(): counts.get(state, 0) for state in _STATES}
