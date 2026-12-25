"""Lease-based outbox delivery boundary; no external transport is configured."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import Engine, and_, or_, select, tuple_, update

from fortiwatch.db import Asset, NotificationOutbox
from fortiwatch.inventory import TrustedPrincipal, authorize

MAX_ATTEMPTS = 3
LEASE_SECONDS = 30


@dataclass(frozen=True)
class NotificationEnvelope:
    event_id: UUID
    tenant_id: UUID
    asset_id: UUID
    vendor: str
    advisory_id: str
    event_type: str
    revision_sha256: str


def process_notification_one(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    deliver: Callable[[NotificationEnvelope], None],
) -> dict[str, object] | None:
    """Claim one due event and invoke an injected, idempotency-aware sender."""
    now = datetime.now(UTC)
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        expired_ids = connection.scalars(select(NotificationOutbox.id).where(
            NotificationOutbox.tenant_id == scope.tenant_id,
            NotificationOutbox.status == "RUNNING",
            NotificationOutbox.attempts >= MAX_ATTEMPTS,
            NotificationOutbox.lease_until <= now,
        ).order_by(NotificationOutbox.id).with_for_update(skip_locked=True).limit(100)).all()
        if expired_ids:
            from fortiwatch.audit import record_audit

            connection.execute(update(NotificationOutbox).where(
                NotificationOutbox.tenant_id == scope.tenant_id,
                NotificationOutbox.id.in_(expired_ids),
            ).values(status="FAILED", lease_until=None, last_error_type="LeaseExpired"))
            for expired_id in expired_ids:
                record_audit(connection, scope.tenant_id, principal.id,
                             "NOTIFICATION_FAILED", expired_id)
        row = connection.execute(select(
            NotificationOutbox.id, NotificationOutbox.asset_id, NotificationOutbox.vendor,
            NotificationOutbox.vendor_advisory_id, NotificationOutbox.event_type,
            NotificationOutbox.revision_sha256, NotificationOutbox.attempts,
        ).join(Asset, (Asset.tenant_id == NotificationOutbox.tenant_id)
               & (Asset.id == NotificationOutbox.asset_id)).where(Asset.retired_at.is_(None),
            NotificationOutbox.tenant_id == scope.tenant_id,
            NotificationOutbox.attempts < MAX_ATTEMPTS,
            or_(
                and_(NotificationOutbox.status == "PENDING",
                     NotificationOutbox.next_attempt_at <= now),
                and_(NotificationOutbox.status == "RUNNING",
                     NotificationOutbox.lease_until <= now),
            ),
        ).order_by(NotificationOutbox.created_at, NotificationOutbox.id)
            .with_for_update(skip_locked=True).limit(1)).mappings().one_or_none()
        if row is None:
            return None
        event = NotificationEnvelope(
            row.id, scope.tenant_id, row.asset_id, row.vendor,
            row.vendor_advisory_id, row.event_type, row.revision_sha256,
        )
        attempt = int(row.attempts) + 1
        connection.execute(update(NotificationOutbox).where(
            NotificationOutbox.tenant_id == scope.tenant_id,
            NotificationOutbox.id == event.event_id,
        ).values(status="RUNNING", attempts=attempt,
                 lease_until=now + timedelta(seconds=LEASE_SECONDS), last_error_type=None))
    try:
        deliver(event)
    except Exception as exc:  # noqa: BLE001 - delivery boundary records type only
        with engine.begin() as connection:
            scope = authorize(connection, principal, tenant_id, write=True)
            updated = connection.execute(update(NotificationOutbox).where(
                NotificationOutbox.tenant_id == scope.tenant_id,
                NotificationOutbox.id == event.event_id,
                NotificationOutbox.status == "RUNNING", NotificationOutbox.attempts == attempt,
            ).values(
                status="FAILED" if attempt >= MAX_ATTEMPTS else "PENDING",
                lease_until=None,
                next_attempt_at=datetime.now(UTC) + timedelta(seconds=2**attempt),
                last_error_type=type(exc).__name__[:120],
            ).returning(NotificationOutbox.id)).scalar_one_or_none()
            if updated is None:
                return None
            if attempt >= MAX_ATTEMPTS:
                from fortiwatch.audit import record_audit

                record_audit(connection, scope.tenant_id, principal.id,
                             "NOTIFICATION_FAILED", event.event_id)
        return {"event_id": event.event_id,
                "status": "FAILED" if attempt >= MAX_ATTEMPTS else "PENDING",
                "attempts": attempt, "error_type": type(exc).__name__}
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        completed = connection.execute(update(NotificationOutbox).where(
            NotificationOutbox.tenant_id == scope.tenant_id,
            NotificationOutbox.id == event.event_id,
            NotificationOutbox.status == "RUNNING", NotificationOutbox.attempts == attempt,
        ).values(status="DELIVERED", lease_until=None)
            .returning(NotificationOutbox.id)).scalar_one_or_none()
        if completed is None:
            return None
        from fortiwatch.audit import record_audit

        record_audit(connection, scope.tenant_id, principal.id,
                     "NOTIFICATION_DELIVERED", event.event_id)
    return {"event_id": event.event_id, "status": "DELIVERED", "attempts": attempt}


def list_notifications(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    limit: int = 100, offset: int = 0, *,
    search: str | None = None, status: str | None = None,
    before: tuple[datetime, UUID] | None = None, lookahead: bool = False,
    statuses: tuple[str, ...] = (),
) -> list[dict[str, object]]:
    if not 1 <= limit <= 100 or not 0 <= offset <= 10_000:
        raise ValueError("invalid pagination")
    allowed = {"PENDING", "RUNNING", "DELIVERED", "FAILED"}
    if (search is not None and len(search) > 253
        or status is not None and status not in allowed
        or len(statuses) > 4 or any(value not in allowed for value in statuses)):
        raise ValueError("invalid notification filters")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        if scope.role == "viewer" and "settings_read" not in (principal.feature_permissions or ()):
            raise PermissionError("notification status requires analyst or delegated Settings grant")
        query = select(
            NotificationOutbox.id, NotificationOutbox.asset_id,
            Asset.hostname.label("asset_hostname"),
            NotificationOutbox.vendor, NotificationOutbox.vendor_advisory_id,
            NotificationOutbox.event_type, NotificationOutbox.revision_sha256,
            NotificationOutbox.status, NotificationOutbox.attempts,
            NotificationOutbox.last_error_type, NotificationOutbox.created_at,
        ).select_from(NotificationOutbox).join(Asset, and_(
            Asset.tenant_id == NotificationOutbox.tenant_id,
            Asset.id == NotificationOutbox.asset_id,
        )).where(NotificationOutbox.tenant_id == scope.tenant_id)
        if status is not None:
            query = query.where(NotificationOutbox.status == status)
        if statuses:
            query = query.where(NotificationOutbox.status.in_(statuses))
        if search and search.strip():
            needle = search.strip()
            query = query.where(or_(
                Asset.hostname.icontains(needle, autoescape=True),
                NotificationOutbox.vendor_advisory_id.icontains(needle, autoescape=True),
            ))
        if before is not None:
            query = query.where(tuple_(NotificationOutbox.created_at, NotificationOutbox.id) < before)
        rows = connection.execute(query
            .order_by(NotificationOutbox.created_at.desc(), NotificationOutbox.id.desc())
            .limit(limit + int(lookahead)).offset(offset)).mappings()
        return [dict(row) for row in rows]
