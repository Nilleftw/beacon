"""Bounded tenant-scoped PostgreSQL evaluation jobs and lease-based worker."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, and_, case, func, literal, or_, select, true, tuple_, update
from sqlalchemy.dialects.postgresql import insert

from fortiwatch.db import Advisory, Asset, EvaluationJob, Finding
from fortiwatch.findings import _assessment_fingerprint
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.msrc import evidence_context
from fortiwatch.product_scope import eligible_product, latest_for_advisory
from fortiwatch.software_identity import inventory_vendor, inventory_vendor_sql

INITIAL_ADVISORIES_PER_ASSET = 500
INITIAL_CSV_JOBS = 10_000
MAX_ATTEMPTS = 3
LEASE_SECONDS = 30
RECONCILIATION_PAGE_SIZE = 500
type ReconciliationCursor = tuple[UUID, str]


def enqueue_asset_evaluations(
    connection: Connection, tenant_id: UUID, asset_id: UUID, vendor: str,
    *, budget: int = INITIAL_ADVISORIES_PER_ASSET, reopen: bool = False,
) -> int:
    """Queue the initial jobs; reconciliation discovers any remaining advisory pairs."""
    limit = min(INITIAL_ADVISORIES_PER_ASSET, budget)
    if limit <= 0:
        return 0
    vendor = inventory_vendor(vendor)
    latest = latest_for_advisory()
    advisory_ids = connection.scalars(select(Advisory.vendor_advisory_id)
        .join(Asset, Advisory.vendor == inventory_vendor_sql(Asset.vendor))
        .where(
            Advisory.vendor == vendor, Asset.tenant_id == tenant_id, Asset.id == asset_id,
            latest.is_not(None), Asset.retired_at.is_(None),
            eligible_product(Advisory.vendor, Advisory.vendor_advisory_id, latest, Asset.product),
        ).order_by(Advisory.vendor_advisory_id).limit(limit)).all()
    if not advisory_ids:
        return 0
    statement = insert(EvaluationJob).values([
        {"tenant_id": tenant_id, "id": uuid4(), "asset_id": asset_id, "vendor": vendor,
         "vendor_advisory_id": advisory_id, "status": "PENDING", "attempts": 0}
        for advisory_id in advisory_ids
    ])
    if reopen:
        statement = statement.on_conflict_do_update(
            constraint="uq_evaluation_job_identity",
            set_={"status": "PENDING", "attempts": 0, "lease_until": None,
                  "next_attempt_at": datetime.now(UTC), "last_error_type": None},
            where=EvaluationJob.status.in_(("DONE", "FAILED")),
        )
    else:
        statement = statement.on_conflict_do_nothing(constraint="uq_evaluation_job_identity")
    return len(connection.scalars(statement.returning(EvaluationJob.id)).all())


def reconcile_tenant_page(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    cursor: ReconciliationCursor | None = None,
) -> tuple[int, ReconciliationCursor | None]:
    """Queue missing or revised evaluations in one authorized page."""
    latest = latest_for_advisory()
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        statement = select(
            Asset.id.label("asset_id"), Asset.vendor, Asset.product, Asset.version,
            Asset.platform, Asset.edition, Asset.model,
            Advisory.vendor_advisory_id, latest.label("revision_sha256"),
            Finding.latest_revision_sha256.label("evaluated_sha256"),
            Finding.latest_asset_fingerprint.label("evaluated_fingerprint"), Finding.reason,
        ).join(Advisory, Advisory.vendor == inventory_vendor_sql(Asset.vendor)).outerjoin(
            Finding,
            (Finding.tenant_id == Asset.tenant_id)
            & (Finding.asset_id == Asset.id)
            & (Finding.vendor == Advisory.vendor)
            & (Finding.vendor_advisory_id == Advisory.vendor_advisory_id),
        ).where(
            Asset.tenant_id == scope.tenant_id, Asset.retired_at.is_(None),
            eligible_product(Advisory.vendor, Advisory.vendor_advisory_id, latest, Asset.product),
        )
        if cursor is not None:
            asset_after, advisory_after = cursor
            after = tuple_(literal(asset_after), literal(advisory_after))
            statement = statement.where(tuple_(Asset.id, Advisory.vendor_advisory_id) > after)
        rows = connection.execute(statement.order_by(Asset.id, Advisory.vendor_advisory_id)
                                  .limit(RECONCILIATION_PAGE_SIZE + 1)).mappings().all()
        pending = []
        windows = evidence_context(connection, any(str(row["vendor"]).lower() == "microsoft" for row in rows),
                                   freshness=False)
        for row in rows[:RECONCILIATION_PAGE_SIZE]:
            if row["revision_sha256"] is None:
                continue
            if (
                row["revision_sha256"] == row["evaluated_sha256"]
                and _assessment_fingerprint(
                    dict(row),
                    row["vendor_advisory_id"],
                    row["revision_sha256"],
                    reason=row["reason"], windows=windows,
                )
                == row["evaluated_fingerprint"]
            ):
                continue
            pending.append(dict(
                tenant_id=scope.tenant_id, id=uuid4(), asset_id=row["asset_id"],
                vendor=inventory_vendor(row["vendor"]), vendor_advisory_id=row["vendor_advisory_id"],
                status="PENDING", attempts=0,
            ))
        queued = 0
        if pending:
            queued = len(connection.execute(insert(EvaluationJob).values(pending).on_conflict_do_update(
                constraint="uq_evaluation_job_identity",
                set_={"status": "PENDING", "attempts": 0, "lease_until": None,
                      "next_attempt_at": datetime.now(UTC), "last_error_type": None},
                where=EvaluationJob.status.in_(("DONE", "FAILED")),
            ).returning(EvaluationJob.id)).all())
        if len(rows) <= RECONCILIATION_PAGE_SIZE:
            return queued, None
        last = rows[RECONCILIATION_PAGE_SIZE - 1]
        return queued, (last["asset_id"], last["vendor_advisory_id"])


def reconcile_tenant(engine: Engine, principal: TrustedPrincipal, tenant_id: UUID) -> int:
    """Run a complete reconciliation pass with a separate transaction per page."""
    cursor = None
    total = 0
    while True:
        queued, cursor = reconcile_tenant_page(engine, principal, tenant_id, cursor)
        total += queued
        if cursor is None:
            return total


def process_one(engine: Engine, principal: TrustedPrincipal, tenant_id: UUID) -> dict[str, object] | None:
    """Claim one due job; evaluation and completion are retry-safe across crashes."""
    now = datetime.now(UTC)
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        connection.execute(update(EvaluationJob).where(
            EvaluationJob.tenant_id == scope.tenant_id,
            EvaluationJob.status == "RUNNING",
            EvaluationJob.attempts >= MAX_ATTEMPTS,
            EvaluationJob.lease_until <= now,
        ).values(status="FAILED", lease_until=None, last_error_type="LeaseExpired"))
        row = connection.execute(select(
            EvaluationJob.id, EvaluationJob.asset_id, EvaluationJob.vendor,
            EvaluationJob.vendor_advisory_id, EvaluationJob.attempts,
        ).where(
            EvaluationJob.tenant_id == scope.tenant_id,
            select(Asset.id).where(Asset.tenant_id == EvaluationJob.tenant_id,
                                   Asset.id == EvaluationJob.asset_id, Asset.retired_at.is_(None)).exists(),
            EvaluationJob.attempts < MAX_ATTEMPTS,
            or_(
                and_(EvaluationJob.status == "PENDING", EvaluationJob.next_attempt_at <= now),
                and_(EvaluationJob.status == "RUNNING", EvaluationJob.lease_until <= now),
            ),
        ).order_by(EvaluationJob.created_at, EvaluationJob.id)
            .with_for_update(skip_locked=True).limit(1)).mappings().one_or_none()
        if row is None:
            return None
        job = dict(row)
        attempt = int(job["attempts"]) + 1
        connection.execute(update(EvaluationJob).where(
            EvaluationJob.tenant_id == scope.tenant_id,
            EvaluationJob.id == job["id"],
        ).values(status="RUNNING", attempts=attempt,
                 lease_until=now + timedelta(seconds=LEASE_SECONDS), last_error_type=None))
    from fortiwatch.findings import evaluate_asset

    try:
        result = evaluate_asset(
            engine, principal, tenant_id, cast(UUID, job["asset_id"]),
            cast(str, job["vendor"]), cast(str, job["vendor_advisory_id"]), require_candidate=True,
        )
    except Exception as exc:  # noqa: BLE001 - worker boundary records type, not source/customer text
        with engine.begin() as connection:
            scope = authorize(connection, principal, tenant_id, write=True)
            connection.execute(update(EvaluationJob).where(
                EvaluationJob.tenant_id == scope.tenant_id,
                EvaluationJob.id == job["id"],
                EvaluationJob.status == "RUNNING", EvaluationJob.attempts == attempt,
            ).values(
                status="FAILED" if attempt >= MAX_ATTEMPTS else "PENDING",
                lease_until=None,
                next_attempt_at=datetime.now(UTC) + timedelta(seconds=2**attempt),
                last_error_type=type(exc).__name__[:120],
            ))
        return {"job_id": job["id"], "status": "FAILED" if attempt >= MAX_ATTEMPTS else "PENDING",
                "attempts": attempt, "error_type": type(exc).__name__}
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        completed = connection.execute(update(EvaluationJob).where(
            EvaluationJob.tenant_id == scope.tenant_id,
            EvaluationJob.id == job["id"],
            EvaluationJob.status == "RUNNING", EvaluationJob.attempts == attempt,
        ).values(status="DONE", lease_until=None).returning(EvaluationJob.id)).scalar_one_or_none()
        if completed is None:
            raise RuntimeError("evaluation job lease changed before completion")
    return {"job_id": job["id"], "status": "DONE", "attempts": attempt,
            **({"match_state": result["match_state"]} if not result.get("skipped_scope")
               else {"skipped_scope": True})}

def _queue_job_rows(
    connection: Connection, tenant_id: UUID, now: datetime, history: bool,
) -> list[dict[str, object]]:
    expired = EvaluationJob.lease_until <= now
    state = case(
        (and_(EvaluationJob.status == "RUNNING", expired), "PENDING"),
        else_=EvaluationJob.status,
    )
    filters = EvaluationJob.status.in_(("DONE", "FAILED")) if history else or_(
        EvaluationJob.status == "PENDING",
        and_(EvaluationJob.status == "RUNNING", or_(
            EvaluationJob.lease_until > now,
            and_(expired, EvaluationJob.attempts < MAX_ATTEMPTS),
        )),
    )
    order = ((EvaluationJob.created_at.desc(), EvaluationJob.id.desc()) if history
             else (EvaluationJob.created_at, EvaluationJob.id))
    ranked = select(
        EvaluationJob.id, Asset.hostname, EvaluationJob.vendor,
        EvaluationJob.vendor_advisory_id, state.label("status"),
        EvaluationJob.created_at, EvaluationJob.attempts,
        case((EvaluationJob.status == "PENDING", EvaluationJob.next_attempt_at),
             else_=None).label("next_attempt_at"),
        func.count().over(partition_by=state).label("total"),
        func.row_number().over(
            partition_by=state, order_by=order,
        ).label("position"),
    ).select_from(EvaluationJob).join(Asset, and_(
        Asset.tenant_id == EvaluationJob.tenant_id, Asset.id == EvaluationJob.asset_id,
    )).where(
        EvaluationJob.tenant_id == tenant_id,
        filters,
        true() if history else Asset.retired_at.is_(None),
    ).subquery()
    return [dict(row) for row in connection.execute(
        select(ranked).where(ranked.c.position <= 25)
    ).mappings()]


def evaluation_queue(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID | None = None,
    *, history: bool = False,
) -> dict[str, object]:
    """Read jobs across granted customers, preserving one scope per SQL query."""
    from fortiwatch.db import Tenant
    from fortiwatch.msp_overview import msp_workspaces

    now = datetime.now(UTC)
    workspace_ids: list[tuple[UUID, str]] = []
    if tenant_id is None:
        offset = 0
        while True:
            result = msp_workspaces(engine, principal, 100, offset)
            entries = cast(list[dict[str, object]], result["items"])
            workspace_ids.extend((cast(UUID, item["id"]), cast(str, item["name"])) for item in entries)
            if not result["has_more"]:
                break
            offset += len(entries)

    totals = {"FAILED": 0, "DONE": 0} if history else {"RUNNING": 0, "PENDING": 0}
    samples: dict[str, list[dict[str, object]]] = {status: [] for status in totals}
    with engine.begin() as connection:
        if tenant_id is not None:
            authorize(connection, principal, tenant_id)
            name = connection.scalar(select(Tenant.name).where(Tenant.id == tenant_id))
            if name is None:
                raise PermissionError("customer scope not available")
            workspace_ids = [(tenant_id, name)]
        for workspace_id, customer in workspace_ids:
            authorize(connection, principal, workspace_id)
            counted: set[str] = set()
            for row in _queue_job_rows(connection, workspace_id, now, history):
                status = cast(str, row["status"])
                total = cast(int, row.pop("total"))
                if status not in counted:
                    totals[status] += total
                    counted.add(status)
                row.pop("position")
                row["customer"] = customer
                row["workspace_id"] = workspace_id
                samples[status].append(row)
            for status, rows in samples.items():
                samples[status] = sorted(rows, key=lambda row: (
                    cast(datetime, row["created_at"]), str(row["id"]), str(row["workspace_id"]),
                ), reverse=history)[:25]
    return {"items": [row for rows in samples.values() for row in rows],
            "totals": totals, "checked_at": now}
