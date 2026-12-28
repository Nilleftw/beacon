"""Health information for independent advisory sources."""

from datetime import datetime
from typing import cast
from uuid import uuid4

from sqlalchemy import Connection, Engine, func, insert, select

from beacon.db import IngestionRun

FORTINET_HISTORY = "FORTINET_HISTORY"


def record_fortinet_history(engine: Engine, report: dict[str, object], limit: int) -> None:
    """Publish cumulative coverage without rewriting or duplicating the last sample."""
    outcomes = cast(dict[str, int], report["outcomes"])
    discovered = cast(int, report["discovered_ids"])
    pending = outcomes.get("PENDING", 0) if report["catalog_discovered"] else None
    confirmed = outcomes.get("IMPORTED", 0) + outcomes.get("ALREADY_PRESENT", 0)
    errors = len(cast(list[object], report["failures"])) + int(bool(report["catalog_error"]))
    checked = discovered - (pending or 0) if pending is not None else 0
    outside = outcomes.get("OUTSIDE_HISTORY_WINDOW", 0)
    excluded = outcomes.get("PRODUCT_EXCLUDED", 0)
    gaps = checked - confirmed - outcomes.get("FAILED", 0) - outside - excluded
    finished = bool(report["complete"])
    status = ("COMPLETE" if finished and not (gaps or errors) else
              "PARTIAL" if errors or finished else "PENDING")
    if errors and not checked:
        status = "FAILED"
    details = {
        "catalog_total": report["catalog_total"],
        "discovered_ids": discovered,
        "pending": pending,
        "products": report["products"],
        "checked": checked,
        "confirmed": confirmed,
        "gaps": gaps,
        **({"product_excluded": excluded, "product_generation": report.get("product_generation", 0)}
           if "product_generation" in report else {}),
        "failed": errors,
        "finished": finished,
        **({"history_cutoff": report["history_cutoff"], "outside_history_window": outside}
           if "history_cutoff" in report else {}),
    }
    with engine.begin() as connection:
        previous = connection.execute(select(IngestionRun.status, IngestionRun.coverage_details).where(
            IngestionRun.source == FORTINET_HISTORY,
        ).order_by(IngestionRun.completed_at.desc(), IngestionRun.id.desc()).limit(1)).one_or_none()
        if previous is not None and previous.status == status and previous.coverage_details == details:
            return
        connection.execute(insert(IngestionRun).values(
            id=uuid4(), source=FORTINET_HISTORY, status=status, discovered=discovered,
            attempted=checked, imported=outcomes.get("IMPORTED", 0), failure_count=errors,
            pending_count=pending, limit_requested=limit, coverage_details=details,
        ))


def fortinet_history_coverage(connection: Connection) -> dict[str, object] | None:
    query = select(IngestionRun.status, IngestionRun.coverage_details, IngestionRun.completed_at).where(
        IngestionRun.source == FORTINET_HISTORY,
    ).order_by(IngestionRun.completed_at.desc(), IngestionRun.id.desc()).limit(1)
    latest = connection.execute(query).one_or_none()
    if latest is None or latest.coverage_details is None:
        return None
    finished = connection.execute(query.where(
        IngestionRun.coverage_details["finished"].as_boolean().is_(True),
    )).one_or_none()
    return {
        "latest": {**latest.coverage_details, "status": latest.status, "recorded_at": latest.completed_at},
        "last_finished": None if finished is None else {
            **finished.coverage_details, "status": finished.status, "recorded_at": finished.completed_at,
        },
    }


def latest_source_run(connection: Connection, source: str, *,
                      vendor: str | None = None) -> dict[str, object] | None:
    query_source = "MSRC" if source == "MSRC_INDEX" else source
    statement = select(
        IngestionRun.status, IngestionRun.discovered, IngestionRun.attempted,
        IngestionRun.imported, IngestionRun.failure_count, IngestionRun.limit_requested,
        IngestionRun.pending_count, IngestionRun.completed_at,
        IngestionRun.coverage_details["history_cutoff_year"].as_integer().label("history_cutoff_year"),
        IngestionRun.coverage_details["product_generation"].as_integer().label("product_generation"),
        IngestionRun.coverage_details["product_excluded"].as_integer().label("product_excluded"),
        IngestionRun.coverage_details["shared_parse_failures"].as_integer().label("shared_parse_failures"),
        IngestionRun.coverage_details["missing_records"].as_integer().label("missing_records"),
    ).where(IngestionRun.source == query_source)
    if source in {"MSRC", "MSRC_INDEX"}:
        statement = statement.where((IngestionRun.coverage_details["month"].as_string() == "INDEX")
                                    == (source == "MSRC_INDEX"))
    if vendor is not None:
        statement = statement.where(IngestionRun.coverage_details["vendor"].as_string() == vendor)
    if source == "CISCO_IOS_XE":
        # The operator-facing feed status reports incremental runs, not backfill.
        statement = statement.where(IngestionRun.coverage_details["coverage"].as_string().is_(None))
    row = connection.execute(statement.order_by(IngestionRun.completed_at.desc(), IngestionRun.id.desc())
        .limit(1)).mappings().one_or_none()
    if row is None:
        return None
    optional = {"history_cutoff_year", "product_generation", "product_excluded",
                "shared_parse_failures", "missing_records"}
    return {key: value for key, value in row.items() if key not in optional or value is not None}


def last_complete_fortinet_sync(connection: Connection) -> datetime | None:
    return connection.scalar(select(IngestionRun.completed_at)
        .where(IngestionRun.source == "FORTINET_CURRENT_RSS",
               IngestionRun.status == "COMPLETE",
               IngestionRun.discovered > 0,
               IngestionRun.imported + func.coalesce(
                   IngestionRun.coverage_details["product_excluded"].as_integer(), 0
               ) == IngestionRun.attempted,
               IngestionRun.attempted == IngestionRun.discovered,
               IngestionRun.failure_count == 0)
        .order_by(IngestionRun.completed_at.desc(), IngestionRun.id.desc())
        .limit(1))


def last_complete_cisco_sync(connection: Connection) -> datetime | None:
    return connection.scalar(select(IngestionRun.completed_at)
        .where(IngestionRun.source == "CISCO_IOS_XE",
               IngestionRun.coverage_details["coverage"].as_string().is_(None),
               IngestionRun.status == "COMPLETE",
               IngestionRun.discovered > 0,
               IngestionRun.pending_count == 0,
               IngestionRun.failure_count == 0)
        .order_by(IngestionRun.completed_at.desc(), IngestionRun.id.desc())
        .limit(1))
