"""Health information for independent advisory sources."""

import re
from datetime import datetime
from typing import cast
from uuid import uuid4

from sqlalchemy import ColumnElement, Connection, Engine, case, func, insert, select

from beacon.db import IngestionRun

FORTINET_HISTORY = "FORTINET_HISTORY"

# Record only public source identifiers and fixed categories, never exception
# messages, arbitrary filenames, URLs, credentials, or request details.
_DIAGNOSTIC_LIMIT = 10
_ERROR_CATEGORIES = {
    "CiscoChecksumMismatchError": "CHECKSUM_MISMATCH",
    "CiscoSourceSizeError": "SOURCE_LIMIT",
    "URLError": "NETWORK_REQUEST",
    "TimeoutError": "NETWORK_REQUEST",
    "ConnectionError": "NETWORK_REQUEST",
    "ConnectionResetError": "NETWORK_REQUEST",
    "HTTPError": "HTTP_RESPONSE",
    "HTTPStatusError": "HTTP_RESPONSE",
    "JSONDecodeError": "INVALID_DOCUMENT",
    "UnicodeDecodeError": "INVALID_DOCUMENT",
}
_DIAGNOSTIC_CATEGORIES = frozenset(_ERROR_CATEGORIES.values()) | {"UNKNOWN"}


def source_error_category(error_type: object) -> str:
    return _ERROR_CATEGORIES.get(error_type, "UNKNOWN") if isinstance(error_type, str) else "UNKNOWN"


def _public_id(source: str, value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 160 or ".." in value:
        return None
    if source == "CISCO_IOS_XE":
        if re.fullmatch(r"20[0-9]{2}/cisco-[a-z0-9._-]+\.json", value):
            value = value.split("/", 1)[1][:-5]
        if re.fullmatch(r"cisco-[a-z0-9._-]+", value):
            return value
    elif source == FORTINET_HISTORY and re.fullmatch(r"FG-IR-[0-9]{2}-[0-9]{3,4}", value):
        return value
    return None


def source_failure_details(source: str, failures: object) -> list[dict[str, str]]:
    """Convert existing worker observations to a bounded public diagnostic."""
    if not isinstance(failures, list):
        return []
    result = []
    for failure in failures[:_DIAGNOSTIC_LIMIT]:
        if not isinstance(failure, dict):
            continue
        category = source_error_category(failure.get("type", failure.get("error_type")))
        advisory = _public_id(source, failure.get("path", failure.get("advisory_id")))
        result.append({"category": category, **({"advisory_id": advisory} if advisory else {})})
    return result


def _safe_failure_details(source: str, failures: object) -> list[dict[str, str]]:
    """Validate persisted details again at the API boundary."""
    if not isinstance(failures, list):
        return []
    result = []
    for failure in failures[:_DIAGNOSTIC_LIMIT]:
        if not isinstance(failure, dict):
            continue
        category = failure.get("category")
        if not isinstance(category, str) or category not in _DIAGNOSTIC_CATEGORIES:
            continue
        advisory = _public_id(source, failure.get("advisory_id"))
        result.append({"category": category, **({"advisory_id": advisory} if advisory else {})})
    return result


def _retry_interval(value: object) -> int | None:
    return value if type(value) is int and 30 <= value <= 86400 else None


def _diagnostics(source: str, details: dict[str, object], error_type: object = None) -> dict[str, object]:
    failures = _safe_failure_details(source, details.get("failure_details"))
    if not failures and error_type:
        failures = [{"category": source_error_category(error_type)}]
    interval = _retry_interval(details.get("retry_interval_seconds"))
    return {
        **({"failure_details": failures} if failures else {}),
        **({"retry_interval_seconds": interval} if interval is not None and failures else {}),
        **({"automatic_retry": True} if failures and details.get("automatic_retry") is True else {}),
    }



def record_fortinet_history(engine: Engine, report: dict[str, object], limit: int, *,
                            automatic_retry: bool = False) -> None:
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
    failures = source_failure_details(FORTINET_HISTORY, report["failures"])
    if report["catalog_error"]:
        catalog_failure = {"category": source_error_category(report["catalog_error"])}
        failures = [catalog_failure, *failures][:_DIAGNOSTIC_LIMIT]
    details = {
        **({"failure_details": failures} if failures else {}),
        **({"automatic_retry": True} if automatic_retry and report["catalog_error"] else {}),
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
    def public_details(coverage: dict[str, object], status: str, recorded_at: datetime) -> dict[str, object]:
        details = dict(coverage)
        diagnostic = _diagnostics(FORTINET_HISTORY, details)
        details.pop("failure_details", None)
        details.pop("retry_interval_seconds", None)
        details.pop("automatic_retry", None)
        return {**details, **diagnostic, "status": status, "recorded_at": recorded_at}

    return {
        "latest": public_details(latest.coverage_details, latest.status, latest.completed_at),
        "last_finished": None if finished is None else public_details(
            finished.coverage_details or {}, finished.status, finished.completed_at),
    }


def latest_source_run(connection: Connection, source: str, *,
                      vendor: str | None = None) -> dict[str, object] | None:
    query_source = "MSRC" if source == "MSRC_INDEX" else source
    statement = select(
        IngestionRun.status, IngestionRun.discovered, IngestionRun.attempted,
        IngestionRun.imported, IngestionRun.failure_count, IngestionRun.limit_requested,
        IngestionRun.pending_count, IngestionRun.completed_at,
        IngestionRun.coverage_details.label("_diagnostic_coverage"),
        IngestionRun.error_type.label("_diagnostic_error"),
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
    return {
        **{key: value for key, value in row.items()
           if not key.startswith("_diagnostic_") and (key not in optional or value is not None)},
        **_diagnostics(query_source, row["_diagnostic_coverage"] or {}, row["_diagnostic_error"]),
    }


# This endpoint exposes recorded ingestion runs only; a last-success timestamp
# is not a second run. Keep source IDs and diagnostics on the same public allowlist.
SYNC_HISTORY_SOURCES = (
    "fortinet", "cisco", "microsoft", "hpe", "netgate",
    "juniper", "palo_alto", "ubiquiti", "mikrotik", "cvelist",
)


def source_run_history(connection: Connection, limit: int, offset: int, *,
                       vendor: str | None = None, archive_only: bool = False) -> dict[str, object]:
    archive_vendor = IngestionRun.coverage_details["vendor"].as_string()
    source_key = case(
        (IngestionRun.source.in_(("FORTINET_CURRENT_RSS", FORTINET_HISTORY)), "fortinet"),
        (IngestionRun.source == "CISCO_IOS_XE", "cisco"),
        (IngestionRun.source == "MSRC", "microsoft"),
        (IngestionRun.source == "HPE_NATIVE", "hpe"),
        (IngestionRun.source == "NETGATE_NATIVE", "netgate"),
        (IngestionRun.source == "CVE_LIST_LAB",
         case((archive_vendor.in_(("juniper", "palo_alto", "ubiquiti", "mikrotik", "hpe", "netgate",
                                   "fortinet", "cisco", "microsoft")), archive_vendor), else_="cvelist")),
        else_=None,
    )
    filters: list[ColumnElement[bool]] = [source_key.is_not(None)]
    if archive_only or vendor == "cvelist":
        filters.append(IngestionRun.source == "CVE_LIST_LAB")
    if vendor is not None and vendor != "cvelist":
        filters.append(source_key == vendor)
    statement = select(
        IngestionRun.id, IngestionRun.source, source_key.label("vendor"),
        IngestionRun.status, IngestionRun.completed_at, IngestionRun.discovered,
        IngestionRun.attempted, IngestionRun.imported, IngestionRun.failure_count,
        IngestionRun.pending_count, IngestionRun.coverage_details, IngestionRun.error_type,
    ).where(*filters)
    # Count and page from a single statement snapshot using a window count.
    # An empty out-of-range page still returns the current count for navigation.
    records = connection.execute(statement.add_columns(func.count().over().label("total"))
        .order_by(IngestionRun.completed_at.desc(), IngestionRun.id.desc())
        .limit(limit).offset(offset)).mappings().all()
    total = records[0]["total"] if records else connection.scalar(
        select(func.count()).select_from(IngestionRun).where(*filters)) or 0
    items: list[dict[str, object]] = []
    for row in records:
        source = row["source"]
        details = row["coverage_details"] or {}
        kind = ("history" if source == FORTINET_HISTORY or (
                    source == "CISCO_IOS_XE" and details.get("coverage") == "CISCO_FULL_CATALOG")
                else "index" if source == "MSRC" and details.get("month") == "INDEX"
                else "archive" if source == "CVE_LIST_LAB" else "current")
        optional = {name: details[name] for name in (
            "history_cutoff_year", "product_excluded", "shared_parse_failures", "missing_records",
        ) if type(details.get(name)) is int and details[name] >= 0}
        items.append({
            **{name: row[name] for name in ("id", "vendor", "status", "completed_at", "discovered",
                                             "attempted", "imported", "failure_count", "pending_count")},
            "kind": kind, **optional, **_diagnostics(source, details, row["error_type"]),
            # Fortinet history records cumulative checked/imported totals, not a per-cycle delta.
            **({"confirmed": details["confirmed"]} if source == FORTINET_HISTORY
               and type(details.get("confirmed")) is int and details["confirmed"] >= 0 else {}),
        })
    return {"items": items, "total": total}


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
