"""Check one Cisco ingestion scope without importing or modifying data."""

import argparse
import json
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

from fortiwatch.db import IngestionRun
from fortiwatch.importer import engine_from_env


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=("incremental", "backfill"), required=True)
    parser.add_argument("--max-age-seconds", type=int, default=7200)
    args = parser.parse_args()
    if not 1 <= args.max_age_seconds <= 31_536_000:
        parser.error("--max-age-seconds must be between 1 and 31536000")

    coverage = IngestionRun.coverage_details["coverage"].as_string()
    scope = coverage == "CISCO_FULL_CATALOG" if args.scope == "backfill" else coverage.is_(None)
    try:
        engine = engine_from_env()
        try:
            with engine.connect() as connection:
                row = connection.execute(select(
                    IngestionRun.status, IngestionRun.completed_at, IngestionRun.failure_count,
                    IngestionRun.pending_count, IngestionRun.discovered, func.now().label("checked_at"),
                ).where(IngestionRun.source == "CISCO_IOS_XE", scope)
                    .order_by(IngestionRun.completed_at.desc(), IngestionRun.id.desc())
                    .limit(1)).one_or_none()
        finally:
            engine.dispose()
    except (ValueError, SQLAlchemyError):
        print(json.dumps({"scope": args.scope, "status": "UNAVAILABLE"}))
        return 2

    if row is None:
        status = "NO_RUN"
    elif row.failure_count > 0 or row.status in {"FAILED", "PARTIAL"}:
        status = "DEGRADED"
    elif row.checked_at - row.completed_at > timedelta(seconds=args.max_age_seconds):
        status = "STALE"
    elif row.status == "PENDING" or (row.pending_count is not None and row.pending_count > 0):
        status = "PENDING"
    elif row.status == "COMPLETE" and row.discovered > 0 and row.pending_count == 0:
        status = "FRESH"
    else:
        status = "INCOMPLETE"

    print(json.dumps({
        "scope": args.scope,
        "status": status,
        "last_run": row.completed_at.isoformat() if row is not None else None,
        "failure_count": row.failure_count if row is not None else None,
        "pending": row.pending_count if row is not None else None,
        "max_age_seconds": args.max_age_seconds,
    }))
    return 0 if status == "FRESH" else 1


if __name__ == "__main__":
    raise SystemExit(main())
