"""Backfill or periodically reconcile the Fortinet PSIRT catalog."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
from datetime import UTC, date, datetime
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from beacon.fortinet_history_checkpoint import MAX_BATCH, sync_historical_catalog
from beacon.importer import engine_from_env
from beacon.source_health import record_fortinet_history
from beacon.source_settings import history_years
from beacon.vendor_modules import wait_enabled, wait_interval
from beacon.vendor_products import policy


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--interval-seconds", type=int, default=60)
    parser.add_argument("--refresh-seconds", type=int,
                        help="Repeat the catalog sweep after this delay and accept confirmed newer revisions")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    if os.environ.get("BEACON_ENABLE_HISTORY_WORKER") != "1":
        parser.error("set BEACON_ENABLE_HISTORY_WORKER=1 to enable historical imports")
    if not args.archive.is_absolute():
        parser.error("archive must be an absolute path")
    if not 1 <= args.limit <= MAX_BATCH or not 30 <= args.interval_seconds <= 86400:
        parser.error("limit must be 1–50 and interval must be 30–86400 seconds")
    if args.refresh_seconds is not None and args.refresh_seconds < args.interval_seconds:
        parser.error("refresh interval must be at least the batch interval")
    years = os.environ.get("BEACON_ADVISORY_HISTORY_YEARS", "3")
    if years not in {"1", "2", "3"}:
        parser.error("BEACON_ADVISORY_HISTORY_YEARS must be 1, 2 or 3")
    engine = engine_from_env()
    try:
        while True:
            if not wait_enabled(engine, "fortinet", once=args.once):
                return 0
            selected_years = None
            generation = None
            try:
                with engine.begin() as conn:
                    selected_years = history_years(conn, fallback=int(years))
                    generation = policy(conn, "fortinet").generation
                cutoff = date(datetime.now(UTC).year - selected_years + 1, 1, 1)
                report = sync_historical_catalog(engine, args.archive, args.limit,
                                                 refresh_seconds=args.refresh_seconds, cutoff=cutoff,
                                                 generation=generation or 0)
                record_fortinet_history(engine, report, args.limit,
                                        automatic_retry=not args.once)
            except (OSError, ValueError, sqlite3.Error, SQLAlchemyError) as exc:
                print(json.dumps({"status": "FAILED", "error_type": type(exc).__name__}), flush=True)
                if args.once or args.refresh_seconds is None:
                    return 1
                wait_interval(engine, "fortinet", args.interval_seconds, years=selected_years,
                              generation=generation)
                continue
            print(json.dumps(report, sort_keys=True), flush=True)
            if report["complete"] and args.refresh_seconds is None:
                return int(bool(report["failures"]))
            if args.once:
                return int(bool(report["catalog_error"] or report["failures"]))
            wait_interval(engine, "fortinet", args.interval_seconds, years=selected_years,
                              generation=generation)
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
