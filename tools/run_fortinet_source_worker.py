"""Opt-in recurring import of Fortinet's current RSS and CSAF exports."""

from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

from sqlalchemy.exc import SQLAlchemyError

from beacon.importer import engine_from_env, sync_current_to_db
from beacon.vendor_modules import wait_enabled, wait_interval


def _interval(value: str) -> int:
    try:
        seconds = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("interval must be an integer") from exc
    if not 300 <= seconds <= 86400:
        raise argparse.ArgumentTypeError("interval must be 300–86400 seconds")
    return seconds


def summarize(result: dict[str, Any]) -> dict[str, object]:
    """Report only aggregate counts, never advisory identifiers or exception text."""
    imports = result["imported"]
    failures = result["failures"]
    stages = {"FETCH", "PARSE", "ARCHIVE", "IMPORT"}
    failure_stages: Counter[str] = Counter()
    for failure in failures:
        stage = failure.get("stage")
        failure_stages[stage if isinstance(stage, str) and stage in stages else "UNKNOWN"] += 1
    return {
        "status": result["status"],
        "coverage": "CURRENT_RSS_ONLY",
        "feed_sha256": result["feed_sha256"],
        "discovered": result["discovered"],
        "attempted": result["attempted"],
        "imported": len(imports),
        "new_revisions": sum(item["new_revision"] is True for item in imports),
        "failure_count": len(failures),
        "failure_stages": dict(failure_stages),
        "descriptions_imported": result.get("description_imported", 0),
        "description_failure_count": len(result.get("description_failures", [])),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="persistent directory for immutable source bytes")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval-seconds", type=_interval, default=1800)
    args = parser.parse_args()
    if os.environ.get("BEACON_ENABLE_SOURCE_WORKER") != "1":
        parser.error("set BEACON_ENABLE_SOURCE_WORKER=1 to enable source imports")
    if not args.archive.is_absolute():
        parser.error("archive must be an absolute path")
    engine = engine_from_env()
    try:
        while True:
            if not wait_enabled(engine, "fortinet", once=args.once):
                return 0
            try:
                result = sync_current_to_db(engine, args.archive, newest_first=True)
                summary = summarize(result)
                print(json.dumps(summary, sort_keys=True), flush=True)
                failed = bool(result["failures"])
            except (OSError, ValueError, TimeoutError, SQLAlchemyError) as exc:
                # The importer records failed source fetches in ingestion_runs.
                # Never print exception text: transport errors may contain URLs.
                print(json.dumps({"status": "FAILED", "error_type": type(exc).__name__}),
                      flush=True)
                failed = True
            if args.once:
                return 1 if failed else 0
            wait_interval(engine, "fortinet", args.interval_seconds)
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
