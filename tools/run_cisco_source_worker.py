"""Opt-in Cisco incremental sync or full-catalog discovery of supported families."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import tempfile
from datetime import UTC, datetime, timedelta
from http.client import HTTPException
from pathlib import Path
from typing import TypedDict
from uuid import uuid4

from sqlalchemy import Engine, insert, select
from sqlalchemy.exc import SQLAlchemyError

from beacon.cisco_db import BACKFILL_FAMILIES, scan_cisco_paths, scan_ios_xe_paths
from beacon.cisco_lifecycle import refresh_asa_lifecycle
from beacon.cisco_scan_plan import plan_recent_history, plan_scan
from beacon.cisco_source import (
    BASE_URL,
    MAX_INDEX_BYTES,
    MAX_ITEMS,
    Fetcher,
    discover_cisco,
    fetch_cisco,
    valid_path,
)
from beacon.db import AdvisoryRevision, IngestionRun
from beacon.importer import engine_from_env
from beacon.meraki_lifecycle import PRODUCTS as MERAKI_PRODUCTS
from beacon.meraki_lifecycle import refresh as refresh_meraki_lifecycle
from beacon.source_health import source_error_category, source_failure_details
from beacon.source_settings import history_years as configured_history_years
from beacon.vendor_modules import native_available, native_enabled, wait_enabled, wait_interval
from beacon.vendor_products import policy

CHECKPOINT_BYTES = 2 * MAX_INDEX_BYTES
SOURCE_ERRORS = (OSError, ValueError, RecursionError, HTTPException, SQLAlchemyError)


class CiscoSyncSummary(TypedDict):
    source: str
    status: str
    coverage: str
    indexed_count: int
    attempted: int
    imported: int
    new_revisions: int
    skipped: int
    failure_count: int
    failures: list[dict[str, str]]
    pending: int
    initial_window: int | None
    signature_verified: bool
    history_cutoff_year: int | None


def _read_checkpoint(path: Path) -> tuple[dict[str, str], str] | None:
    try:
        with path.open("rb") as handle:
            raw = handle.read(CHECKPOINT_BYTES + 1)
    except FileNotFoundError:
        return None
    if len(raw) > CHECKPOINT_BYTES:
        raise ValueError("Cisco checkpoint exceeds byte limit")
    state = json.loads(raw)
    if not isinstance(state, dict) or set(state) != {"observed", "after"}:
        raise ValueError("invalid Cisco checkpoint shape")
    observed, after = state["observed"], state["after"]
    if not isinstance(observed, dict) or len(observed) > MAX_ITEMS or not isinstance(after, str):
        raise ValueError("invalid Cisco checkpoint")
    if after:
        valid_path(after)
    for name, timestamp in observed.items():
        valid_path(name)
        if (not isinstance(timestamp, str) or not timestamp.endswith("Z")
            or datetime.fromisoformat(timestamp).utcoffset() is None):
            raise ValueError("invalid Cisco checkpoint time")
    return observed, after


def _save_checkpoint(path: Path, observed: dict[str, str], after: str) -> None:
    raw = json.dumps({"observed": observed, "after": after}, separators=(",", ":")).encode()
    if len(raw) > CHECKPOINT_BYTES:
        raise ValueError("Cisco checkpoint exceeds byte limit")
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pending-", delete=False) as handle:
            temporary = handle.name
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def sync_cycle(
    engine: Engine, archive: Path, limit: int, fetch: Fetcher = fetch_cisco, *, backfill: bool = False,
    supported_families: bool = False, include_history: bool = False,
    history_years: int | None = None, retry_interval_seconds: int | None = None,
) -> CiscoSyncSummary:
    """Persist completed observations after imports; unprocessed changes are eligible again."""
    if not 1 <= limit <= 50:
        raise ValueError("Cisco scan limit must be between 1 and 50")
    if backfill and supported_families:
        raise ValueError("Choose either incremental supported families or full backfill")
    if include_history and not supported_families:
        raise ValueError("Include history requires the supported-families sync")
    if history_years is not None and (not include_history or not 1 <= history_years <= 3):
        raise ValueError("Cisco history window must be 1–3 calendar years in supported-families mode")
    if retry_interval_seconds is not None and not 300 <= retry_interval_seconds <= 86400:
        raise ValueError("Invalid Cisco retry interval")
    directory = archive / "cisco"
    directory.mkdir(parents=True, exist_ok=True)
    checkpoint = directory / (
        "worker-supported-backfill-checkpoint-v5.json" if backfill or include_history
        else "worker-supported-incremental-checkpoint-v2.json" if supported_families
        else "worker-checkpoint.json"
    )
    coverage_details = (
        {"coverage": "CISCO_FULL_CATALOG", "families": sorted(BACKFILL_FAMILIES)} if backfill else None
    )
    with engine.begin() as conn:
        generation = policy(conn, "cisco").generation
    if generation:
        checkpoint = checkpoint.with_name(checkpoint.stem + f"-products-{generation}.json")
    with (directory / "worker.lock").open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            summary = _sync_checkpoint(
                engine, archive, checkpoint, limit, fetch, backfill=backfill,
                supported_families=supported_families, include_history=include_history,
                history_years=history_years,
            )
        except SOURCE_ERRORS as exc:
            with engine.begin() as connection:
                connection.execute(insert(IngestionRun).values(
                    id=uuid4(), source="CISCO_IOS_XE", status="FAILED",
                    discovered=0, attempted=0, imported=0, failure_count=1,
                    limit_requested=limit, error_type=type(exc).__name__, coverage_details={
                        **(coverage_details or {}),
                        "failure_details": [{"category": source_error_category(type(exc).__name__)}],
                        **({"retry_interval_seconds": retry_interval_seconds}
                           if retry_interval_seconds is not None else {}),
                    },
                ))
            raise
        with engine.begin() as connection:
            connection.execute(insert(IngestionRun).values(
                id=uuid4(), source="CISCO_IOS_XE", status=summary["status"],
                discovered=summary["indexed_count"], attempted=summary["attempted"],
                imported=summary["imported"], failure_count=summary["failure_count"],
                limit_requested=limit, pending_count=summary["pending"],
                coverage_details={
                    **(coverage_details or {}),
                    **({"history_cutoff_year": summary["history_cutoff_year"],
                        "product_generation": generation} if history_years is not None else {}),
                    **({"failure_details": source_failure_details("CISCO_IOS_XE", summary["failures"])}
                       if summary["failures"] else {}),
                    **({"retry_interval_seconds": retry_interval_seconds}
                       if summary["failures"] and retry_interval_seconds is not None else {}),
                } or None,
            ))
    return summary


def _sync_checkpoint(
    engine: Engine,
    archive: Path,
    checkpoint: Path,
    limit: int,
    fetch: Fetcher,
    *,
    backfill: bool = False,
    supported_families: bool = False, include_history: bool = False,
    history_years: int | None = None,
) -> CiscoSyncSummary:
    previous = _read_checkpoint(checkpoint)
    _, changes, _ = discover_cisco(archive, fetch)
    existing = previous
    # v4/v1 had already marked skipped (then unsupported) families observed.
    # Start v5/v2 from imported unchanged URLs only. Replay other unchanged
    # paths within the ordinary scan limit, preferably from their verified
    # local archive, without revisiting imported paths or mutating old cursors.
    prior_name = {
        "worker-supported-backfill-checkpoint-v5.json": "worker-supported-backfill-checkpoint-v4.json",
        "worker-supported-incremental-checkpoint-v2.json": "worker-supported-incremental-checkpoint-v1.json",
    }.get(checkpoint.name)
    if "-products-" in checkpoint.stem:
        base, _, suffix = checkpoint.stem.partition("-products-")
        generation = int(suffix)
        prior_name = base + (f"-products-{generation - 1}" if generation > 1 else "") + ".json"
    prior = _read_checkpoint(checkpoint.with_name(prior_name)) if prior_name else None
    retained_paths = frozenset(path for path, stamp in prior[0].items()
                               if changes.get(path) == stamp) if prior else frozenset()
    if previous is None and prior is not None:
        with engine.connect() as connection:
            imported_urls = set(connection.scalars(select(AdvisoryRevision.source_url).where(
                AdvisoryRevision.vendor == "cisco").distinct()))
        previous = ({path: prior[0][path] for path in retained_paths
                     if BASE_URL + path in imported_urls}, prior[1])
    if previous is None and supported_families and not include_history:
        legacy = _read_checkpoint(checkpoint.with_name("worker-checkpoint.json"))
        if legacy is not None:
            # IOS XE-only scans recorded unsupported documents as observed.
            # Replay the last week and preserve older outstanding paths.
            cutoff = datetime.now(UTC) - timedelta(days=7)
            previous = ({
                path: stamp for path, stamp in legacy[0].items()
                if datetime.fromisoformat(changes.get(path, stamp)) < cutoff
            }, "")
    cutoff_year = datetime.now(UTC).year - history_years + 1 if history_years is not None else None
    retry_path = checkpoint.with_name("worker-recent-history-retries-v2.json")
    saved_retries: dict[str, str] = {}
    retries: dict[str, str] = {}
    if cutoff_year is not None:
        older, after = previous or ({}, "")
        observed = {path: stamp for path, stamp in older.items() if path in changes}
        saved_retries, _ = (_read_checkpoint(retry_path)
                            or _read_checkpoint(retry_path.with_name("worker-recent-history-retries-v1.json"))
                            or ({}, ""))
        with engine.connect() as conn:
            tracked_paths = frozenset(url[len(BASE_URL):] for url in conn.scalars(
                select(AdvisoryRevision.source_url).where(AdvisoryRevision.vendor == "cisco",
                    AdvisoryRevision.source_url.startswith(BASE_URL)).distinct()))
        paths, retries, pending_count = plan_recent_history(
            changes, observed, saved_retries, limit, cutoff_year=cutoff_year, tracked=tracked_paths,
        )
    else:
        observed, paths, pending_count, after = plan_scan(
            changes, previous, limit,
            backfill=backfill or include_history or (supported_families and previous is not None),
        )
    if backfill or supported_families:
        imported, skipped, failures = scan_cisco_paths(
            engine, archive, paths, fetch, families=BACKFILL_FAMILIES, cached_paths=retained_paths,
            live_paths=frozenset(path for path in paths if not backfill and path not in retained_paths
                                 and datetime.fromisoformat(changes[path])>=
                                 datetime.now(UTC)-timedelta(days=7)),
        )
    else:
        imported, skipped, failures = scan_ios_xe_paths(engine, archive, paths, fetch)
    failed_paths = {item["path"] for item in failures}
    observed.update((path, changes[path]) for path in paths if path not in failed_paths)
    if cutoff_year is not None:
        for path in paths:
            retries.pop(path, None)
            if path in failed_paths:
                retries[path] = changes[path]
        # Dictionary order is the retry rotation, so compare ordered pairs.
        if list(retries.items()) != list(saved_retries.items()):
            _save_checkpoint(retry_path, retries, "")
    next_after = paths[-1] if paths else after
    if existing != (observed, next_after):
        _save_checkpoint(checkpoint, observed, next_after)
    remaining = pending_count - len(paths) + len(failures)
    if failures:
        status = "FAILED" if len(failures) == len(paths) else "PARTIAL"
    else:
        status = "PENDING" if remaining else "COMPLETE"
    coverage = (
        "CISCO_FULL_CATALOG" if backfill else
        "CISCO_CATALOG_SYNC" if include_history else "CISCO_INCREMENTAL_CHANGES"
    )
    return {
        "source": "CISCO_IOS_XE", "status": status,
        "coverage": coverage,
        "indexed_count": len(changes), "attempted": len(paths), "imported": len(imported),
        "new_revisions": sum(item["new_revision"] is True for item in imported),
        "skipped": skipped, "failure_count": len(failures), "failures": failures, "pending": remaining,
        "initial_window": len(paths) if previous is None else None, "signature_verified": False,
        "history_cutoff_year": cutoff_year,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--once", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--supported-families", action="store_true",
                      help="incremental sync for all supported Cisco families")
    mode.add_argument("--backfill", action="store_true",
                        help="scan the full catalog using a separate restartable checkpoint")
    parser.add_argument("--include-history", action="store_true",
                        help="include historical documents in the supported-families sync")
    parser.add_argument("--history-years", type=int, choices=range(1, 4),
                        default=os.environ.get("BEACON_ADVISORY_HISTORY_YEARS", "3"),
                        help="calendar years included in the routine historical scan")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--interval-seconds", type=int, default=1800)
    args = parser.parse_args()
    if os.environ.get("BEACON_ENABLE_CISCO_WORKER") != "1":
        parser.error("set BEACON_ENABLE_CISCO_WORKER=1 to enable Cisco imports")
    if args.include_history and not 1 <= args.history_years <= 3:
        parser.error("history years must be 1–3")
    if args.include_history and not args.supported_families:
        parser.error("--include-history requires --supported-families")
    if not args.archive.is_absolute():
        parser.error("archive must be an absolute path")
    if not 1 <= args.limit <= 50 or not 300 <= args.interval_seconds <= 86400:
        parser.error("limit must be 1–50 and interval must be 300–86400 seconds")
    engine = engine_from_env()
    try:
        while True:
            if not wait_enabled(engine, "cisco", once=args.once):
                return 0
            selected_years = None
            generation = None
            try:
                if args.include_history:
                    with engine.begin() as conn:
                        selected_years = configured_history_years(conn, fallback=args.history_years)
                        generation = policy(conn, "cisco").generation
                summary = sync_cycle(
                    engine, args.archive, args.limit, backfill=args.backfill,
                    supported_families=args.supported_families, include_history=args.include_history,
                    history_years=selected_years if args.include_history else None,
                    retry_interval_seconds=None if args.once else args.interval_seconds,
                )
                failed = summary["failure_count"] != 0
            except SOURCE_ERRORS as exc:
                print(json.dumps({"source": "CISCO_IOS_XE", "status": "FAILED",
                                  "error_type": type(exc).__name__}), flush=True)
                failed = True
            else:
                print(json.dumps(summary, sort_keys=True), flush=True)
            if args.supported_families and native_available() and native_enabled(engine, "cisco"):
                try:
                    with engine.begin() as conn:
                        asa_enabled = policy(conn, "cisco").catalog_includes("cisco", "asa")
                    if asa_enabled:
                        refresh_asa_lifecycle()
                except (OSError, ValueError, HTTPException, RecursionError) as exc:
                    print(json.dumps({"source": "CISCO_ASA_LIFECYCLE", "status": "UNAVAILABLE",
                                      "error_type": type(exc).__name__}), flush=True)
                def meraki_selection() -> tuple[frozenset[str], int] | None:
                    if not native_available() or not native_enabled(engine, "cisco"):
                        return None
                    with engine.begin() as conn:
                        selected_policy = policy(conn, "cisco")
                    return (frozenset(product for product in MERAKI_PRODUCTS
                                      if selected_policy.catalog_includes("cisco", product)),
                            selected_policy.generation)

                try:
                    selection = meraki_selection()
                    if selection is not None and selection[0]:
                        refresh_meraki_lifecycle(
                            selection[0], still_selected=lambda: meraki_selection() == selection,
                        )
                except (OSError, ValueError, HTTPException, RecursionError, SQLAlchemyError) as exc:
                    print(json.dumps({"source": "CISCO_MERAKI_LIFECYCLE", "status": "UNAVAILABLE",
                                      "error_type": type(exc).__name__}), flush=True)
            if args.once:
                return int(failed)
            wait_interval(engine, "cisco", args.interval_seconds, years=selected_years, generation=generation)
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
