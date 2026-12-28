"""Offline selector. Only the isolated source worker can read retained evidence."""

import json
import os
import sys
import time
from pathlib import Path
from uuid import uuid4
from zipfile import BadZipFile

from sqlalchemy import insert, text
from sqlalchemy.exc import SQLAlchemyError

from beacon.cve_archive import snapshot_reader
from beacon.cvelist import SOURCE_PREFIX, VENDORS, parse, products
from beacon.db import IngestionRun
from beacon.importer import engine_from_env
from beacon.source_settings import history_cutoff_year
from beacon.vendor_modules import ARCHIVE, archive_auto_configured, archive_configured
from beacon.vendor_products import ProductPolicy, all_policies
from tools.cvelist_lab import MAX_MEMBERS, SourcePaused, check_db, import_one, iter_records


def index_paths(paths, existing, vendors, *, cutoff=2024, keep_going=None, policies=None):
    """Scan selected, verified ZIPs. Retain only relevant revisions."""
    if not vendors:
        return {}, 0, {"baseline": 0, "delta": 0}
    history = {}
    policies = policies or {}
    seen = set(existing)
    count = 0
    failures = {"baseline": 0, "delta": 0}
    for path, is_delta in paths:
        kind = "delta" if is_delta else "baseline"
        for raw, expected in iter_records(path, expect_delta=is_delta):
            if keep_going is not None and count % 4096 == 0 and not keep_going():
                raise SourcePaused
            count += 1
            try:
                record = parse(raw, SOURCE_PREFIX + expected)
            except (ValueError, RecursionError, UnicodeError):
                failures[kind] += 1
                continue
            if expected not in seen:
                if record.state != "PUBLISHED" or record.published.year < cutoff:
                    continue
                scoped = products(record)
                if not any(policies.get(v, ProductPolicy(None)).includes(v, scoped[v])
                           for v in vendors & scoped.keys()):
                    continue
            seen.add(expected)
            history.setdefault(expected, []).append((record, raw))
    return history, count, failures


def index(archive, existing, vendors=None, *, cutoff=2024, keep_going=None, policies=None):
    """Retained manual baseline and ordered deltas for the isolated lab."""
    vendors = set(VENDORS) if vendors is None else set(vendors)
    if not vendors:
        return {}, 0, 0
    paths = [(archive, False), *((p, True) for p in sorted((archive.parent / "deltas").glob("*.zip")))]
    history, count, failures = index_paths(paths, existing, vendors, cutoff=cutoff,
                                           keep_going=keep_going, policies=policies)
    return history, count, sum(failures.values())


def backfill(engine, history, vendor, *, cutoff=2024):
    saved = 0
    with engine.begin() as conn:
        prior = set(
            conn.scalars(
                text("SELECT vendor_advisory_id FROM advisories WHERE vendor=:vendor"), dict(vendor=vendor)
            )
        )
    for revisions in history.values():
        if revisions[0][0].cve not in prior and not any(vendor in products(r) for r, _ in revisions):
            continue
        for record, raw in sorted(revisions, key=lambda pair: pair[0].updated):
            saved += import_one(engine, record, raw, {vendor}, cutoff, require_enabled=True)
    return saved


def sync_pending(engine, archive, *, allowed=None):
    """No archive access or indexing unless a vendor actually needs a backfill."""
    hybrid = allowed is not None
    allowed = set(VENDORS) if allowed is None else set(allowed)
    with engine.begin() as conn:
        cutoff = history_cutoff_year(conn) if hybrid else 2024
        policies = all_policies(conn) if hybrid else {}
        pending = set(
            conn.scalars(
                text("SELECT s.vendor FROM cve_selection s LEFT JOIN vendor_product_settings p USING(vendor) "
                     "WHERE enabled AND s.vendor=ANY(:allowed) AND (NOT ready OR (:hybrid AND "
                     "(archive_cutoff_year IS DISTINCT FROM :cutoff OR "
                     "archive_product_generation IS DISTINCT FROM p.generation)))"),
                {"allowed": sorted(allowed), "hybrid": hybrid, "cutoff": cutoff},
            )
        )
    if not pending:
        return False

    # Include previously retained CVEs for pending vendors, including ones whose
    # latest CNA record has been rejected or no longer lists that vendor.
    with engine.begin() as conn:
        existing = set(
            conn.scalars(
                text("SELECT DISTINCT vendor_advisory_id FROM advisories WHERE vendor=ANY(:vendors)"),
                {"vendors": sorted(pending)},
            )
        )

    def keep_going():
        with engine.begin() as conn:
            return conn.scalar(
                text("SELECT EXISTS (SELECT FROM cve_selection WHERE enabled AND vendor=ANY(:vendors))"),
                {"vendors": sorted(pending)},
            )

    if not keep_going():
        return False
    try:
        history, count, failures = index(archive, existing, pending, cutoff=cutoff, keep_going=keep_going,
                                         policies=policies)
    except SourcePaused:
        print("CVE List indexing paused; retained evidence preserved", flush=True)
        return False
    available = dict.fromkeys(pending, 0)
    for revisions in history.values():
        record = max(revisions, key=lambda pair: pair[0].updated)[0]
        if record.state == "PUBLISHED" and record.published.year >= cutoff:
            for vendor in pending.intersection(products(record)):
                if policies.get(vendor, ProductPolicy(None)).includes(vendor, products(record)[vendor]):
                    available[vendor] += 1
    print("CVE List indexed", count, "parse failures", failures, flush=True)

    for vendor in sorted(pending):
        with engine.begin() as conn:
            enabled = conn.scalar(
                text("SELECT enabled FROM cve_selection WHERE vendor=:vendor"),
                {"vendor": vendor},
            )
        if not enabled:
            continue
        try:
            saved = backfill(engine, history, vendor, cutoff=cutoff)
        except SourcePaused:
            print(vendor, "paused; retained evidence preserved", flush=True)
            continue
        with engine.begin() as conn:
            if not conn.execute(
                text(
                    "UPDATE cve_selection SET ready=true, available=:total, archive_cutoff_year=:cutoff, "
                    "archive_product_generation=:generation "
                    "WHERE vendor=:vendor AND enabled"
                ),
                dict(vendor=vendor, total=available[vendor], cutoff=cutoff,
                         generation=policies.get(vendor, ProductPolicy(None)).generation),
            ).rowcount:
                continue
            conn.execute(
                insert(IngestionRun).values(
                    id=uuid4(),
                    source="CVE_LIST_LAB",
                    status="PARTIAL" if failures else "COMPLETE",
                    discovered=count,
                    attempted=count,
                    imported=saved,
                    failure_count=failures,
                    limit_requested=MAX_MEMBERS,
                    coverage_details={
                        "archive_kind": "baseline",
                        "vendor": vendor,
                        "available": available[vendor],
                    },
                )
            )
        print(vendor, "inserted", saved, flush=True)
    # The index is scoped to this batch and falls out of scope before the
    # worker goes idle. A later selection rebuilds it from retained evidence.
    return True


def enabled_archive_rows(engine):
    with engine.begin() as conn:
        return list(
            conn.execute(
                text("""
            SELECT s.vendor,ready,archive_baseline_sha256,archive_delta_sha256,archive_cutoff_year,
                archive_current_ids,archive_baseline_failures,archive_delta_failures,
                archive_product_generation,p.generation AS product_generation
            FROM cve_selection s JOIN vendor_product_settings p USING(vendor)
            WHERE enabled AND s.vendor=ANY(:vendors) ORDER BY s.vendor
        """),
                {"vendors": sorted(ARCHIVE)},
            ).mappings()
        )


def _still_enabled(engine, vendors):
    with engine.begin() as conn:
        return bool(
            conn.scalar(
                text("""
            SELECT EXISTS (SELECT FROM cve_selection WHERE enabled AND vendor=ANY(:vendors))
        """),
                {"vendors": sorted(vendors)},
            )
        )


def _sync_group(engine, directory, snapshot, rows, cutoff, *, full):
    pending = {row["vendor"] for row in rows}
    if not pending or not _still_enabled(engine, pending):
        return False
    with engine.begin() as conn:
        existing = set(
            conn.scalars(
                text("""
            SELECT DISTINCT vendor_advisory_id FROM advisories WHERE vendor=ANY(:vendors)
        """),
                {"vendors": sorted(pending)},
            )
        )
        policies = all_policies(conn)
    if any(policies[r["vendor"]].generation != r["product_generation"] for r in rows):
        return False
    paths = [(directory / snapshot.delta_name, True)]
    if full:
        paths.insert(0, (directory / snapshot.baseline_name, False))
    try:
        history, count, failures = index_paths(
            paths,
            existing,
            pending,
            cutoff=cutoff,
            policies=policies,
            keep_going=lambda: _still_enabled(engine, pending),
        )
    except SourcePaused:
        return False
    for row in rows:
        vendor = row["vendor"]
        if not _still_enabled(engine, {vendor}):
            continue
        available = set() if full else set(row["archive_current_ids"])
        for cve, revisions in history.items():
            record = max(revisions, key=lambda pair: pair[0].updated)[0]
            scoped = products(record)
            if (record.state == "PUBLISHED" and record.published.year >= cutoff and vendor in scoped
                    and policies[vendor].includes(vendor, scoped[vendor])):
                available.add(cve)
            else:
                available.discard(cve)
        try:
            saved = backfill(engine, history, vendor, cutoff=cutoff)
        except SourcePaused:
            continue
        baseline_failures = failures["baseline"] if full else row["archive_baseline_failures"]
        delta_failures = failures["delta"]
        total_failures = baseline_failures + delta_failures
        with engine.begin() as conn:
            if not conn.execute(
                text("""
                UPDATE cve_selection SET ready=true,available=:total,archive_baseline_sha256=:baseline,
                    archive_delta_sha256=:delta,archive_cutoff_year=:cutoff,
                    archive_product_generation=:generation,
                    archive_current_ids=CAST(:current AS jsonb),
                    archive_baseline_failures=:baseline_failures,archive_delta_failures=:delta_failures
                WHERE vendor=:vendor AND enabled
            """),
                dict(
                    vendor=vendor,
                    total=len(available),
                    baseline=snapshot.baseline_digest,
                    delta=snapshot.delta_digest,
                    cutoff=cutoff,
                    generation=policies[vendor].generation,
                    current=json.dumps(sorted(available)),
                    baseline_failures=baseline_failures,
                    delta_failures=delta_failures,
                ),
            ).rowcount:
                continue
            conn.execute(
                insert(IngestionRun).values(
                    id=uuid4(),
                    source="CVE_LIST_LAB",
                    status="PARTIAL" if total_failures else "COMPLETE",
                    discovered=count,
                    attempted=count,
                    imported=saved,
                    failure_count=sum(failures.values()),
                    limit_requested=MAX_MEMBERS,
                    coverage_details={
                        "archive_kind": "baseline" if full else "delta",
                        "vendor": vendor,
                        "available": len(available),
                        "release": snapshot.tag,
                        "baseline_failures": baseline_failures,
                        "product_generation": policies[vendor].generation,
                        "delta_failures": delta_failures,
                    },
                )
            )
        print(vendor, "CVE archive", "baseline" if full else "delta", "inserted", saved, flush=True)
    return True


def sync_auto_pending(engine, directory, *, cutoff=None):
    # No cache lock, file, directory or archive is touched with all modules off.
    rows = enabled_archive_rows(engine)
    if not rows:
        return False
    if cutoff is None:
        with engine.begin() as conn:
            cutoff = history_cutoff_year(conn)
    with snapshot_reader(directory) as snapshot:
        if snapshot is None:
            return False
        full, incremental, unchanged = [], [], []
        for row in rows:
            if (
                row["archive_baseline_sha256"] != snapshot.baseline_digest
                or row["archive_cutoff_year"] != cutoff
                or row["archive_product_generation"] != row["product_generation"]
                or row["archive_baseline_failures"] is None
            ):
                full.append(row)
            elif row["archive_delta_sha256"] != snapshot.delta_digest:
                incremental.append(row)
            elif not row["ready"]:
                unchanged.append(row)
        with engine.begin() as conn:
            pending = [row["vendor"] for row in full + incremental]
            if pending:
                conn.execute(
                    text("""
                    UPDATE cve_selection SET ready=false WHERE vendor=ANY(:vendors) AND enabled AND ready
                """),
                    {"vendors": pending},
                )
            if unchanged:
                conn.execute(
                    text("""
                    UPDATE cve_selection SET ready=true WHERE vendor=ANY(:vendors) AND enabled
                """),
                    {"vendors": [row["vendor"] for row in unchanged]},
                )
        ran_full = _sync_group(engine, directory, snapshot, full, cutoff, full=True)
        ran_delta = _sync_group(engine, directory, snapshot, incremental, cutoff, full=False)
        return bool(ran_full or ran_delta or unchanged)


def record_auto_failure(engine, *, reset_cursor=False):
    with engine.begin() as conn:
        for vendor in conn.scalars(
            text("""
            UPDATE cve_selection SET ready=false,
                archive_baseline_sha256=CASE WHEN :reset THEN NULL ELSE archive_baseline_sha256 END
            WHERE enabled AND vendor=ANY(:vendors) RETURNING vendor
        """),
            {"vendors": sorted(ARCHIVE), "reset": reset_cursor},
        ):
            conn.execute(
                insert(IngestionRun).values(
                    id=uuid4(),
                    source="CVE_LIST_LAB",
                    status="FAILED",
                    discovered=0,
                    attempted=0,
                    imported=0,
                    failure_count=1,
                    limit_requested=MAX_MEMBERS,
                    coverage_details={"archive_kind": "automatic", "vendor": vendor},
                )
            )


def run_auto(engine, directory):
    # A single importer per installation; per-record locks remain the final
    # idempotency boundary.
    with engine.connect() as leader:
        if not leader.scalar(text("SELECT pg_try_advisory_lock(1180126531, 1128354867)")):
            print("Another CVE archive importer holds the lease.", flush=True)
            return
        leader.commit()
        while True:
            try:
                sync_auto_pending(engine, directory)
            except (OSError, ValueError, BadZipFile, SQLAlchemyError) as exc:
                print("CVE archive replay deferred:", type(exc).__name__, flush=True)
                try:
                    record_auto_failure(engine, reset_cursor=not isinstance(exc, SQLAlchemyError))
                except SQLAlchemyError:
                    pass
                time.sleep(300)
            else:
                time.sleep(3)


def main(archive):
    engine = engine_from_env()
    allowed = ARCHIVE if archive_configured() else None
    check_db(engine, collect_existing=False, vendors=allowed)
    if archive_auto_configured():
        directory = Path(os.environ.get("BEACON_CVE_ARCHIVE_DIR", str(archive.parent)))
        try:
            run_auto(engine, directory)
        finally:
            engine.dispose()
        return
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE cve_selection SET ready=false WHERE enabled AND vendor=ANY(:allowed)"),
            {"allowed": sorted(allowed if allowed is not None else VENDORS)},
        )
    while True:
        sync_pending(engine, archive, allowed=allowed)
        time.sleep(3)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
