"""Offline selector. Only the isolated source worker can read retained evidence."""

import sys
import time
from pathlib import Path
from uuid import uuid4

from sqlalchemy import insert, text

from beacon.cvelist import SOURCE_PREFIX, VENDORS, parse, products
from beacon.db import IngestionRun
from beacon.importer import engine_from_env
from beacon.vendor_modules import ARCHIVE, archive_configured
from tools.cvelist_lab import MAX_MEMBERS, SourcePaused, check_db, import_one, iter_records


def index(archive, existing, vendors=None, *, keep_going=None):
    """Read only on demand; retain revisions for the requested vendors only."""
    vendors = set(VENDORS) if vendors is None else set(vendors)
    if not vendors:
        return {}, 0, 0
    history = {}
    seen = set(existing)
    count = failures = 0
    paths = [archive, *sorted((archive.parent / "deltas").glob("*.zip"))]
    for path in paths:
        for raw, expected in iter_records(path, expect_delta=path != archive):
            if keep_going is not None and count % 4096 == 0 and not keep_going():
                raise SourcePaused
            count += 1
            try:
                record = parse(raw, SOURCE_PREFIX + expected)
            except (ValueError, RecursionError, UnicodeError):
                failures += 1
                continue
            if expected not in seen and (
                record.state != "PUBLISHED"
                or record.published.year < 2024
                or not vendors.intersection(products(record))
            ):
                continue
            seen.add(expected)
            history.setdefault(expected, []).append((record, raw))
    return history, count, failures


def backfill(engine, history, vendor):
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
            saved += import_one(engine, record, raw, {vendor}, 2024, require_enabled=True)
    return saved


def sync_pending(engine, archive, *, allowed=None):
    """No archive access or indexing unless a vendor actually needs a backfill."""
    allowed = set(VENDORS) if allowed is None else set(allowed)
    with engine.begin() as conn:
        pending = set(
            conn.scalars(
                text("SELECT vendor FROM cve_selection WHERE enabled AND NOT ready AND vendor=ANY(:allowed)"),
                {"allowed": sorted(allowed)},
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
        history, count, failures = index(archive, existing, pending, keep_going=keep_going)
    except SourcePaused:
        print("CVE List indexing paused; retained evidence preserved", flush=True)
        return False
    available = dict.fromkeys(pending, 0)
    for revisions in history.values():
        record = max(revisions, key=lambda pair: pair[0].updated)[0]
        if record.state == "PUBLISHED" and record.published.year >= 2024:
            for vendor in pending.intersection(products(record)):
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
            saved = backfill(engine, history, vendor)
        except SourcePaused:
            print(vendor, "paused; retained evidence preserved", flush=True)
            continue
        with engine.begin() as conn:
            if not conn.execute(
                text(
                    "UPDATE cve_selection SET ready=true, available=:total WHERE vendor=:vendor AND enabled"
                ),
                dict(vendor=vendor, total=available[vendor]),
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


def main(archive):
    engine = engine_from_env()
    allowed = ARCHIVE if archive_configured() else None
    check_db(engine, collect_existing=False, vendors=allowed)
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
