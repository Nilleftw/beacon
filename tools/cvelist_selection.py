"""Offline selector. Only the isolated source worker can read retained evidence."""

import sys
import time
from pathlib import Path
from uuid import uuid4
from zipfile import ZipFile

from sqlalchemy import insert, text

from beacon.cvelist import SOURCE_PREFIX, VENDORS, parse, products
from beacon.db import IngestionRun
from beacon.importer import engine_from_env
from tools.cvelist_lab import MAX_MEMBERS, check_db, import_one, iter_records


def index(archive, existing):
    history = {}
    seen = set(existing)
    count = failures = 0
    paths = [archive, *sorted((archive.parent / "deltas").glob("*.zip"))]
    for path in paths:
        with ZipFile(path) as source:
            if any(n.startswith("deltaCves/") for n in source.namelist()) != (path != archive):
                raise ValueError("Expected one baseline followed by ordered delta ZIPs")
        for raw, expected in iter_records(path):
            count += 1
            try:
                record = parse(raw, SOURCE_PREFIX + expected)
            except (ValueError, RecursionError, UnicodeError):
                failures += 1
                continue
            if expected not in seen and (
                record.state != "PUBLISHED" or record.published.year < 2024 or not products(record)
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
            saved += import_one(engine, record, raw, {vendor}, 2024)
    return saved


def main(archive):
    engine = engine_from_env()
    existing = check_db(engine)
    with engine.begin() as conn:
        conn.execute(text("UPDATE cve_selection SET available=NULL, ready=false"))
    history, count, failures = index(archive, existing)
    available = dict.fromkeys(VENDORS, 0)
    for revisions in history.values():
        record = max(revisions, key=lambda pair: pair[0].updated)[0]
        if record.state == "PUBLISHED" and record.published.year >= 2024:
            for vendor in products(record):
                available[vendor] += 1
    with engine.begin() as conn:
        for vendor, total in available.items():
            conn.execute(
                text("UPDATE cve_selection SET available=:total WHERE vendor=:vendor"),
                dict(total=total, vendor=vendor),
            )
    print("CVE List indexed", count, "parse failures", failures, flush=True)
    while True:
        with engine.begin() as conn:
            pending = list(
                conn.scalars(
                    text("SELECT vendor FROM cve_selection WHERE enabled AND NOT ready ORDER BY vendor")
                )
            )
        for vendor in pending:
            saved = backfill(engine, history, vendor)
            with engine.begin() as conn:
                conn.execute(
                    text("UPDATE cve_selection SET ready=true WHERE vendor=:vendor AND enabled"),
                    dict(vendor=vendor),
                )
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
        time.sleep(3)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
