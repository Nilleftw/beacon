"""Experimental CVE List-only catalog. Read a verified local baseline/delta ZIP, not PSIRT."""

from __future__ import annotations

import argparse
import collections
import json
import re
import time
import zipfile
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from sqlalchemy import Engine, func, select, text
from sqlalchemy.dialects.postgresql import insert

from beacon.advisory_revisions import advisory_revision_order
from beacon.cvelist import MAX_RECORD, SOURCE_PREFIX, VENDORS, Record, evaluate, parse, products
from beacon.db import Advisory, AdvisoryProductScope, AdvisoryRevision, IngestionRun
from beacon.importer import engine_from_env
from beacon.matching import AssetSoftware
from beacon.software_identity import inventory_product
from beacon.vendor_products import policy

RECORD_PATH = re.compile(r"(?:(?:cves/)?[0-9]{4}/[0-9]+xxx/|deltaCves/)(CVE-[0-9]{4}-[0-9]{4,19})\.json")
MAX_MEMBERS = 600_000
MAX_UNCOMPRESSED_RECORDS = 12 * 1024**3


def iter_records(path: Path, *, expect_delta: bool | None = None):
    # The official baseline currently has a nested cves.zip. Unpack ONLY that
    # member manually on the host. This reader never extracts archive paths.
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if (
            expect_delta is not None
            and not (expect_delta and not members)  # Midnight release: a valid empty cumulative delta.
            and any(member.filename.startswith("deltaCves/") for member in members) != expect_delta
        ):
            raise ValueError("Expected one baseline followed by ordered delta ZIPs")
        if len(members) > MAX_MEMBERS:
            raise ValueError("archive member limit exceeded")
        seen: set[str] = set()
        total = 0
        for member in members:
            match = RECORD_PATH.fullmatch(member.filename)
            if not match:
                continue
            if match[1] in seen or member.file_size > MAX_RECORD:
                raise ValueError("duplicate or oversized CVE record")
            seen.add(match[1])
            total += member.file_size
            if total > MAX_UNCOMPRESSED_RECORDS:
                raise ValueError("Archive uncompressed record size limit exceeded")
            with archive.open(member) as stream:
                raw = stream.read(MAX_RECORD + 1)
            yield raw, match[1]


class SourcePaused(Exception):
    """A selected source was paused before this record could be committed."""


def import_one(
    engine: Engine,
    record: Record,
    raw: bytes,
    vendors: set[str],
    cutoff: int,
    *,
    require_enabled: bool = False,
    live_initial: str | None = None,
    live_epoch: datetime | None = None,
    live_generation: int | None = None,
) -> int:
    scope = products(record)
    saved = 0
    with engine.begin() as conn:
        if require_enabled:
            # The row lock serializes each import transaction with a pause.
            # No additional records can be committed after Pause returns.
            enabled = set(
                conn.scalars(
                    text("SELECT vendor FROM cve_selection WHERE vendor=ANY(:vendors) AND enabled FOR SHARE"),
                    {"vendors": sorted(vendors)},
                )
            )
            if enabled != vendors:
                raise SourcePaused
        # The lab must not combine the new evidence with existing PSIRT data.
        conn.execute(select(func.pg_advisory_xact_lock(0x4356454C, func.hashtext(record.cve))))
        previous = (
            conn.execute(
                select(
                    AdvisoryRevision.vendor,
                    AdvisoryRevision.content_sha256,
                    AdvisoryRevision.raw_evidence,
                    AdvisoryProductScope.products,
                )
                .outerjoin(
                    AdvisoryProductScope,
                    (AdvisoryProductScope.vendor == AdvisoryRevision.vendor)
                    & (AdvisoryProductScope.vendor_advisory_id == AdvisoryRevision.vendor_advisory_id)
                    & (AdvisoryProductScope.revision_sha256 == AdvisoryRevision.content_sha256),
                )
                .where(
                    AdvisoryRevision.vendor_advisory_id == record.cve,
                    AdvisoryRevision.source_url == record.url,
                )
                .distinct(AdvisoryRevision.vendor)
                .order_by(AdvisoryRevision.vendor, *advisory_revision_order())
            )
            .mappings()
            .all()
        )
        prior = {row["vendor"]: row for row in previous}
        for vendor in sorted((set(scope) | set(prior)) & vendors):
            old = prior.get(vendor)
            if record.state != "REJECTED" and record.published.year < cutoff and old is None:
                continue
            if old is None and not policy(conn, vendor).includes(vendor, scope.get(vendor, ())):
                continue
            if old and (
                old["content_sha256"] == record.digest or parse(old["raw_evidence"]).updated >= record.updated
            ):
                continue
            created = conn.execute(
                insert(Advisory).values(vendor=vendor, vendor_advisory_id=record.cve)
                .on_conflict_do_nothing().returning(Advisory.vendor_advisory_id)
            ).scalar_one_or_none()
            conn.execute(
                insert(AdvisoryRevision)
                .values(
                    vendor=vendor,
                    vendor_advisory_id=record.cve,
                    content_sha256=record.digest,
                    raw_evidence=raw,
                    source_url=record.url,
                    parse_status="INCOMPLETE",
                    issues=["EXPERIMENTAL_CVE_LIST_ONLY"],
                    published_date=record.published.date(),
                    updated_date=record.updated.date(),
                )
                .on_conflict_do_nothing()
            )
            # Retain earlier product identities after a retraction or a
            # revised scope so that previous findings are reassessed as
            # unknown rather than silently disappearing.
            identities = set(scope.get(vendor, ())) | set(old["products"] or [] if old else [])
            conn.execute(
                insert(AdvisoryProductScope)
                .values(
                    vendor=vendor,
                    vendor_advisory_id=record.cve,
                    revision_sha256=record.digest,
                    products=sorted(identities),
                    review_reason="CVE_LIST_EXPERIMENT",
                )
                .on_conflict_do_nothing()
            )
            # Source acquisition provenance belongs to the first vendor advisory,
            # never another revision, lab/manual baseline or policy backfill.
            if (created is not None and old is None and record.state == "PUBLISHED"
                    and require_enabled and live_initial is not None and live_epoch is not None
                    and live_generation is not None and conn.scalar(text("""
                        SELECT s.enabled AND s.enabled_changed_at=:epoch AND p.generation=:generation
                        FROM cve_selection s JOIN vendor_product_settings p USING(vendor)
                        WHERE s.vendor=:vendor
                    """), {"vendor": vendor, "epoch": live_epoch, "generation": live_generation})):
                from beacon.live_publications import record_live_publication
                from beacon.source_settings import history_cutoff_year

                if history_cutoff_year(conn) == cutoff:
                    record_live_publication(conn, vendor, record.cve, live_initial, "CVE_GIT_DELTA")
            saved += 1
    return saved


def check_db(
    engine: Engine, *, collect_existing: bool = True, vendors: frozenset[str] | None = None
) -> set[str]:
    with engine.begin() as conn:
        foreign = select(AdvisoryRevision.content_sha256).where(
            ~AdvisoryRevision.source_url.startswith(SOURCE_PREFIX)
        )
        if vendors is not None:
            foreign = foreign.where(AdvisoryRevision.vendor.in_(vendors))
        if conn.scalar(foreign.limit(1)) is not None:
            raise ValueError("refusing a database containing non-CVE List advisory revisions")
        return (
            set(conn.scalars(select(AdvisoryRevision.vendor_advisory_id).distinct()))
            if collect_existing
            else set()
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--vendors", nargs="+", choices=VENDORS, default=list(VENDORS))
    parser.add_argument("--since-year", type=int, default=2024)
    parser.add_argument(
        "--import-db", action="store_true", help="explicitly import into disposable lab database"
    )
    parser.add_argument("--inventory", type=Path, help="synthetic JSON inventory for the offline replay")
    args = parser.parse_args()
    vendors = set(args.vendors)
    engine = engine_from_env() if args.import_db else None
    existing = check_db(engine) if engine else set()
    with zipfile.ZipFile(args.archive) as source:
        delta = any(name.startswith("deltaCves/") for name in source.namelist())
    if engine and delta and not existing:
        raise ValueError("import the baseline before applying a delta")
    inventory = json.loads(args.inventory.read_text()) if args.inventory else []
    if not isinstance(inventory, list) or len(inventory) > 500:
        raise ValueError("synthetic inventory must be a bounded list")
    counts: collections.Counter[str] = collections.Counter()
    results: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    records: dict[str, set[str]] = collections.defaultdict(set)
    product_counts: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    failures = []
    started = time.monotonic()
    try:
        for raw, expected in iter_records(args.archive):
            counts["scanned"] += 1
            try:
                record = parse(raw, SOURCE_PREFIX + expected)
            except (ValueError, RecursionError, UnicodeError):
                counts["parse_failed"] += 1
                if len(failures) < 50:
                    failures.append(expected)
                continue
            if record.state != "PUBLISHED":
                if engine and record.cve in existing:
                    counts["revisions_inserted"] += import_one(engine, record, raw, vendors, args.since_year)
                counts["rejected"] += 1
                continue
            if record.published.year < args.since_year:
                counts["outside_window"] += 1
                continue
            scope = products(record)
            selected = set(scope) & vendors
            if not selected:
                if engine and record.cve in existing:
                    counts["revisions_inserted"] += import_one(engine, record, raw, vendors, args.since_year)
                continue
            counts["eligible_cves"] += 1
            if engine:
                counts["revisions_inserted"] += import_one(engine, record, raw, vendors, args.since_year)
            for vendor in sorted(selected):
                records[vendor].add(record.cve)
                product_counts[vendor].update(scope[vendor])
                results[vendor]["has_cvss31"] += any(
                    isinstance(m, dict) and "cvssV3_1" in m for m in record.cna.get("metrics", [])
                )
                results[vendor]["has_cvss40"] += any(
                    isinstance(metric, dict) and "cvssV4_0" in metric
                    for metric in record.cna.get("metrics", [])
                )
                results[vendor]["has_solution_field"] += bool(record.cna.get("solutions"))
                for item in inventory:
                    if (
                        item["vendor"] != vendor
                        or inventory_product(vendor, item["product"]) not in scope[vendor]
                    ):
                        continue
                    outcome = evaluate(
                        record,
                        vendor,
                        AssetSoftware(
                            item["product"],
                            item["version"],
                            item.get("platform"),
                            item.get("edition"),
                            item.get("model"),
                        ),
                    )
                    results[vendor]["candidate_pairs"] += 1
                    results[vendor][outcome.state.lower()] += 1
                    if outcome.state == "AFFECTED":
                        results[vendor]["explicit_fix"] += outcome.fixed_version is not None
        total = {
            "parse_failed_cves": failures,
            "archive_kind": "delta" if delta else "baseline",
            "counts": dict(counts),
            "by_vendor": {
                vendor: {
                    "cves": len(records[vendor]),
                    "products": len(product_counts[vendor]),
                    "top_products": dict(product_counts[vendor].most_common(10)),
                    **results[vendor],
                }
                for vendor in sorted(records)
            },
            "seconds": round(time.monotonic() - started, 2),
        }
        if engine:
            with engine.begin() as conn:
                baseline_status = None
                if delta:
                    baseline_status = conn.scalar(
                        select(IngestionRun.status)
                        .where(
                            IngestionRun.source == "CVE_LIST_LAB",
                            IngestionRun.coverage_details["archive_kind"].as_string() == "baseline",
                        )
                        .order_by(IngestionRun.completed_at.desc())
                        .limit(1)
                    )
                partial = bool(counts["parse_failed"]) or (delta and baseline_status != "COMPLETE")
                total["baseline_status"] = (
                    baseline_status if delta else ("PARTIAL" if partial else "COMPLETE")
                )
                conn.execute(
                    insert(IngestionRun).values(
                        id=uuid4(),
                        source="CVE_LIST_LAB",
                        status="PARTIAL" if partial else "COMPLETE",
                        discovered=counts["scanned"],
                        attempted=counts["scanned"],
                        imported=counts["revisions_inserted"],
                        failure_count=counts["parse_failed"],
                        limit_requested=MAX_MEMBERS,
                        coverage_details=total,
                    )
                )
        print(json.dumps(total, indent=2, sort_keys=True))
        return 0
    finally:
        if engine:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
