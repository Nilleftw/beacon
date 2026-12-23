"""Opt-in import of one checksum-verified Cisco CSAF revision."""

from __future__ import annotations

from datetime import datetime
from http.client import HTTPException
from pathlib import Path

from sqlalchemy import Engine, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from fortiwatch.advisory_dates import csaf_dates
from fortiwatch.cisco_discovery import (
    IOS_FAMILY,
    IOS_XE_FAMILY,
    MERAKI_MR_FAMILY,
    MERAKI_MX_FAMILY,
    lists_cisco_families,
)
from fortiwatch.cisco_firewall import FIREWALL_DEMO_PATHS, FIREWALL_DEMO_REVISIONS, FIREWALL_PRODUCTS
from fortiwatch.cisco_product_scope import derive_cisco_scope
from fortiwatch.cisco_source import (
    BASE_URL,
    MAX_DOCUMENT_BYTES,
    Fetcher,
    _json,
    _verified_document,
    archive_cisco,
    discover_cisco,
    fetch_cisco,
    load_cisco_scan,
)
from fortiwatch.db import Advisory, AdvisoryProductScope, AdvisoryRevision


def import_cisco(engine: Engine, raw: bytes, checksum: bytes, path: str) -> dict[str, object]:
    """Store raw public evidence once; customer evaluation remains tenant-scoped."""
    identity, tracking = _verified_document(raw, checksum, path)
    dates = csaf_dates(tracking)
    advisory_id = str(identity["advisory_id"])
    digest = str(identity["sha256"])
    with engine.begin() as connection:
        connection.execute(insert(Advisory).values(
            vendor="cisco", vendor_advisory_id=advisory_id,
        ).on_conflict_do_nothing(index_elements=["vendor", "vendor_advisory_id"]))
        inserted = connection.execute(insert(AdvisoryRevision).values(
            vendor="cisco", vendor_advisory_id=advisory_id,
            content_sha256=digest, source_url=BASE_URL + path,
            raw_evidence=raw, parse_status="INCOMPLETE",
            published_date=dates.published, updated_date=dates.updated,
            issues=["Applicability is limited to exact IOS XE and reviewed IOS, ASA/FTD and Meraki evidence"],
        ).on_conflict_do_nothing(
            index_elements=["vendor", "vendor_advisory_id", "content_sha256"],
        ).returning(AdvisoryRevision.content_sha256)).scalar_one_or_none()
        if (products := derive_cisco_scope(advisory_id, raw)) is not None:
            connection.execute(insert(AdvisoryProductScope).values(
                vendor="cisco", vendor_advisory_id=advisory_id,
                revision_sha256=digest, products=products, review_reason=None,
            ).on_conflict_do_nothing(index_elements=["vendor", "vendor_advisory_id", "revision_sha256"]))
    return {"vendor": "cisco", "advisory_id": advisory_id,
            "content_sha256": digest, "new_revision": inserted is not None,
            "parse_status": "INCOMPLETE", "signature_verified": False}


def sync_reviewed_firewall(
    engine: Engine, archive: Path, fetch: Fetcher = fetch_cisco,
) -> list[dict[str, object]]:
    """Load the exact PSIRT revisions reviewed for the synthetic firewall demo."""
    captures = [archive_cisco(archive, path, fetch) for path in FIREWALL_DEMO_PATHS]
    captured = {(capture["advisory_id"], capture["sha256"]) for capture, _, _ in captures}
    if captured != FIREWALL_DEMO_REVISIONS:
        raise ValueError("Cisco firewall demo source revisions have changed")
    return [import_cisco(engine, raw, checksum, path)
            for path, (_, raw, checksum) in zip(FIREWALL_DEMO_PATHS, captures, strict=True)]


BACKFILL_FAMILIES = frozenset({
    IOS_FAMILY, IOS_XE_FAMILY, MERAKI_MX_FAMILY, MERAKI_MR_FAMILY, *FIREWALL_PRODUCTS.values(),
})


def sync_recent_ios_xe(
    engine: Engine, root: Path, limit: int, fetch: Fetcher = fetch_cisco, *, cursor: str | None = None,
) -> dict[str, object]:
    """Scan one page of a validated Cisco index and import exact IOS XE family documents."""
    if not 1 <= limit <= 50:
        raise ValueError("Cisco scan limit must be between 1 and 50")
    if cursor is None:
        _, changes, digest = discover_cisco(root, fetch)
        offset = 0
    else:
        changes, digest, offset = load_cisco_scan(root, cursor)
    paths = sorted(changes, key=lambda path: (datetime.fromisoformat(changes[path]), path),
                   reverse=True)[offset:offset + limit]
    imported, skipped, failures = scan_ios_xe_paths(engine, root, paths, fetch)
    next_offset = offset + len(paths)
    return {"coverage": "CISCO_CHANGES_WINDOW", "indexed_count": len(changes),
            "page_cursor": f"{digest}:{offset}",
            "next_cursor": f"{digest}:{next_offset}" if next_offset < len(changes) else None,
            "attempted": len(paths), "imported": imported, "skipped": skipped,
            "failures": failures, "signature_verified": False}


def scan_ios_xe_paths(
    engine: Engine, root: Path, paths: list[str], fetch: Fetcher,
) -> tuple[list[dict[str, object]], int, list[dict[str, str]]]:
    return scan_cisco_paths(engine, root, paths, fetch, families=frozenset({IOS_XE_FAMILY}))


def scan_cisco_paths(
    engine: Engine, root: Path, paths: list[str], fetch: Fetcher, *, families: frozenset[str],
) -> tuple[list[dict[str, object]], int, list[dict[str, str]]]:
    """Archive verified exports and import exact selected families or tracked revisions."""
    if not paths:
        return [], 0, []
    with engine.connect() as connection:
        known_urls = set(connection.scalars(select(AdvisoryRevision.source_url).where(
            AdvisoryRevision.vendor == "cisco",
            AdvisoryRevision.source_url.in_([BASE_URL + path for path in paths]),
        )))
    imported = []
    skipped = 0
    failures: list[dict[str, str]] = []
    for path in paths:
        try:
            _, raw, checksum = archive_cisco(root, path, fetch)
            if (BASE_URL + path in known_urls
                or lists_cisco_families(_json(raw, MAX_DOCUMENT_BYTES), families)):
                imported.append(import_cisco(engine, raw, checksum, path))
            else:
                skipped += 1
        except (OSError, ValueError, HTTPException, SQLAlchemyError) as exc:
            failures.append({"path": path, "type": type(exc).__name__})
    return imported, skipped, failures
