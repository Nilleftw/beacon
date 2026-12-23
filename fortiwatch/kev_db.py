"""Shared, immutable KEV import and exact advisory-CVE lookup."""

from __future__ import annotations

import json
from datetime import datetime
from typing import cast

from sqlalchemy import Connection, Engine, select
from sqlalchemy.dialects.postgresql import insert

from fortiwatch.db import KevEntry, KevSnapshot
from fortiwatch.kev import CVE_PATTERN, KEV_URL, parse_kev


def import_kev(engine: Engine, raw: bytes, source_url: str) -> dict[str, object]:
    if source_url != KEV_URL:
        raise ValueError("unexpected KEV source URL")
    catalog = parse_kev(raw)
    digest = cast(str, catalog["sha256"])
    entries = cast(dict[str, dict[str, str]], catalog["entries"])
    with engine.begin() as connection:
        inserted = connection.execute(insert(KevSnapshot).values(
            sha256=digest, source_url=source_url,
            catalog_version=catalog["catalog_version"],
            released_at=datetime.fromisoformat(cast(str, catalog["released_at"])),
            raw_evidence=raw,
        ).on_conflict_do_nothing(index_elements=["sha256"])
            .returning(KevSnapshot.sha256)).scalar_one_or_none()
        if inserted is not None:
            connection.execute(insert(KevEntry), [
                {"snapshot_sha256": digest, **entry} for entry in entries.values()
            ])
    return {"sha256": digest, "new_snapshot": inserted is not None,
            "catalog_version": catalog["catalog_version"], "count": catalog["count"],
            "released_at": catalog["released_at"], "source_url": source_url}


def advisory_kev(connection: Connection, raw_csaf: bytes,
                 *, verified_cves: list[str] | None = None) -> dict[str, object]:
    """Report positive KEV matches for CVEs explicitly present in one revision."""
    vulnerabilities = None
    if verified_cves is None:
        try:
            document = json.loads(raw_csaf)
        except (UnicodeError, ValueError):
            document = None
        vulnerabilities = document.get("vulnerabilities") if isinstance(document, dict) else None
    cves = set(verified_cves or [])
    readable = verified_cves is not None or isinstance(vulnerabilities, list)
    if isinstance(vulnerabilities, list):
        for item in vulnerabilities:
            if not isinstance(item, dict):
                readable = False
                continue
            cve = item.get("cve")
            if isinstance(cve, str) and CVE_PATTERN.fullmatch(cve):
                cves.add(cve)
            elif cve is not None:
                readable = False
    snapshot = connection.execute(select(
        KevSnapshot.sha256, KevSnapshot.source_url, KevSnapshot.catalog_version,
        KevSnapshot.released_at, KevSnapshot.imported_at,
    ).order_by(KevSnapshot.released_at.desc(), KevSnapshot.imported_at.desc(),
               KevSnapshot.sha256.desc()).limit(1)).mappings().one_or_none()
    if snapshot is None:
        return {"status": "NO_SNAPSHOT", "cves": sorted(cves), "cves_readable": readable,
                "matches": []}
    matches = []
    if cves:
        matches = [dict(row) for row in connection.execute(select(
            KevEntry.cve, KevEntry.date_added, KevEntry.vendor, KevEntry.product,
            KevEntry.ransomware_use,
        ).where(KevEntry.snapshot_sha256 == snapshot["sha256"], KevEntry.cve.in_(cves))
            .order_by(KevEntry.cve)).mappings()]
    return {"status": "SNAPSHOT_LOADED", "cves": sorted(cves), "cves_readable": readable,
            "matches": matches, "snapshot": dict(snapshot)}


def matched_kev_entries(connection: Connection, cves: set[str]) -> dict[str, dict[str, object]]:
    """Return positive matches from the latest saved catalog for exact CVEs only."""
    valid = sorted(cve for cve in cves if CVE_PATTERN.fullmatch(cve))
    if not valid:
        return {}
    snapshot = connection.execute(select(
        KevSnapshot.sha256, KevSnapshot.source_url, KevSnapshot.released_at,
    ).order_by(KevSnapshot.released_at.desc(), KevSnapshot.imported_at.desc(),
               KevSnapshot.sha256.desc()).limit(1)).mappings().one_or_none()
    if snapshot is None:
        return {}
    return {row["cve"]: {"cve": row["cve"], "date_added": row["date_added"],
                         "ransomware_use": row["ransomware_use"],
                         "source_url": snapshot["source_url"],
                         "released_at": snapshot["released_at"]}
            for row in connection.execute(select(
                KevEntry.cve, KevEntry.date_added, KevEntry.ransomware_use,
            ).where(KevEntry.snapshot_sha256 == snapshot["sha256"],
                    KevEntry.cve.in_(valid))).mappings()}
