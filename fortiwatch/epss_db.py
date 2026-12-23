"""Immutable shared EPSS lookup imports and dated exact-CVE scores."""

from __future__ import annotations

from datetime import date
from typing import cast

from sqlalchemy import Connection, Engine, select
from sqlalchemy.dialects.postgresql import insert

from fortiwatch.db import EpssScore, EpssSnapshot
from fortiwatch.epss import parse_epss
from fortiwatch.kev import CVE_PATTERN


def import_epss(engine: Engine, raw: bytes, source_url: str) -> dict[str, object]:
    response = parse_epss(raw, source_url)
    digest = cast(str, response["sha256"])
    scores = cast(dict[str, dict[str, str]], response["scores"])
    with engine.begin() as connection:
        inserted = connection.execute(insert(EpssSnapshot).values(
            sha256=digest, source_url=source_url,
            requested_cves=response["requested_cves"], raw_evidence=raw,
        ).on_conflict_do_nothing(index_elements=["sha256"])
            .returning(EpssSnapshot.sha256)).scalar_one_or_none()
        if inserted is not None and scores:
            connection.execute(insert(EpssScore), [
                {"snapshot_sha256": digest, "cve": item["cve"], "epss": item["epss"],
                 "percentile": item["percentile"],
                 "score_date": date.fromisoformat(item["score_date"])}
                for item in scores.values()
            ])
    return {"sha256": digest, "new_snapshot": inserted is not None,
            "requested": len(cast(list[str], response["requested_cves"])),
            "returned": response["returned"], "source_url": source_url}


def advisory_epss(connection: Connection, cves: list[str]) -> dict[str, object]:
    """Return latest stored score per exact CVE, without implying anything for gaps."""
    if any(not CVE_PATTERN.fullmatch(cve) for cve in cves):
        raise ValueError("invalid advisory CVE list")
    if len(cves) > 100:
        return {"status": "UNSUPPORTED_CVE_COUNT", "scores": [],
                "requested_cves": cves[:100]}
    rows: list[dict[str, object]] = []
    for cve in sorted(set(cves)):
        row = connection.execute(select(
            EpssScore.cve, EpssScore.epss, EpssScore.percentile,
            EpssScore.score_date, EpssSnapshot.sha256, EpssSnapshot.source_url,
            EpssSnapshot.imported_at,
        ).join(EpssSnapshot, EpssScore.snapshot_sha256 == EpssSnapshot.sha256)
            .where(EpssScore.cve == cve)
            .order_by(EpssScore.score_date.desc(), EpssSnapshot.imported_at.desc(),
                      EpssSnapshot.sha256.desc()).limit(1)).mappings().one_or_none()
        if row is not None:
            rows.append(dict(row))
    return {"status": "SCORES_AVAILABLE" if rows else "NO_SCORES_IMPORTED",
            "scores": rows, "requested_cves": sorted(set(cves))}
