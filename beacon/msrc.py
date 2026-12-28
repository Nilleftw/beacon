"""Single-month, operator-triggered MSRC import with immutable compact evidence."""

import hashlib
import json
import re
from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import uuid4

import httpx
from sqlalchemy import Connection, Engine, func, select, text
from sqlalchemy.dialects.postgresql import insert

from beacon.db import Advisory, AdvisoryProductScope, AdvisoryRevision, IngestionRun
from beacon.source_settings import history_years
from beacon.vendor_products import policy
from beacon.windows import (
    API,
    RELEASE_CATALOG_REVISION,
    RELEASES,
    WindowsEvidence,
    catalog,
    max_age_setting,
    parse_month,
)

SOURCE = "https://msrc.microsoft.com/update-guide/vulnerability/"


def fetch(url: str, accept: str, limit: int) -> bytes:
    for attempt in range(2):
        try:
            with httpx.stream("GET", url, headers={"Accept": accept}, timeout=15) as response:
                if (response.status_code in {502, 503, 504} and not attempt
                        and "retry-after" not in response.headers):
                    continue
                response.raise_for_status()
                output = bytearray()
                for piece in response.iter_bytes(65536):
                    output.extend(piece)
                    if len(output) > limit:
                        raise ValueError("source size limit exceeded")
                return bytes(output)
        except httpx.TransportError:
            if attempt:
                raise
    raise ValueError("MSRC unavailable")


def store(conn: Connection, month: str, records: dict[str, dict[str, Any]],
          releases: dict[str, tuple[str, str]], *, live_publication: bool = False,
          allow_new: bool = True) -> int:
    conn.execute(text("SELECT pg_advisory_xact_lock(250083)"))
    latest = {name: raw for name, raw in conn.execute(select(
        AdvisoryRevision.vendor_advisory_id, AdvisoryRevision.raw_evidence,
    ).where(AdvisoryRevision.vendor == "microsoft",
            AdvisoryRevision.vendor_advisory_id.in_(records.keys()))
        .distinct(AdvisoryRevision.vendor_advisory_id)
        .order_by(AdvisoryRevision.vendor_advisory_id, AdvisoryRevision.imported_at.desc()))}
    selection = policy(conn, "microsoft")
    identities, revisions, scopes = [], [], []
    for cve, incoming in records.items():
        if cve not in latest and (not allow_new or
                                  not selection.includes("microsoft", incoming.get("products", {}))):
            continue
        # The document checkpoint is stored in the ingestion run, not the
        # immutable per-CVE evidence. An unrelated CVE update does not re-open work.
        record = {key: value for key, value in incoming.items() if key != "document_updated"}
        if cve in latest:
            old = json.loads(latest[cve])
            if (old["month"] == month
                    and old.get("vulnerability_revision") == record.get("vulnerability_revision")
                    and normalize_updated(old["updated"]) > normalize_updated(record["updated"])):
                raise ValueError("conflicting MSRC release")
            if old["month"] != month or old.get("ambiguous_months"):
                # MSRC may repeat a CVE in multiple release documents. Do not select
                # a winner or infer the missing products. Preserve both scope and
                # revision evidence, and require review for this CVE only.
                record = {
                    **record,
                    "ambiguous_months": sorted({month, old["month"], *old.get("ambiguous_months", [])}),
                    "products": {**old["products"], **record["products"]},
                }
        raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        if raw == latest.get(cve):
            continue
        digest = hashlib.sha256(raw).hexdigest()
        key = dict(vendor="microsoft", vendor_advisory_id=cve)
        identities.append(key)
        revisions.append(dict(**key, content_sha256=digest, raw_evidence=raw, parse_status="INCOMPLETE",
                              published_date=date.fromisoformat(record["published"][:10]),
                              updated_date=date.fromisoformat(record["updated"][:10]),
                              source_url=SOURCE + cve, issues=["Conventional LTSC only"]))
        scopes.append(dict(**key, revision_sha256=digest, products=sorted(record["products"])))
    if identities:
        created = set(conn.scalars(
            insert(Advisory).on_conflict_do_nothing().returning(Advisory.vendor_advisory_id), identities
        ))
        for model, rows in ((AdvisoryRevision, revisions), (AdvisoryProductScope, scopes)):
            conn.execute(insert(model).on_conflict_do_nothing(), rows)
        if live_publication:
            from beacon.live_publications import record_live_publication
            for cve in created:
                record_live_publication(conn, "microsoft", cve, records[cve].get("published"), "MSRC_CURRENT")
    log(conn, month, len(records), len(identities), releases, cves=sorted(records),
        product_generation=selection.generation,
        vendor_updated=normalize_updated(next(iter(records.values())).get(
            "document_updated", next(iter(records.values()))["updated"],
        )))
    return len(identities)


def log(conn: Connection, month: str, total: int, count: int,
        releases: dict[str, tuple[str, str]] | None = None, error: str | None = None,
        cves: list[str] | None = None, *, vendor_updated: str | None = None,
        index: dict[str, str] | None = None, product_generation: int = 0) -> None:
    conn.execute(insert(IngestionRun).values(
        id=uuid4(), source="MSRC", status="FAILED" if error else "COMPLETE",
        attempted=1, discovered=total, imported=count, limit_requested=1,
        failure_count=int(bool(error)), error_type=error,
        coverage_details={"month": month, "cves": cves, "releases": releases, "release_source": RELEASES,
                          "vendor_updated": vendor_updated, "index": index,
                          "product_generation": product_generation,
                          "catalog_revision": RELEASE_CATALOG_REVISION if releases is not None else None},
    ))


def latest_run(conn: Connection, success: bool = False, *, index: bool = False,
               any_record: bool = False) -> Any:
    query = select(IngestionRun.completed_at, IngestionRun.status, IngestionRun.coverage_details).where(
        IngestionRun.source == "MSRC")
    if not any_record:
        query = query.where((IngestionRun.coverage_details["month"].astext == "INDEX") == index)
    if success:
        query = query.where(IngestionRun.status == "COMPLETE")
    return conn.execute(query.order_by(
        IngestionRun.completed_at.desc(), IngestionRun.id.desc(),
    ).limit(1)).first()


def latest_months(conn: Connection) -> dict[str, Any]:
    month = IngestionRun.coverage_details["month"].astext
    data = IngestionRun.coverage_details
    runs = conn.execute(select(
        IngestionRun.completed_at, IngestionRun.status,
        func.jsonb_build_object("month", data["month"], "vendor_updated", data["vendor_updated"],
                                "cves", data["cves"],
                                "product_generation", data["product_generation"]).label("coverage_details"),
    ).where(IngestionRun.source == "MSRC", month != "INDEX")
        .distinct(month).order_by(month, IngestionRun.completed_at.desc(), IngestionRun.id.desc()))
    return {row.coverage_details["month"]: row for row in runs}


def normalize_updated(value: str) -> str:
    parsed = datetime.fromisoformat(value)
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


def parse_index(raw: bytes) -> dict[str, str]:
    body = json.loads(raw)
    releases: dict[str, str] = {}
    for summary in body["value"]:
        month = summary["ID"]
        if not isinstance(month, str) or not valid_month(month):
            continue
        stamp = normalize_updated(summary["CurrentReleaseDate"])
        if releases.setdefault(month, stamp) != stamp:
            raise ValueError("conflicting MSRC release index")
    if not releases or body.get("@odata.nextLink"):
        raise ValueError("incomplete MSRC release index")
    return releases


def valid_month(month: str) -> bool:
    return bool(re.fullmatch(r"20[0-9]{2}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)", month))


def month_order(month: str) -> tuple[int, int]:
    return int(month[:4]), ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
                            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec").index(month[5:]) + 1


def index_current(conn: Connection) -> Any:
    entry = latest_run(conn, index=True)
    age = max_age_setting("BEACON_MSRC_MAX_AGE_DAYS")
    if (entry and entry.status == "COMPLETE"
            and entry.completed_at >= datetime.now(UTC) - age):
        return entry
    return None


def fresh_cves(conn: Connection) -> set[str]:
    """History remains fresh if a current official index confirms the exact stored revision."""
    index = index_current(conn)
    last_index = latest_run(conn, index=True)
    # Index failure or expiry does not invent coverage, even for an old completed CVRF month.
    if last_index and not index:
        return set()
    revisions = index.coverage_details["index"] if index else None
    age = max_age_setting("BEACON_MSRC_MAX_AGE_DAYS")
    result: set[str] = set()
    for month, row in latest_months(conn).items():
        evidence = row.coverage_details
        if row.status != "COMPLETE":
            continue
        if revisions is not None:
            if not evidence.get("vendor_updated") or revisions.get(month) != evidence["vendor_updated"]:
                continue
        elif row.completed_at < datetime.now(UTC) - age:
            # Local synthetic/imported evidence without an index is conservatively time limited.
            continue
        result.update(evidence.get("cves") or [])
    return result


def evidence_context(connection: Connection, enabled: bool = True, *,
                     freshness: bool = True) -> WindowsEvidence:
    """Load one catalog snapshot and current source coverage before iterating assets."""
    if not enabled:
        return WindowsEvidence.from_catalog({})
    run = latest_run(connection, success=True, any_record=True)
    releases = run.coverage_details.get("releases") if run else {}
    return WindowsEvidence.from_catalog(
        releases or {}, fresh=frozenset(fresh_cves(connection)) if freshness else frozenset(),
    )


def discover(engine: Engine) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    """Download only documented vendor endpoints; persist a successful index and catalog atomically."""
    try:
        index = parse_index(fetch(API + "updates", "application/json", 4_000_000))
        rows = catalog(fetch(RELEASES, "text/html", 4_000_000).decode())
        with engine.begin() as conn:
            log(conn, "INDEX", len(index), 0, rows, index=index)
        return index, rows
    except Exception as exc:
        with engine.begin() as conn:
            log(conn, "INDEX", 0, 0, error=type(exc).__name__)
        raise ValueError("MSRC index or release catalog unavailable") from exc


def sync_discovered(engine: Engine, month: str, index: dict[str, str],
                    rows: dict[str, tuple[str, str]], *, live_publication: bool = False,
                    allow_new: bool = True) -> int:
    try:
        if not valid_month(month) or month not in index:
            raise ValueError("month absent from MSRC index")
        records = parse_month(fetch(API + "cvrf/" + month, "application/xml", 64_000_000), month)
        if any(normalize_updated(v["document_updated"]) != index[month] for v in records.values()):
            raise ValueError("release changed during download")
        with engine.begin() as conn:
            return store(conn, month, records, rows, live_publication=live_publication, allow_new=allow_new)
    except Exception as exc:
        with engine.begin() as conn:
            log(conn, month, 0, 0, error=type(exc).__name__)
        raise ValueError("MSRC sync failed") from exc


def sync(engine: Engine, month: str) -> int:
    if not valid_month(month):
        raise ValueError("invalid MSRC month")
    try:
        index, rows = discover(engine)
    except ValueError:
        with engine.begin() as conn:
            log(conn, month, 0, 0, error="IndexUnavailable")
        raise
    return sync_discovered(engine, month, index, rows)


def wanted_months(index: dict[str, str], prior: dict[str, Any], now: datetime,
                  years: int) -> list[str]:
    cutoff = now.year - years + 1
    return sorted(
        (month for month in index if month in prior or
         cutoff <= month_order(month)[0] and month_order(month) <= (now.year, now.month)),
        key=month_order, reverse=True,
    )


def next_month(index: dict[str, str], prior: dict[str, Any], now: datetime,
               years: int, generation: int = 0) -> str | None:
    for month in wanted_months(index, prior, now, years):
        last = prior.get(month)
        if (last and last.status == "COMPLETE" and last.coverage_details.get("vendor_updated") == index[month]
                and (last.coverage_details.get("product_generation") or 0) == generation):
            continue
        # A failed newer release must not starve older releases; retry it on cooldown.
        if last and last.status == "FAILED" and last.completed_at > now - timedelta(minutes=30):
            continue
        return month
    return None


def automatic_cycle(engine: Engine) -> bool:
    """One bounded month per invocation. Both discovery and imported revision checkpoints survive restart."""
    now = datetime.now(UTC)
    with engine.begin() as conn:
        if not conn.scalar(text("SELECT enabled FROM native_vendor_modules WHERE vendor='microsoft'")):
            return False
        last_index = latest_run(conn, index=True)
        age = timedelta(minutes=5) if last_index and last_index.status == "FAILED" else timedelta(hours=6)
        refresh = (not last_index or last_index.completed_at < now - age
                   or (last_index.status == "COMPLETE"
                       and last_index.coverage_details.get("catalog_revision") != RELEASE_CATALOG_REVISION))
        if not refresh and last_index.status != "COMPLETE":
            return False
    if refresh:
        index, rows = discover(engine)
    else:
        index, rows = last_index.coverage_details["index"], last_index.coverage_details["releases"]
    # Re-read after the network request: turning automatic sync off prevents new acquisitions.
    with engine.begin() as conn:
        if not conn.scalar(text("SELECT enabled FROM native_vendor_modules WHERE vendor='microsoft'")):
            return False
        years = history_years(conn)
        month = next_month(index, latest_months(conn), datetime.now(UTC), years,
                           policy(conn, "microsoft").generation)
    if not month:
        return False
    try:
        current = datetime.now(UTC)
        previous = current.replace(day=1) - timedelta(days=1)
        sync_discovered(engine, month, index, rows,
                        live_publication=month_order(month) >= (previous.year, previous.month),
                        allow_new=month_order(month)[0] >= current.year - years + 1)
    except ValueError:
        pass  # Attempt recorded; other releases remain eligible.
    return True


def coverage_status(conn: Connection) -> tuple[int, int]:
    current = index_current(conn)
    if not current:
        return 0, 0
    index = current.coverage_details["index"]
    prior = latest_months(conn)
    wanted = wanted_months(index, prior, datetime.now(UTC), history_years(conn))
    generation = policy(conn, "microsoft").generation
    confirmed = sum(1 for month in wanted if month in prior
                    and prior[month].status == "COMPLETE"
                    and prior[month].coverage_details.get("vendor_updated") == index[month]
                    and (prior[month].coverage_details.get("product_generation") or 0) == generation)
    return confirmed, len(wanted)
