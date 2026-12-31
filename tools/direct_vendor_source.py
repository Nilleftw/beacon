"""Bounded direct public vendor advisory replay within the catalog worker.

These authoritative documents are not CVE List archive revisions. All raw
source bytes stay immutable; product selection only gates new imports.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Protocol
from uuid import uuid4

import httpx
from sqlalchemy import Engine, func, select, text
from sqlalchemy.dialects.postgresql import insert

from beacon import hpe_aruba
from beacon.db import Advisory, AdvisoryProductScope, AdvisoryRevision, IngestionRun
from beacon.source_settings import history_cutoff_year
from beacon.vendor_products import policy
from tools.cvelist_lab import SourcePaused

SOURCES = {"netgate": "NETGATE_NATIVE", "hpe": "HPE_NATIVE"}
MAX_DOCUMENTS = 2_000
MAX_BYTES = 2 * 1024**2
MAX_TOTAL_BYTES = 128 * 1024**2
INTERVAL = timedelta(hours=1)
RETRY = timedelta(minutes=15)


class Document(Protocol):
    @property
    def id(self) -> str: ...
    @property
    def url(self) -> str: ...
    @property
    def digest(self) -> str: ...
    @property
    def title(self) -> str: ...
    @property
    def announced(self) -> date: ...
    @property
    def updated(self) -> date: ...
    @property
    def products(self) -> frozenset[str]: ...
    @property
    def cves(self) -> tuple[str, ...]: ...


@dataclass(frozen=True)
class Summary:
    id: str
    url: str
    announced: date | None
    updated: date | None
    observation: str | None = None


class SourceSummary(Protocol):
    @property
    def id(self) -> str: ...
    @property
    def url(self) -> str: ...
    @property
    def announced(self) -> date | None: ...
    @property
    def updated(self) -> date | None: ...


@dataclass(frozen=True)
class ImportResult:
    saved: int
    eligible: bool
    conflict: bool = False


def import_document(engine: Engine, vendor: str, document: Document, raw: bytes,
                    cutoff: int, generation: int, *, live_initial: str | None = None,
                    live_epoch: datetime | None = None) -> ImportResult:
    if (vendor not in SOURCES or not 1 <= len(document.id) <= 64
            or hashlib.sha256(raw).hexdigest() != document.digest or len(raw) > MAX_BYTES
            or not isinstance(document.announced, date) or not isinstance(document.updated, date)):
        raise ValueError("Invalid direct vendor advisory evidence")
    with engine.begin() as conn:
        if not conn.scalar(text("SELECT enabled FROM cve_selection WHERE vendor=:vendor FOR SHARE"),
                           {"vendor": vendor}):
            raise SourcePaused
        selection = policy(conn, vendor)
        if selection.generation != generation or history_cutoff_year(conn) != cutoff:
            raise SourcePaused
        conn.execute(select(func.pg_advisory_xact_lock(
            0x44495245, func.hashtext(vendor + ':' + document.id))))
        prior = conn.execute(select(
            AdvisoryRevision.content_sha256, AdvisoryRevision.source_url, AdvisoryRevision.updated_date,
            AdvisoryProductScope.products,
        ).outerjoin(AdvisoryProductScope,
                    (AdvisoryProductScope.vendor == AdvisoryRevision.vendor)
                    & (AdvisoryProductScope.vendor_advisory_id == AdvisoryRevision.vendor_advisory_id)
                    & (AdvisoryProductScope.revision_sha256 == AdvisoryRevision.content_sha256),
        ).where(AdvisoryRevision.vendor == vendor, AdvisoryRevision.vendor_advisory_id == document.id)
            .order_by(AdvisoryRevision.imported_at.desc(), AdvisoryRevision.content_sha256.desc())
            .limit(1)).mappings().one_or_none()
        # A recognized but deliberately out-of-scope bulletin need not have
        # usable date metadata. Never import it unless previously retained.
        if prior is None and not document.products:
            return ImportResult(0, False)
        if document.updated < document.announced:
            raise ValueError("Invalid direct vendor advisory dates")
        eligible = bool(document.products) and document.announced.year >= cutoff
        eligible = eligible and selection.includes(vendor, document.products)
        if prior is None and not eligible:
            return ImportResult(0, False)
        if prior is not None:
            if prior["source_url"] != document.url:
                return ImportResult(0, False, True)
            if prior["content_sha256"] == document.digest:
                return ImportResult(0, eligible)
            if prior["updated_date"] is not None and prior["updated_date"] > document.updated:
                return ImportResult(0, False, True)
            # Reappearance of an older retained hash does not reorder immutable
            # prior evidence. Same-day previously unseen revisions from the
            # verified current source may legitimately correct each other.
            if conn.scalar(select(AdvisoryRevision.content_sha256).where(
                AdvisoryRevision.vendor == vendor, AdvisoryRevision.vendor_advisory_id == document.id,
                AdvisoryRevision.content_sha256 == document.digest,
            )):
                return ImportResult(0, False, True)
        created = conn.execute(insert(Advisory).values(
            vendor=vendor, vendor_advisory_id=document.id).on_conflict_do_nothing()
            .returning(Advisory.vendor_advisory_id)).scalar_one_or_none()
        inserted = conn.execute(insert(AdvisoryRevision).values(
            vendor=vendor, vendor_advisory_id=document.id, content_sha256=document.digest,
            raw_evidence=raw, source_url=document.url, parse_status="INCOMPLETE",
            issues=["DIRECT_VENDOR_EVIDENCE"],
            published_date=document.announced, updated_date=document.updated,
        ).on_conflict_do_nothing())
        if not inserted.rowcount:
            return ImportResult(0, False, True)
        # Prior identities keep affected findings visible after a scope correction.
        identities = set(document.products) | set(prior["products"] or [] if prior else [])
        conn.execute(insert(AdvisoryProductScope).values(
            vendor=vendor, vendor_advisory_id=document.id, revision_sha256=document.digest,
            products=sorted(identities), review_reason="DIRECT_VENDOR_EVIDENCE",
        ).on_conflict_do_nothing())
        if (created is not None and prior is None and eligible and live_initial is not None
                and live_epoch is not None and conn.scalar(text("""
                    SELECT enabled AND enabled_changed_at=:epoch FROM cve_selection WHERE vendor=:vendor
                """), {"vendor": vendor, "epoch": live_epoch})):
            from beacon.live_publications import record_live_publication

            record_live_publication(conn, vendor, document.id, live_initial,
                                    "HPE_CURRENT" if vendor == "hpe" else "NETGATE_CURRENT")
        return ImportResult(1, eligible)


def _direct_live_initial(vendor: str, document: Document, previous: datetime) -> str | None:
    now = datetime.now(UTC)
    if vendor == "netgate":
        # Netgate signs the calendar Announced date, not an instant. The prior
        # verified discovery did not contain this ID. Subscriber eligibility
        # must independently require that the subscription predates this day.
        if previous.astimezone(UTC).date() <= document.announced <= now.date():
            return document.announced.isoformat()
        return None
    precise = getattr(document, "published", None)
    if (isinstance(precise, datetime) and precise.tzinfo is not None
            and any((precise.hour, precise.minute, precise.second, precise.microsecond))
            and previous < precise <= now):
        return precise.isoformat()
    return None


Discover = Callable[[int, Callable[[str], bytes]], Sequence[SourceSummary]]
Parse = Callable[[bytes, str], Document]
Allowed = Callable[[str], bool]


def synchronize(engine: Engine, vendor: str, discover: Discover, parse: Parse, allowed: Allowed,
                *, force: bool = False, transport: httpx.BaseTransport | None = None) -> bool:
    """One public source check; no network when paused or before the next due check."""
    if vendor not in SOURCES:
        raise ValueError("Unknown direct vendor source")
    parameters = {"vendor": vendor, "source": SOURCES[vendor]}
    with engine.begin() as conn:
        row = conn.execute(text("""
            SELECT enabled,ready,enabled_changed_at,archive_cutoff_year,archive_product_generation,
                archive_current_ids
            FROM cve_selection WHERE vendor=:vendor
        """), parameters).mappings().one()
        if not row["enabled"]:
            return False
        cutoff, selection = history_cutoff_year(conn), policy(conn, vendor)
        previous_run = conn.execute(text("""
            SELECT status,completed_at,coverage_details FROM ingestion_runs WHERE source=:source
            ORDER BY completed_at DESC,id DESC LIMIT 1
        """), parameters).mappings().one_or_none()
        changed = (row["archive_cutoff_year"] != cutoff
                   or row["archive_product_generation"] != selection.generation)
        prior_details = previous_run["coverage_details"] or {} if previous_run else {}
        hpe_parser_changed = (vendor == "hpe" and
                              prior_details.get("parser_revision") != hpe_aruba.MATCHER_REVISION)
        changed = changed or hpe_parser_changed
        # Index timestamps are hints, not immutable source truth. Netgate has
        # published a revised signed advisory without updating the index date.
        last_full = prior_details.get("last_full_verified_at")
        last_checked = prior_details.get("last_full_checked_at") if vendor == "hpe" else last_full
        try:
            full_due = (not isinstance(last_checked, str)
                        or datetime.fromisoformat(last_checked) + timedelta(days=1) <= datetime.now(UTC))
        except (ValueError, TypeError):
            full_due = True
        reenabled = not row["ready"] and previous_run and previous_run["status"] == "COMPLETE"
        full = changed or force or full_due or bool(reenabled) or (vendor != "hpe" and not row["ready"])
        if previous_run and not force:
            same_request = (prior_details.get("history_cutoff_year") == cutoff
                            and prior_details.get("product_generation") == selection.generation
                            and not hpe_parser_changed)
            reenabled = not row["ready"] and previous_run["status"] == "COMPLETE"
            if (not changed or same_request) and not reenabled:
                stable_partial = (vendor == "hpe" and previous_run["status"] == "PARTIAL"
                                  and prior_details.get("transient_failures") == 0)
                interval = INTERVAL if previous_run["status"] == "COMPLETE" or stable_partial else RETRY
                if previous_run["completed_at"] + interval > datetime.now(UTC):
                    return False
        # Only known, successfully indexed discovery boundaries can authorize a
        # newly observed publication. Older upgrades intentionally establish a
        # baseline first. A stable HPE partial index can have deterministic
        # vendor document faults without invalidating the verified listing.
        prior_ids = prior_details.get("discovered_ids")
        stable_partial = (previous_run and previous_run["status"] == "PARTIAL" and vendor == "hpe"
                          and prior_details.get("transient_failures") == 0
                          and prior_details.get("available") is not None)
        live_boundary = (
            previous_run["completed_at"]
            if previous_run and not force and not changed
            and (previous_run["status"] == "COMPLETE" or stable_partial)
            and not prior_details.get("paused")
            and previous_run["completed_at"] > row["enabled_changed_at"]
            and isinstance(prior_ids, list) and all(isinstance(value, str) for value in prior_ids)
            and prior_details.get("history_cutoff_year") == cutoff
            and prior_details.get("product_generation") == selection.generation
            else None
        )
        known_ids = set(prior_ids) if live_boundary is not None else set()
        run_id = uuid4()
        details = {"vendor": vendor, "source_kind": "direct", "history_cutoff_year": cutoff,
                   "product_generation": selection.generation, "last_full_verified_at": last_full,
                   "last_full_checked_at": last_checked}
        if vendor == "hpe":
            details["parser_revision"] = hpe_aruba.MATCHER_REVISION
        conn.execute(insert(IngestionRun).values(
            id=run_id, source=SOURCES[vendor], status="PENDING", discovered=0, attempted=0,
            imported=0, failure_count=0, limit_requested=MAX_DOCUMENTS, coverage_details=details))
        previous = {record["source_url"]: record for record in conn.execute(text("""
            SELECT DISTINCT ON (vendor_advisory_id) vendor_advisory_id,source_url,published_date,updated_date
            FROM advisory_revisions WHERE vendor=:vendor
            ORDER BY vendor_advisory_id,imported_at DESC,content_sha256 DESC
        """), parameters).mappings() if allowed(record["source_url"])}

    def keep_going() -> None:
        with engine.begin() as conn:
            if (not conn.scalar(text("SELECT enabled FROM cve_selection WHERE vendor=:vendor"), parameters)
                    or policy(conn, vendor).generation != selection.generation
                    or history_cutoff_year(conn) != cutoff):
                raise SourcePaused

    current: set[str] = set() if full else set(row["archive_current_ids"])
    discovered = attempted = imported = failures = conflicts = total_bytes = 0
    indexed = False
    transient_failures = 0
    observations: dict[str, dict[str, object]] = {}
    prior_observations = prior_details.get("observations", {}) if not full and vendor == "hpe" else {}
    try:
        with httpx.Client(timeout=httpx.Timeout(30, connect=10), follow_redirects=False,
                          trust_env=False, transport=transport) as client:
            def fetch(url: str) -> bytes:
                nonlocal total_bytes
                keep_going()
                if not allowed(url) or total_bytes >= MAX_TOTAL_BYTES:
                    raise ValueError("Unapproved direct vendor URL or transfer bound reached")
                with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as response:
                    response.raise_for_status()
                    if (response.status_code != 200
                            or response.headers.get("content-encoding", "identity") != "identity"):
                        raise ValueError("Unexpected direct vendor response")
                    data = bytearray()
                    for chunk in response.iter_bytes():
                        data.extend(chunk)
                        total_bytes += len(chunk)
                        if len(data) > MAX_BYTES or total_bytes > MAX_TOTAL_BYTES:
                            raise ValueError("Direct vendor transfer exceeds limit")
                    return bytes(data)

            entries = list(discover(cutoff, fetch))
            if not entries or len(entries) > MAX_DOCUMENTS:
                raise ValueError("Unexpected direct vendor discovery coverage")
            urls = {entry.url for entry in entries}
            discovered_ids = sorted({entry.id for entry in entries})
            if len(urls) != len(entries):
                raise ValueError("Duplicate direct vendor document URL")
            # Older retained HPE documents may not appear in the current-year
            # index discovery. Fetch the exact previously verified URLs, rather
            # than losing revision/correction coverage when narrowing history.
            entries.extend(Summary(prior["vendor_advisory_id"], url, prior["published_date"], None)
                           for url, prior in previous.items() if url not in urls and prior["published_date"]
                           and prior["published_date"].year < cutoff and allowed(url))
            if len(entries) > MAX_DOCUMENTS:
                raise ValueError("Too many direct vendor source documents")
            planned = [entry for entry in entries if entry.announced is None or entry.announced.year >= cutoff
                       or entry.url in previous]
            # Absence from the advertised current-window index is unresolved;
            # never retract the old evidence or declare an inventory device safe.
            absent = {prior["vendor_advisory_id"] for url, prior in previous.items() if url not in urls
                      and (prior["published_date"] is None or prior["published_date"].year >= cutoff)}
            conflicts += len(absent)
            current -= absent
            discovered = len(planned)
            for entry in planned:
                keep_going()
                old = previous.get(entry.url)
                token = getattr(entry, "observation", None) if vendor == "hpe" else None
                observed = prior_observations.get(entry.url)
                if token and isinstance(observed, dict) and observed.get("token") == token:
                    observations[entry.url] = observed
                    failures += int(observed.get("failure", False))
                    conflicts += int(observed.get("conflict", False))
                    continue
                if (not full and old and entry.updated and old["updated_date"]
                        and entry.updated <= old["updated_date"]
                        and entry.updated < datetime.now(UTC).date()):
                    continue
                attempted += 1
                try:
                    raw = fetch(entry.url)
                except SourcePaused:
                    raise
                except (ValueError, OSError, httpx.HTTPError):
                    failures += 1
                    transient_failures += 1
                    if old:
                        current.discard(old["vendor_advisory_id"])
                    continue
                try:
                    doc = parse(raw, entry.url)
                    if (doc.url != entry.url or doc.id != entry.id
                            or entry.announced is not None and entry.announced != doc.announced):
                        raise ValueError("Direct vendor document index disagreement")
                    initial = (_direct_live_initial(vendor, doc, live_boundary)
                               if live_boundary is not None and doc.id not in known_ids
                               and old is None and entry.url in urls else None)
                    result = import_document(
                        engine, vendor, doc, raw, cutoff, selection.generation,
                        live_initial=initial, live_epoch=row["enabled_changed_at"],
                    )
                    if result.conflict:
                        conflicts += 1
                    if result.eligible:
                        current.add(doc.id)
                    else:
                        current.discard(doc.id)
                    imported += result.saved
                    if token:
                        observations[entry.url] = {"token": token, "failure": False,
                                                   "conflict": result.conflict}
                except SourcePaused:
                    raise
                except (ValueError, OSError, httpx.HTTPError):
                    failures += 1
                    if token:
                        observations[entry.url] = {"token": token, "failure": True, "conflict": False}
                    else:
                        transient_failures += 1
                    if old:
                        current.discard(old["vendor_advisory_id"])
            indexed = True
    except SourcePaused:
        with engine.begin() as conn:
            conn.execute(text("""
                UPDATE ingestion_runs SET status='PARTIAL',completed_at=now(),discovered=:discovered,
                    attempted=:attempted,imported=:imported,coverage_details=CAST(:details AS jsonb)
                WHERE id=:id
            """), {"id": run_id, "discovered": discovered, "attempted": attempted, "imported": imported,
                     "details": json.dumps({**details, "paused": True})})
        return False
    except (ValueError, OSError, httpx.HTTPError):
        failures += 1
        transient_failures += 1
    # Keep prior available counts if discovery itself failed; a successful
    # bounded index scan can publish partial verified counts without erasure.
    with engine.begin() as conn:
        if (not conn.scalar(text("SELECT enabled FROM cve_selection WHERE vendor=:vendor FOR SHARE"),
                            parameters) or policy(conn, vendor).generation != selection.generation
                or history_cutoff_year(conn) != cutoff):
            conn.execute(text("""UPDATE ingestion_runs SET status='PARTIAL',completed_at=now(),
                coverage_details=CAST(:details AS jsonb) WHERE id=:id"""),
                         {"id": run_id, "details": json.dumps({**details, "paused": True})})
            return False
        status = "FAILED" if not indexed else "PARTIAL" if failures or conflicts else "COMPLETE"
        if indexed:
            details["discovered_ids"] = discovered_ids
            conn.execute(text("""
                UPDATE cve_selection SET ready=:ready,available=:available,
                    archive_cutoff_year=:cutoff,archive_product_generation=:generation,
                    archive_current_ids=CAST(:current AS jsonb)
                WHERE vendor=:vendor AND enabled
            """), {**parameters, "ready": status == "COMPLETE", "available": len(current), "cutoff": cutoff,
                     "generation": selection.generation, "current": json.dumps(sorted(current))})
        else:
            conn.execute(text("UPDATE cve_selection SET ready=false WHERE vendor=:vendor"), parameters)
        if vendor == "hpe":
            # Directory metadata is only an hourly hint. Every document is
            # fetched again daily even if the vendor listing is unchanged.
            # Retain known partial errors while allowing transient requests to retry.
            details["observations"] = observations if indexed else prior_observations
            details["transient_failures"] = transient_failures
            if full and indexed:
                details["last_full_checked_at"] = datetime.now(UTC).isoformat()
        if status == "COMPLETE" and full:
            details["last_full_verified_at"] = datetime.now(UTC).isoformat()
        conn.execute(text("""
            UPDATE ingestion_runs SET status=:status,completed_at=now(),discovered=:discovered,
                attempted=:attempted,imported=:imported,failure_count=:failures,
                coverage_details=CAST(:details AS jsonb) WHERE id=:id
        """), {"id": run_id, "status": status, "discovered": discovered, "attempted": attempted,
                 "imported": imported, "failures": failures + conflicts,
                 "details": json.dumps({**details, "available": len(current) if indexed else None,
                                        "unresolved_records": conflicts})})
    return indexed


def synchronize_netgate(engine: Engine, *, force: bool = False,
                        transport: httpx.BaseTransport | None = None) -> bool:
    from beacon.netgate import official_advisory_url
    from beacon.netgate_advisories import INDEX_URL, parse_advisory, parse_index

    return synchronize(engine, "netgate", lambda _cutoff, fetch: parse_index(fetch(INDEX_URL)),
                       parse_advisory, lambda url: url == INDEX_URL or official_advisory_url(url) == url,
                       force=force, transport=transport)
