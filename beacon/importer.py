"""Atomic, idempotent import of validated shared Fortinet advisory revisions."""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import date
from pathlib import Path
from typing import cast
from uuid import uuid4

from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from beacon.advisory_dates import AdvisoryDates, advisory_dates, csaf_dates
from beacon.advisory_revisions import advisory_revision_order, empty_fortinet_csaf
from beacon.csaf import EMPTY_VULNERABILITIES, MISSING_VULNERABILITIES, normalize_csaf
from beacon.cvrf import CVRF_URL_PREFIX, normalize_cvrf
from beacon.db import Advisory, AdvisoryDescription, AdvisoryProductScope, AdvisoryRevision, IngestionRun
from beacon.fortinet_detail import parse_summary
from beacon.product_scope import derive_fortinet_scope
from beacon.source_sync import Fetcher, fetch_official, store_raw, sync_current
from beacon.vendor_products import declared_fortinet_scope, policy, tracked, with_explicit_mentions


def engine_from_env() -> Engine:
    url = os.environ.get("BEACON_DATABASE_URL", "")
    if not url.startswith("postgresql+psycopg://"):
        raise ValueError("BEACON_DATABASE_URL must use postgresql+psycopg")
    return create_engine(url, pool_pre_ping=True)


def import_csaf(
    engine: Engine, raw: bytes, source_url: str, *, missing_only: bool = False, reconcile: bool = False,
    live_publication: bool = False,
) -> dict[str, object]:
    """Insert one immutable revision; never update or delete an earlier revision."""
    normalized = normalize_csaf(raw, source_url)
    advisory_id = cast(str, normalized["advisory_id"])
    digest = hashlib.sha256(raw).hexdigest()
    issues = cast(list[str], normalized["issues"])
    return _import_revision(
        engine, raw, source_url, advisory_id, digest, issues,
        release=_csaf_release(normalized),
        dates=csaf_dates(cast(dict[str, object], normalized["tracking"]), allow_naive=True),
        missing_only=missing_only, reconcile=reconcile,
        publication_initial=(cast(dict[str, object], normalized["tracking"]).get("initial_release_date")
                             if live_publication and not missing_only and not reconcile else None),
    )


def import_cvrf(engine: Engine, raw: bytes, source_url: str, *, reconcile: bool = False) -> dict[str, object]:
    advisory = normalize_cvrf(raw, source_url)
    if not advisory.vulnerabilities:
        raise ValueError("CVRF has no usable vulnerability entries")
    return _import_revision(engine, raw, source_url, advisory.advisory_id, advisory.sha256,
                            list(advisory.issues), release=_release_day(advisory.current_release_date),
                            dates=advisory_dates(advisory.initial_release_date, advisory.current_release_date,
                                                 allow_naive=True),
                            fallback=True, reconcile=reconcile)


def _release_day(value: object) -> date | None:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z?", value):
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def _csaf_release(normalized: dict[str, object]) -> date | None:
    tracking = cast(dict[str, object], normalized["tracking"])
    return _release_day(tracking.get("current_release_date"))


def _archived_release(raw: bytes, url: str) -> date | None:
    try:
        if url.startswith(CVRF_URL_PREFIX):
            return _release_day(normalize_cvrf(raw, url).current_release_date)
        return _csaf_release(normalize_csaf(raw, url))
    except (ValueError, RecursionError):
        return None


def _import_revision(
    engine: Engine, raw: bytes, source_url: str, advisory_id: str, digest: str, issues: list[str],
    *, release: date | None, dates: AdvisoryDates, missing_only: bool = False,
    fallback: bool = False, reconcile: bool = False, publication_initial: object = None,
) -> dict[str, object]:
    with engine.begin() as connection:
        # All Fortinet publication paths share a per-advisory transaction lock.
        # Row locks require UPDATE rights, which this immutable importer lacks.
        connection.execute(select(func.pg_advisory_xact_lock(0x46574657, func.hashtext(advisory_id))))
        scope = derive_fortinet_scope(advisory_id, source_url, raw)
        declared = (declared_fortinet_scope(raw) if not fallback and not
                    (EMPTY_VULNERABILITIES in issues or MISSING_VULNERABILITIES in issues) else None)
        if declared is not None:
            declared = with_explicit_mentions("fortinet", declared | set(scope.products), raw)
        if not (tracked(connection, "fortinet", advisory_id) or policy(connection, "fortinet").includes(
                "fortinet", declared if declared is not None else scope.products,
                complete=declared is not None or scope.review_reason is None)):
            return {"vendor": "fortinet", "advisory_id": advisory_id, "content_sha256": digest,
                    "new_revision": False, "parse_status": "INCOMPLETE", "issue_count": len(issues),
                    "product_excluded": True}
        inserted_advisory = connection.execute(
            insert(Advisory).values(vendor="fortinet", vendor_advisory_id=advisory_id)
            .on_conflict_do_nothing(index_elements=["vendor", "vendor_advisory_id"])
            .returning(Advisory.vendor_advisory_id)
        ).scalar_one_or_none()
        if inserted_advisory is not None and publication_initial is not None:
            from beacon.live_publications import record_live_publication
            record_live_publication(connection, "fortinet", advisory_id, publication_initial, "FORTINET_RSS")
        can_insert = not missing_only or inserted_advisory is not None
        retained_reason = None
        if inserted_advisory is None and (fallback or can_insert):
            current = connection.execute(select(
                AdvisoryRevision.content_sha256, AdvisoryRevision.source_url, AdvisoryRevision.raw_evidence,
            ).where(
                AdvisoryRevision.vendor == "fortinet",
                AdvisoryRevision.vendor_advisory_id == advisory_id,
                AdvisoryRevision.parse_status == "INCOMPLETE",
                ~empty_fortinet_csaf(),
            ).order_by(*advisory_revision_order()).limit(1)).one_or_none()
            if current is not None and current.content_sha256 != digest:
                if fallback and (not reconcile or not current.source_url.startswith(CVRF_URL_PREFIX)):
                    can_insert = False
                    if reconcile:
                        retained_reason = "FALLBACK_RETAINED"
                else:
                    current_release = _archived_release(current.raw_evidence, current.source_url)
                    if release is not None and current_release is not None and release < current_release:
                        can_insert = False
                        retained_reason = "OLDER_REVISION"
                    elif ((release is None and current_release is not None)
                          or reconcile and (current_release is None or release == current_release)):
                        can_insert = False
                        retained_reason = "UNCONFIRMED_ORDER"
        if reconcile and (EMPTY_VULNERABILITIES in issues or MISSING_VULNERABILITIES in issues):
            raise ValueError("historical reconciliation requires usable evidence")
        if can_insert:
            inserted_digest = connection.execute(
                insert(AdvisoryRevision).values(
                    vendor="fortinet",
                    vendor_advisory_id=advisory_id,
                    content_sha256=digest,
                    source_url=source_url,
                    raw_evidence=raw,
                    parse_status="INCOMPLETE",
                    issues=issues, published_date=dates.published, updated_date=dates.updated,
                ).on_conflict_do_nothing(
                    index_elements=["vendor", "vendor_advisory_id", "content_sha256"]
                ).returning(AdvisoryRevision.content_sha256)
            ).scalar_one_or_none()
        else:
            inserted_digest = None
        if inserted_digest is not None:
            connection.execute(insert(AdvisoryProductScope).values(
                vendor="fortinet", vendor_advisory_id=advisory_id, revision_sha256=digest,
                products=scope.products, review_reason=scope.review_reason,
            ))
    return {
        "vendor": "fortinet",
        "advisory_id": advisory_id,
        "content_sha256": digest,
        "new_revision": inserted_digest is not None,
        "parse_status": "INCOMPLETE",
        "issue_count": len(issues),
        **({"retained_reason": retained_reason} if retained_reason else {}),
    }


def import_advisory_description(
    engine: Engine, advisory_id: str, revision_sha256: str, raw: bytes, source_url: str,
) -> bool:
    """Attach immutable official HTML Summary prose to one exact CSAF revision."""
    summary = parse_summary(raw, source_url)
    if source_url.rsplit("/", 1)[-1] != advisory_id:
        raise ValueError("PSIRT description/advisory identity mismatch")
    digest = hashlib.sha256(raw).hexdigest()
    with engine.begin() as connection:
        inserted = connection.execute(insert(AdvisoryDescription).values(
            vendor="fortinet", vendor_advisory_id=advisory_id,
            revision_sha256=revision_sha256, content_sha256=digest,
            source_url=source_url, summary=summary, raw_evidence=raw,
        ).on_conflict_do_nothing(
            index_elements=["vendor", "vendor_advisory_id", "revision_sha256"]
        ).returning(AdvisoryDescription.content_sha256)).scalar_one_or_none()
    return inserted is not None


def sync_current_to_db(
    engine: Engine, archive: Path, limit: int = 50, fetch: Fetcher = fetch_official,
    *, newest_first: bool = False,
) -> dict[str, object]:
    """Archive current source bytes, then import each validated revision."""
    if not 1 <= limit <= 50:
        raise ValueError("invalid current item limit")
    try:
        source = sync_current(archive, limit, fetch, newest_first=newest_first)
    except (OSError, ValueError, TimeoutError) as exc:
        with engine.begin() as connection:
            connection.execute(insert(IngestionRun).values(
                id=uuid4(), source="FORTINET_CURRENT_RSS", status="FAILED",
                discovered=0, attempted=0, imported=0, failure_count=1,
                limit_requested=limit, error_type=type(exc).__name__,
            ))
        raise
    imported: list[dict[str, object]] = []
    description_failures: list[dict[str, str]] = []
    description_imported = 0
    product_excluded = 0
    failures = cast(list[dict[str, str]], source["failures"]).copy()
    for item in cast(list[dict[str, object]], source["archived"]):
        advisory_id = cast(str, item["advisory_id"])
        digest = cast(str, item["sha256"])
        try:
            directory = archive / "csaf" / advisory_id
            raw = (directory / f"{digest}.json").read_bytes()
            metadata = json.loads((directory / f"{digest}.meta.json").read_bytes())
            if hashlib.sha256(raw).hexdigest() != digest:
                failures.append({"advisory_id": advisory_id, "stage": "ARCHIVE", "type": "HashMismatch"})
                continue
            if not isinstance(metadata, dict) or not isinstance(metadata.get("source_url"), str):
                raise ValueError("invalid archive metadata")
            result = import_csaf(engine, raw, metadata["source_url"], live_publication=True)
        except (ValueError, OSError, SQLAlchemyError, KeyError, TypeError) as exc:
            failures.append({"advisory_id": advisory_id, "stage": "IMPORT", "type": type(exc).__name__})
            continue
        if result.get("product_excluded"):
            product_excluded += 1
            continue
        if retained := result.get("retained_reason"):
            failures.append({"advisory_id": advisory_id, "stage": "IMPORT", "type": str(retained)})
            continue
        imported.append(result)
        with engine.begin() as connection:
            has_description = connection.scalar(select(AdvisoryDescription.content_sha256).where(
                AdvisoryDescription.vendor == "fortinet",
                AdvisoryDescription.vendor_advisory_id == advisory_id,
                AdvisoryDescription.revision_sha256 == digest,
            )) is not None
        if not has_description:
            try:
                detail_url = cast(str, item["advisory_url"])
                detail_raw = fetch(detail_url, "detail")
                parse_summary(detail_raw, detail_url)
                store_raw(archive, advisory_id, detail_url, detail_raw, "detail", "PARSED")
                if import_advisory_description(
                    engine, advisory_id, digest, detail_raw, detail_url,
                ):
                    description_imported += 1
            except (OSError, ValueError, TimeoutError, SQLAlchemyError, KeyError, TypeError,
                    UnicodeError, RecursionError) as exc:
                description_failures.append({"advisory_id": advisory_id,
                                             "stage": "DETAIL", "type": type(exc).__name__})
    status = "COMPLETE"
    if failures:
        status = "PARTIAL" if imported else "FAILED"
    with engine.begin() as connection:
        connection.execute(insert(IngestionRun).values(
            id=uuid4(), source="FORTINET_CURRENT_RSS",
            status=status,
            discovered=source["discovered"], attempted=source["attempted"],
            imported=len(imported), failure_count=len(failures),
            limit_requested=limit,
            coverage_details={"product_excluded": product_excluded} if product_excluded else None,
        ))
    return {
        "status": status,
        "feed_sha256": source["feed_sha256"],
        "discovered": source["discovered"],
        "attempted": source["attempted"],
        "archived_count": len(cast(list[dict[str, object]], source["archived"])),
        "imported": imported,
        "failures": failures,
        "description_imported": description_imported,
        "product_excluded": product_excluded,
        "description_failures": description_failures,
        "coverage": "CURRENT_RSS_ONLY",
    }
