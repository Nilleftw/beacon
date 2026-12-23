"""Attach official PSIRT evidence to exact current Fortinet revisions."""

from __future__ import annotations

import argparse
import hashlib

from sqlalchemy import Engine, select

from fortiwatch.advisory_revisions import advisory_revision_order
from fortiwatch.csaf import ADVISORY_ID
from fortiwatch.cvrf import CVRF_URL_PREFIX
from fortiwatch.db import AdvisoryDescription, AdvisoryRevision
from fortiwatch.fortinet_detail import parse_summary, parse_vendor_ratings
from fortiwatch.fortinet_history import published_csaf_link, published_cvrf_link
from fortiwatch.importer import engine_from_env, import_advisory_description
from fortiwatch.source_sync import Fetcher, fetch_official


def backfill_rating_evidence(
    engine: Engine, advisory_id: str, *, apply: bool = False, fetch: Fetcher = fetch_official,
) -> str:
    if not ADVISORY_ID.fullmatch(advisory_id):
        raise ValueError("invalid Fortinet advisory ID")
    with engine.connect() as connection:
        revision = connection.execute(select(
            AdvisoryRevision.source_url, AdvisoryRevision.content_sha256,
        ).where(
            AdvisoryRevision.vendor == "fortinet", AdvisoryRevision.vendor_advisory_id == advisory_id,
        ).order_by(*advisory_revision_order()).limit(1)).one_or_none()
        if revision is None:
            return "NO_REVISION"
        exists = connection.scalar(select(AdvisoryDescription.content_sha256).where(
            AdvisoryDescription.vendor == "fortinet", AdvisoryDescription.vendor_advisory_id == advisory_id,
            AdvisoryDescription.revision_sha256 == revision.content_sha256,
        ))
    if exists:
        return "ALREADY_PRESENT"
    url = f"https://fortiguard.fortinet.com/psirt/{advisory_id}"
    html = fetch(url, "detail")
    parse_summary(html, url)
    if parse_vendor_ratings(html, url) == (None, None):
        return "NO_EXPLICIT_RATINGS"
    cvrf = revision.source_url.startswith(CVRF_URL_PREFIX)
    published_link = published_cvrf_link if cvrf else published_csaf_link
    if published_link(html, advisory_id) != revision.source_url:
        return "SOURCE_LINK_MISMATCH"
    evidence = fetch(revision.source_url, "cvrf" if cvrf else "csaf")
    if hashlib.sha256(evidence).hexdigest() != revision.content_sha256:
        return "REVISION_MISMATCH"
    if not apply:
        return "WOULD_ATTACH"
    return ("ATTACHED" if import_advisory_description(
        engine, advisory_id, revision.content_sha256, html, url,
    ) else "ALREADY_PRESENT")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("advisory_ids", nargs="+")
    parser.add_argument("--apply", action="store_true", help="Persist validated evidence (default: dry run)")
    args = parser.parse_args()
    if not 1 <= len(args.advisory_ids) <= 50 or len(set(args.advisory_ids)) != len(args.advisory_ids):
        parser.error("provide 1–50 distinct Fortinet advisory IDs")
    engine = engine_from_env()
    failed = False
    try:
        for advisory_id in args.advisory_ids:
            try:
                status = backfill_rating_evidence(engine, advisory_id, apply=args.apply)
            except (OSError, ValueError) as exc:
                status = type(exc).__name__
                failed = True
            if status in {"NO_REVISION", "SOURCE_LINK_MISMATCH", "REVISION_MISMATCH"}:
                failed = True
            print(f"{advisory_id}: {status}")
    finally:
        engine.dispose()
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
