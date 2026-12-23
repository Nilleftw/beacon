"""Rebuild missing latest Fortinet scope from archived revisions; no network access."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Sequence

from sqlalchemy import Engine, select
from sqlalchemy.dialects.postgresql import insert

from fortiwatch.advisory_revisions import advisory_revision_order
from fortiwatch.db import AdvisoryProductScope, AdvisoryRevision
from fortiwatch.importer import engine_from_env
from fortiwatch.product_scope import derive_fortinet_scope


def repair_fortinet_scope(
    engine: Engine, advisory_ids: Sequence[str], *, apply: bool = False,
) -> list[dict[str, object]]:
    ids = list(dict.fromkeys(advisory_ids))
    if not ids or len(ids) > 25 or any(not re.fullmatch(r"FG-IR-\d{2}-\d{3,4}", key)
                                       for key in ids):
        raise ValueError("specify 1–25 Fortinet advisory IDs")
    results: list[dict[str, object]] = []
    with engine.begin() as conn:
        for key in ids:
            row = conn.execute(select(
                AdvisoryRevision.content_sha256, AdvisoryRevision.source_url,
                AdvisoryRevision.raw_evidence, AdvisoryProductScope.revision_sha256,
            ).outerjoin(AdvisoryProductScope, (
                AdvisoryRevision.vendor == AdvisoryProductScope.vendor
            ) & (
                AdvisoryRevision.vendor_advisory_id == AdvisoryProductScope.vendor_advisory_id
            ) & (
                AdvisoryRevision.content_sha256 == AdvisoryProductScope.revision_sha256
            )).where(AdvisoryRevision.vendor == "fortinet",
                     AdvisoryRevision.vendor_advisory_id == key)
                .order_by(*advisory_revision_order()).limit(1)).one_or_none()
            if row is None:
                results.append({"advisory": key, "status": "NOT_FOUND"})
                continue
            if row.revision_sha256 is not None:
                results.append({"advisory": key, "status": "ALREADY_INDEXED"})
                continue
            scope = derive_fortinet_scope(key, row.source_url, row.raw_evidence)
            if not scope.products:
                results.append({"advisory": key, "status": "NO_PRODUCT_EVIDENCE"})
                continue
            state = "WOULD_REPAIR"
            if apply:
                inserted = conn.execute(insert(AdvisoryProductScope).values(
                    vendor="fortinet", vendor_advisory_id=key, revision_sha256=row.content_sha256,
                    products=scope.products, review_reason=scope.review_reason,
                ).on_conflict_do_nothing().returning(AdvisoryProductScope.revision_sha256))
                state = "REPAIRED" if inserted.scalar_one_or_none() else "ALREADY_INDEXED"
            results.append({"advisory": key, "status": state, "products": scope.products,
                            "review_reason": scope.review_reason})
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--advisory", required=True, action="append")
    parser.add_argument("--apply", action="store_true", help="insert missing index rows")
    args = parser.parse_args()
    engine = engine_from_env()
    try:
        try:
            print(json.dumps(repair_fortinet_scope(engine, args.advisory, apply=args.apply)))
        except ValueError as exc:
            parser.error(str(exc))
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
