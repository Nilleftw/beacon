"""Revision-bound family evidence, separate from software applicability."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import cast

from sqlalchemy import ColumnElement, Connection, SQLColumnExpression, func, literal, or_, select
from sqlalchemy.sql.selectable import ScalarSelect

from fortiwatch.advisory_revisions import advisory_revision_order
from fortiwatch.csaf import UPCOMING, normalize_csaf
from fortiwatch.cvrf import CVRF_URL_PREFIX, normalize_cvrf
from fortiwatch.cvrf_evidence import REVIEWED_CVRF_REVISIONS
from fortiwatch.db import Advisory, AdvisoryProductScope, AdvisoryRevision
from fortiwatch.fortinet import PRODUCTS
from fortiwatch.matching import SCOPE_INVENTORY_PRODUCTS, AssetSoftware, _outside_csaf_product_scope
from fortiwatch.software_identity import inventory_product, inventory_product_sql, inventory_vendor


@dataclass(frozen=True)
class ProductScope:
    products: list[str]
    review_reason: str | None


def derive_fortinet_scope(advisory_id: str, url: str, raw: bytes) -> ProductScope:
    """Expose known product identities even when a different product cannot be interpreted."""
    try:
        if url.startswith(CVRF_URL_PREFIX):
            cvrf = normalize_cvrf(raw, url)
            if cvrf.advisory_id != advisory_id:
                return ProductScope([], "SOURCE_UNREADABLE")
            cvrf_products = sorted({
                status.product.product for entry in cvrf.vulnerabilities for status in entry.statuses
                if status.product is not None
            })
            cvrf_reason = "PRODUCT_SCOPE_INCOMPLETE" if (
                cvrf.issues or (cvrf.advisory_id, cvrf.sha256) not in REVIEWED_CVRF_REVISIONS
            ) else None
            return ProductScope(cvrf_products, (cvrf_reason if cvrf_products else "NO_PRODUCT_EVIDENCE"))
        csaf = normalize_csaf(raw, url)
        if csaf["advisory_id"] != advisory_id:
            return ProductScope([], "SOURCE_UNREADABLE")
        entries = cast(list[dict[str, object]], csaf["entries"])
        products: set[str] = set()
        for entry in entries:
            for rule in cast(list[dict[str, object]], entry["rules"]):
                if isinstance(product := rule.get("product"), str):
                    products.add(product)
                elif rule.get("branch") is not None:
                    marker = UPCOMING.fullmatch(cast(str, rule["product_id"]))
                    if marker and marker[1] in PRODUCTS:
                        products.add(PRODUCTS[marker[1]][0])
        if not products:
            return ProductScope([], "NO_PRODUCT_EVIDENCE")
        reason = "PRODUCT_SCOPE_INCOMPLETE" if csaf["issues"] or any(
            not _outside_csaf_product_scope(csaf, AssetSoftware(family, ""))
            for family in SCOPE_INVENTORY_PRODUCTS - products
        ) else None
        return ProductScope(sorted(products), reason)
    except (ValueError, RecursionError):
        return ProductScope([], "SOURCE_UNREADABLE")


def latest_for_advisory() -> ScalarSelect[str]:
    return select(AdvisoryRevision.content_sha256).where(
        AdvisoryRevision.vendor == Advisory.vendor,
        AdvisoryRevision.vendor_advisory_id == Advisory.vendor_advisory_id,
    ).order_by(*advisory_revision_order()).limit(1).correlate(Advisory).scalar_subquery()


def has_product_scope(
    vendor: SQLColumnExpression[str], advisory_id: SQLColumnExpression[str],
    revision_sha: SQLColumnExpression[str],
) -> ColumnElement[bool]:
    return select(AdvisoryProductScope.revision_sha256).where(
        AdvisoryProductScope.vendor == vendor,
        AdvisoryProductScope.vendor_advisory_id == advisory_id,
        AdvisoryProductScope.revision_sha256 == revision_sha,
    ).correlate_except(AdvisoryProductScope).exists()


def eligible_product(
    vendor: SQLColumnExpression[str], advisory_id: SQLColumnExpression[str],
    revision_sha: SQLColumnExpression[str], product: SQLColumnExpression[str],
) -> ColumnElement[bool]:
    """Gate indexed sources before assessment. Missing index is not exclusion."""
    canonical = inventory_product_sql(vendor, product)
    excluded_pair = select(AdvisoryProductScope.revision_sha256).where(
        AdvisoryProductScope.vendor == vendor,
        AdvisoryProductScope.vendor_advisory_id == advisory_id,
        AdvisoryProductScope.revision_sha256 == revision_sha,
        ~AdvisoryProductScope.products.has_key(canonical),
    ).correlate_except(AdvisoryProductScope).exists()
    return ~excluded_pair


def is_indexed_candidate(connection: Connection, vendor: str, advisory_id: str,
                         digest: str, product: str) -> bool:
    products = connection.scalar(select(AdvisoryProductScope.products).where(
        AdvisoryProductScope.vendor == vendor,
        AdvisoryProductScope.vendor_advisory_id == advisory_id,
        AdvisoryProductScope.revision_sha256 == digest,
    ))
    return products is None or inventory_product(vendor, product) in products


def candidate_totals(connection: Connection, vendors: set[str]) -> dict[tuple[str, str | None], int]:
    """Fallback from exact family to vendor count for vendors not indexed here."""
    vendors = {inventory_vendor(vendor) for vendor in vendors}
    if not vendors:
        return {}
    totals: Counter[tuple[str, str | None]] = Counter()
    latest = latest_for_advisory()
    for vendor, products in connection.execute(select(
        Advisory.vendor, AdvisoryProductScope.products,
    ).outerjoin(AdvisoryProductScope, (Advisory.vendor == AdvisoryProductScope.vendor)
        & (Advisory.vendor_advisory_id == AdvisoryProductScope.vendor_advisory_id)
        & (latest == AdvisoryProductScope.revision_sha256)).where(Advisory.vendor.in_(vendors))):
        if products is None:
            totals[(vendor, None)] += 1
        else:
            totals.update((vendor, product) for product in products)
    return dict(totals)


def candidates_for_asset(totals: dict[tuple[str, str | None], int], vendor: str, product: str) -> int:
    vendor = inventory_vendor(vendor)
    return totals.get((vendor, None), 0) + totals.get(
        (vendor, inventory_product(vendor, product)), 0,
    )


def current_scope_review(connection: Connection, limit: int = 20, offset: int = 0) -> dict[str, object]:
    """Bounded advisory-level source queue; never expose or multiply across inventory."""
    latest = latest_for_advisory()
    base = select(
        Advisory.vendor_advisory_id.label("advisory_id"),
        func.coalesce(AdvisoryProductScope.review_reason, literal("SCOPE_NOT_INDEXED")).label("reason"),
    ).outerjoin(AdvisoryProductScope, (Advisory.vendor == AdvisoryProductScope.vendor)
        & (Advisory.vendor_advisory_id == AdvisoryProductScope.vendor_advisory_id)
        & (latest == AdvisoryProductScope.revision_sha256)).where(
            Advisory.vendor == "fortinet",
            or_(AdvisoryProductScope.review_reason.is_not(None),
                AdvisoryProductScope.revision_sha256.is_(None)),
        ).subquery()
    total = connection.scalar(select(func.count()).select_from(base))
    items = [dict(row) for row in connection.execute(
        select(base).order_by(base.c.advisory_id.desc()).limit(limit).offset(offset)
    ).mappings()]
    return {"total": total, "items": items}
