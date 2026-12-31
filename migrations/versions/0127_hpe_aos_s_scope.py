"""Extend exact HPE AOS-S family scope on retained immutable CSAF evidence."""

import json

from alembic import op
from sqlalchemy import Connection, text

from beacon import direct_vendor_evidence as direct

revision = "0127_hpe_aos_s_scope"
down_revision = "0126_ubiquiti_catalog_scope"
branch_labels = None
depends_on = None


def backfill(conn: Connection) -> None:
    """Owner-only additive scope repair; never alter evidence or saved selection."""
    rows = conn.execute(text("""
        SELECT s.vendor_advisory_id,s.revision_sha256,s.products,r.raw_evidence,r.source_url
        FROM advisory_product_scopes s JOIN advisory_revisions r
          ON (s.vendor,s.vendor_advisory_id,s.revision_sha256) =
             (r.vendor,r.vendor_advisory_id,r.content_sha256)
        WHERE s.vendor='hpe'
    """)).mappings()
    for row in rows:
        products = row["products"]
        if (not isinstance(products, list) or not all(isinstance(p, str) for p in products)
                or "aos-s" in products):
            continue
        try:
            doc = direct.read("hpe", bytes(row["raw_evidence"]), row["source_url"],
                              expected_digest=row["revision_sha256"], expected_id=row["vendor_advisory_id"])
        except direct.SOURCE_ERRORS:
            # Missing/corrupt/ambiguous historical bytes remain unresolved.
            continue
        if not doc.scope_complete or "aos-s" not in doc.products:
            continue
        conn.execute(text("""
            UPDATE advisory_product_scopes SET products=CAST(:products AS jsonb)
            WHERE vendor='hpe' AND vendor_advisory_id=:id AND revision_sha256=:sha
        """), {"id": row["vendor_advisory_id"], "sha": row["revision_sha256"],
                "products": json.dumps(sorted(set(products) | {"aos-s"}))})


def upgrade() -> None:
    backfill(op.get_bind())


def downgrade() -> None:
    raise RuntimeError("Restore the verified pre-upgrade backup to downgrade.")
