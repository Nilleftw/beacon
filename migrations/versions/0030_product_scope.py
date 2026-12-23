"""Index source product identity once per Fortinet revision."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

from fortiwatch.db import AdvisoryProductScope
from fortiwatch.product_scope import derive_fortinet_scope

revision = "0030_product_scope"
down_revision = "0029_advisory_dates"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "advisory_product_scopes",
        sa.Column("vendor", sa.String(40), primary_key=True),
        sa.Column("vendor_advisory_id", sa.String(64), primary_key=True),
        sa.Column("revision_sha256", sa.String(64), primary_key=True),
        sa.Column("products", JSONB, nullable=False),
        sa.Column("review_reason", sa.String(40)),
        sa.CheckConstraint("vendor = 'fortinet'", name="ck_scope_fortinet"),
        sa.ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id", "revision_sha256"],
            ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
             "advisory_revisions.content_sha256"], name="fk_scope_revision",
        ),
    )
    conn = op.get_bind()
    query = sa.text("""
        SELECT vendor, vendor_advisory_id, content_sha256, source_url, raw_evidence
        FROM advisory_revisions WHERE vendor='fortinet'
    """)
    with conn.execute(query.execution_options(yield_per=32)) as result:
        for rows in result.partitions(32):
            records = []
            for vendor, advisory_id, digest, url, raw in rows:
                scope = derive_fortinet_scope(advisory_id, url, raw)
                records.append({
                    "vendor": vendor, "vendor_advisory_id": advisory_id, "revision_sha256": digest,
                    "products": scope.products, "review_reason": scope.review_reason,
                })
            if records:
                conn.execute(sa.insert(AdvisoryProductScope.__table__), records)


def downgrade() -> None:
    op.drop_table("advisory_product_scopes")
