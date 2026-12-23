"""Index only closed Cisco IOS/IOS XE family evidence."""

import sqlalchemy as sa
from alembic import op

from fortiwatch.cisco_product_scope import derive_cisco_scope
from fortiwatch.db import AdvisoryProductScope

revision = "0031_cisco_ios_scope"
down_revision = "0030_product_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_scope_fortinet", "advisory_product_scopes", type_="check")
    op.create_check_constraint("ck_scope_indexed_vendor", "advisory_product_scopes",
                               "vendor IN ('fortinet', 'cisco')")
    conn = op.get_bind()
    query = sa.text("""
        SELECT vendor_advisory_id, content_sha256, raw_evidence
        FROM advisory_revisions WHERE vendor='cisco'
    """)
    with conn.execute(query.execution_options(yield_per=32)) as result:
        for rows in result.partitions(32):
            records = []
            for advisory_id, digest, raw in rows:
                products = derive_cisco_scope(advisory_id, raw)
                if products is not None:
                    records.append({
                        "vendor": "cisco", "vendor_advisory_id": advisory_id,
                        "revision_sha256": digest, "products": products, "review_reason": None,
                    })
            if records:
                conn.execute(sa.insert(AdvisoryProductScope.__table__), records)


def downgrade() -> None:
    op.execute("DELETE FROM advisory_product_scopes WHERE vendor='cisco'")
    op.drop_constraint("ck_scope_indexed_vendor", "advisory_product_scopes", type_="check")
    op.create_check_constraint("ck_scope_fortinet", "advisory_product_scopes", "vendor = 'fortinet'")
