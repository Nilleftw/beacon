"""Reindex exact reviewed Cisco advisories already stored by older installations."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import insert

from fortiwatch.cisco_product_scope import _REVIEWED_NON_FIREWALL_SCOPE, derive_cisco_scope
from fortiwatch.db import AdvisoryProductScope

revision = "0064_cisco_non_firewall_scope"
down_revision = "0063_managed_account_removal"
branch_labels = None
depends_on = None


def upgrade() -> None:
    conn = op.get_bind()
    query = sa.text("""
        SELECT raw_evidence FROM advisory_revisions
        WHERE vendor = 'cisco' AND vendor_advisory_id = :advisory AND content_sha256 = :digest
    """)
    for advisory, digest in _REVIEWED_NON_FIREWALL_SCOPE:
        raw = conn.scalar(query, {"advisory": advisory, "digest": digest})
        if raw is not None and (products := derive_cisco_scope(advisory, raw)) is not None:
            conn.execute(insert(AdvisoryProductScope).values(
                vendor="cisco", vendor_advisory_id=advisory, revision_sha256=digest,
                products=products, review_reason=None,
            ).on_conflict_do_nothing())


def downgrade() -> None:
    # Derived evidence is valid for both versions; retain it and all finding history.
    pass
