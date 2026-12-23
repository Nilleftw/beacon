"""Store immutable Fortinet ratings independently of PSIRT summary validation."""

import sqlalchemy as sa
from alembic import op

revision = "0046_fortinet_rating_evidence"
down_revision = "0045_inventory_model_catalogue"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "fortinet_rating_evidence",
        sa.Column("vendor", sa.String(40), primary_key=True),
        sa.Column("vendor_advisory_id", sa.String(64), primary_key=True),
        sa.Column("revision_sha256", sa.String(64), primary_key=True),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("source_url", sa.Text(), nullable=False),
        sa.Column("raw_evidence", sa.LargeBinary(), nullable=False),
        sa.Column("field", sa.String(20), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id", "revision_sha256"],
            ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
             "advisory_revisions.content_sha256"],
        ),
        sa.CheckConstraint("field IN ('severity', 'cvss_base_score')"),
        sa.CheckConstraint("vendor = 'fortinet' AND length(content_sha256) = 64"),
    )
    op.execute("CREATE TRIGGER fortinet_rating_evidence_immutable BEFORE UPDATE OR DELETE "
               "ON fortinet_rating_evidence FOR EACH ROW EXECUTE FUNCTION reject_description_mutation()")


def downgrade() -> None:
    op.drop_table("fortinet_rating_evidence")
