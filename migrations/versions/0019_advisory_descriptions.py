"""Immutable official PSIRT HTML summaries linked to exact CSAF revisions.

Revision ID: 0019_advisory_descriptions
Revises: 0018_epss_snapshots
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0019_advisory_descriptions"
down_revision = "0018_epss_snapshots"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "advisory_descriptions",
        sa.Column("vendor", sa.String(40), primary_key=True),
        sa.Column("vendor_advisory_id", sa.String(64), primary_key=True),
        sa.Column("revision_sha256", sa.String(64), primary_key=True),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("source_url", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("raw_evidence", sa.LargeBinary(), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id", "revision_sha256"],
            ["advisory_revisions.vendor", "advisory_revisions.vendor_advisory_id",
             "advisory_revisions.content_sha256"],
            name="fk_description_revision",
        ),
        sa.CheckConstraint("length(content_sha256) = 64", name="ck_description_hash_length"),
        sa.CheckConstraint("length(summary) BETWEEN 20 AND 4000",
                           name="ck_description_summary_length"),
    )
    op.execute("""
        CREATE FUNCTION reject_description_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'advisory descriptions are immutable';
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("CREATE TRIGGER advisory_descriptions_immutable BEFORE UPDATE OR DELETE "
               "ON advisory_descriptions FOR EACH ROW EXECUTE FUNCTION reject_description_mutation()")


def downgrade() -> None:
    op.drop_table("advisory_descriptions")
    op.execute("DROP FUNCTION reject_description_mutation()")
