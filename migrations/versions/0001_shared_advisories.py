"""Create immutable shared vendor advisory revisions.

Revision ID: 0001_shared_advisories
Revises:
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_shared_advisories"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "advisories",
        sa.Column("vendor", sa.String(length=40), nullable=False),
        sa.Column("vendor_advisory_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False,
        ),
        sa.PrimaryKeyConstraint("vendor", "vendor_advisory_id"),
    )
    op.create_table(
        "advisory_revisions",
        sa.Column("vendor", sa.String(length=40), nullable=False),
        sa.Column("vendor_advisory_id", sa.String(length=64), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("source_url", sa.Text(), nullable=False),
        sa.Column("raw_evidence", sa.LargeBinary(), nullable=False),
        sa.Column("parse_status", sa.String(length=20), nullable=False),
        sa.Column("issues", postgresql.JSONB(), nullable=False),
        sa.Column(
            "imported_at", sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False,
        ),
        sa.CheckConstraint("length(content_sha256) = 64", name="ck_advisory_revision_hash_length"),
        sa.CheckConstraint("parse_status IN ('INCOMPLETE', 'PARSE_FAILED')", name="ck_revision_parse_status"),
        sa.ForeignKeyConstraint(
            ["vendor", "vendor_advisory_id"],
            ["advisories.vendor", "advisories.vendor_advisory_id"],
            name="fk_advisory_revision_identity",
        ),
        sa.PrimaryKeyConstraint("vendor", "vendor_advisory_id", "content_sha256"),
    )
    op.execute("""
        CREATE FUNCTION reject_advisory_revision_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'advisory revisions are immutable';
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE TRIGGER advisory_revision_immutable
        BEFORE UPDATE OR DELETE ON advisory_revisions
        FOR EACH ROW EXECUTE FUNCTION reject_advisory_revision_mutation();
    """)


def downgrade() -> None:
    op.drop_table("advisory_revisions")
    op.execute("DROP FUNCTION reject_advisory_revision_mutation()")
    op.drop_table("advisories")
