"""Immutable shared FIRST EPSS lookup snapshots and scores.

Revision ID: 0018_epss_snapshots
Revises: 0017_kev_snapshots
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0018_epss_snapshots"
down_revision = "0017_kev_snapshots"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "epss_snapshots",
        sa.Column("sha256", sa.String(64), primary_key=True),
        sa.Column("source_url", sa.Text(), nullable=False),
        sa.Column("requested_cves", postgresql.JSONB(), nullable=False),
        sa.Column("raw_evidence", sa.LargeBinary(), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.CheckConstraint("length(sha256) = 64", name="ck_epss_snapshot_hash_length"),
    )
    op.create_table(
        "epss_scores",
        sa.Column("snapshot_sha256", sa.String(64), nullable=False),
        sa.Column("cve", sa.String(30), nullable=False),
        sa.Column("epss", sa.String(11), nullable=False),
        sa.Column("percentile", sa.String(11), nullable=False),
        sa.Column("score_date", sa.Date(), nullable=False),
        sa.ForeignKeyConstraint(["snapshot_sha256"], ["epss_snapshots.sha256"],
                                name="fk_epss_score_snapshot"),
        sa.PrimaryKeyConstraint("snapshot_sha256", "cve"),
    )
    op.execute("""
        CREATE FUNCTION reject_epss_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'EPSS snapshots and scores are immutable';
        END;
        $$ LANGUAGE plpgsql;
    """)
    for table in ("epss_scores", "epss_snapshots"):
        op.execute(f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE ON {table} "
                   "FOR EACH ROW EXECUTE FUNCTION reject_epss_mutation()")


def downgrade() -> None:
    op.drop_table("epss_scores")
    op.drop_table("epss_snapshots")
    op.execute("DROP FUNCTION reject_epss_mutation()")
