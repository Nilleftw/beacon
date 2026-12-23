"""Immutable shared CISA KEV snapshots and exact-CVE entries.

Revision ID: 0017_kev_snapshots
Revises: 0016_reopened_notifications
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0017_kev_snapshots"
down_revision = "0016_reopened_notifications"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "kev_snapshots",
        sa.Column("sha256", sa.String(64), primary_key=True),
        sa.Column("source_url", sa.Text(), nullable=False),
        sa.Column("catalog_version", sa.String(80), nullable=False),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("raw_evidence", sa.LargeBinary(), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.CheckConstraint("length(sha256) = 64", name="ck_kev_snapshot_hash_length"),
    )
    op.create_table(
        "kev_entries",
        sa.Column("snapshot_sha256", sa.String(64), nullable=False),
        sa.Column("cve", sa.String(30), nullable=False),
        sa.Column("date_added", sa.String(10), nullable=False),
        sa.Column("vendor", sa.Text(), nullable=False),
        sa.Column("product", sa.Text(), nullable=False),
        sa.Column("ransomware_use", sa.String(10), nullable=False),
        sa.ForeignKeyConstraint(["snapshot_sha256"], ["kev_snapshots.sha256"],
                                name="fk_kev_entry_snapshot"),
        sa.PrimaryKeyConstraint("snapshot_sha256", "cve"),
    )
    op.execute("""
        CREATE FUNCTION reject_kev_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'KEV snapshots and entries are immutable';
        END;
        $$ LANGUAGE plpgsql;
    """)
    for table in ("kev_entries", "kev_snapshots"):
        op.execute(f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE ON {table} "
                   "FOR EACH ROW EXECUTE FUNCTION reject_kev_mutation()")


def downgrade() -> None:
    op.drop_table("kev_entries")
    op.drop_table("kev_snapshots")
    op.execute("DROP FUNCTION reject_kev_mutation()")
