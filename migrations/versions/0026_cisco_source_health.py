"""Persist Cisco IOS XE source health alongside Fortinet RSS runs."""

import sqlalchemy as sa
from alembic import op

revision = "0026_cisco_source_health"
down_revision = "0025_entra_session_username"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_ingestion_source", "ingestion_runs", type_="check")
    op.drop_constraint("ck_ingestion_status", "ingestion_runs", type_="check")
    op.create_check_constraint("ck_ingestion_source", "ingestion_runs",
                               "source IN ('FORTINET_CURRENT_RSS', 'CISCO_IOS_XE')")
    op.create_check_constraint("ck_ingestion_status", "ingestion_runs",
                               "status IN ('COMPLETE', 'PARTIAL', 'FAILED', 'PENDING')")
    op.add_column("ingestion_runs", sa.Column("pending_count", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("ingestion_runs", "pending_count")
    op.drop_constraint("ck_ingestion_source", "ingestion_runs", type_="check")
    op.drop_constraint("ck_ingestion_status", "ingestion_runs", type_="check")
    op.create_check_constraint("ck_ingestion_source", "ingestion_runs", "source = 'FORTINET_CURRENT_RSS'")
    op.create_check_constraint("ck_ingestion_status", "ingestion_runs",
                               "status IN ('COMPLETE', 'PARTIAL', 'FAILED')")
