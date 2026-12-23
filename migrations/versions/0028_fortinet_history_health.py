"""Persist coverage and progress for Fortinet historical catalog sweeps."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0028_fortinet_history_health"
down_revision = "0027_msp_directory"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_ingestion_source", "ingestion_runs", type_="check")
    op.create_check_constraint(
        "ck_ingestion_source", "ingestion_runs",
        "source IN ('FORTINET_CURRENT_RSS', 'CISCO_IOS_XE', 'FORTINET_HISTORY')",
    )
    op.add_column("ingestion_runs", sa.Column("coverage_details", JSONB, nullable=True))


def downgrade() -> None:
    op.execute("DELETE FROM ingestion_runs WHERE source = 'FORTINET_HISTORY'")
    op.drop_column("ingestion_runs", "coverage_details")
    op.drop_constraint("ck_ingestion_source", "ingestion_runs", type_="check")
    op.create_check_constraint(
        "ck_ingestion_source", "ingestion_runs", "source IN ('FORTINET_CURRENT_RSS', 'CISCO_IOS_XE')",
    )
