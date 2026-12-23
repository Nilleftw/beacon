"""Shared current-source run health without customer data.

Revision ID: 0006_ingestion_runs
Revises: 0005_notification_outbox
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006_ingestion_runs"
down_revision = "0005_notification_outbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ingestion_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("source", sa.String(40), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("discovered", sa.Integer(), nullable=False),
        sa.Column("attempted", sa.Integer(), nullable=False),
        sa.Column("imported", sa.Integer(), nullable=False),
        sa.Column("failure_count", sa.Integer(), nullable=False),
        sa.Column("limit_requested", sa.Integer(), nullable=False),
        sa.Column("error_type", sa.String(120), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True),
                  server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.CheckConstraint("source = 'FORTINET_CURRENT_RSS'", name="ck_ingestion_source"),
        sa.CheckConstraint("status IN ('COMPLETE', 'PARTIAL', 'FAILED')",
                           name="ck_ingestion_status"),
    )


def downgrade() -> None:
    op.drop_table("ingestion_runs")
