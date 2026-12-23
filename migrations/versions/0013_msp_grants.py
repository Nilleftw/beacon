"""Explicit global MSP administrator and analyst grants.

Revision ID: 0013_msp_grants
Revises: 0012_audit_actions
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0013_msp_grants"
down_revision = "0012_audit_actions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "msp_grants",
        sa.Column("principal_id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("role", sa.String(20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.CheckConstraint("role IN ('admin', 'analyst')", name="ck_msp_grant_role"),
    )


def downgrade() -> None:
    op.drop_table("msp_grants")
