"""Persistent local login throttling.

Revision ID: 0015_local_login_attempts
Revises: 0014_asset_version_observations
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0015_local_login_attempts"
down_revision = "0014_asset_version_observations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "local_login_attempts",
        sa.Column("username", sa.String(80), primary_key=True),
        sa.Column("failures", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True)),
        sa.CheckConstraint("failures >= 0", name="ck_local_login_failures"),
    )


def downgrade() -> None:
    op.drop_table("local_login_attempts")
