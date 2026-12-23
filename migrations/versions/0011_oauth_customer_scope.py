"""Bind the customer selected for login to server-side OAuth state.

Revision ID: 0011_oauth_customer_scope
Revises: 0010_auth_sessions
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0011_oauth_customer_scope"
down_revision = "0010_auth_sessions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("auth_sessions", sa.Column(
        "selected_customer_tenant_id", postgresql.UUID(as_uuid=True), nullable=True,
    ))


def downgrade() -> None:
    op.drop_column("auth_sessions", "selected_customer_tenant_id")
