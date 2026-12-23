"""Opaque server-side sessions for future OIDC flow.

Revision ID: 0010_auth_sessions
Revises: 0009_outbox_delivery_state
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010_auth_sessions"
down_revision = "0009_outbox_delivery_state"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "auth_sessions",
        sa.Column("id_hash", sa.String(64), primary_key=True),
        sa.Column("principal_id", postgresql.UUID(as_uuid=True)),
        sa.Column("entra_tenant_id", postgresql.UUID(as_uuid=True)),
        sa.Column("csrf_hash", sa.String(64), nullable=False),
        sa.Column("oauth_state_hash", sa.String(64)),
        sa.Column("nonce", sa.String(256)),
        sa.Column("code_verifier", sa.String(128)),
        sa.Column("oauth_consumed_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("CURRENT_TIMESTAMP")),
    )
    op.create_index("ix_auth_sessions_expires_at", "auth_sessions", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_auth_sessions_expires_at", table_name="auth_sessions")
    op.drop_table("auth_sessions")
