"""Lease and retry state for tenant notification outbox.

Revision ID: 0009_outbox_delivery_state
Revises: 0008_audit_events
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0009_outbox_delivery_state"
down_revision = "0008_audit_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_outbox_status", "notification_outbox", type_="check")
    op.create_check_constraint("ck_outbox_status", "notification_outbox",
                               "status IN ('PENDING', 'RUNNING', 'DELIVERED', 'FAILED')")
    op.add_column("notification_outbox", sa.Column("lease_until", sa.DateTime(timezone=True)))
    op.add_column("notification_outbox", sa.Column(
        "next_attempt_at", sa.DateTime(timezone=True), nullable=False,
        server_default=sa.text("CURRENT_TIMESTAMP")))
    op.add_column("notification_outbox", sa.Column("last_error_type", sa.String(120)))


def downgrade() -> None:
    op.drop_column("notification_outbox", "last_error_type")
    op.drop_column("notification_outbox", "next_attempt_at")
    op.drop_column("notification_outbox", "lease_until")
    op.drop_constraint("ck_outbox_status", "notification_outbox", type_="check")
    op.create_check_constraint("ck_outbox_status", "notification_outbox",
                               "status IN ('PENDING', 'DELIVERED', 'FAILED')")
