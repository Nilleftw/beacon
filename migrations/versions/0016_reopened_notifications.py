"""Allow deduplicated reopened finding notifications.

Revision ID: 0016_reopened_notifications
Revises: 0015_local_login_attempts
"""

from __future__ import annotations

from alembic import op

revision = "0016_reopened_notifications"
down_revision = "0015_local_login_attempts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_outbox_event_type", "notification_outbox", type_="check")
    op.create_check_constraint("ck_outbox_event_type", "notification_outbox",
                               "event_type IN ('NEW_AFFECTED', 'REOPENED_AFFECTED')")


def downgrade() -> None:
    op.drop_constraint("ck_outbox_event_type", "notification_outbox", type_="check")
    op.create_check_constraint("ck_outbox_event_type", "notification_outbox",
                               "event_type IN ('NEW_AFFECTED')")
