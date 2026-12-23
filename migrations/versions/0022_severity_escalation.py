"""Permit exact-CVE vendor severity escalation notices.

Revision ID: 0022_severity_escalation
Revises: 0021_outbox_asset_fingerprint
"""

from __future__ import annotations

from alembic import op

revision = "0022_severity_escalation"
down_revision = "0021_outbox_asset_fingerprint"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_outbox_event_type", "notification_outbox", type_="check")
    op.create_check_constraint("ck_outbox_event_type", "notification_outbox",
                               "event_type IN ('NEW_AFFECTED', 'REOPENED_AFFECTED', "
                               "'SEVERITY_ESCALATED')")


def downgrade() -> None:
    op.drop_constraint("ck_outbox_event_type", "notification_outbox", type_="check")
    op.create_check_constraint("ck_outbox_event_type", "notification_outbox",
                               "event_type IN ('NEW_AFFECTED', 'REOPENED_AFFECTED')")
