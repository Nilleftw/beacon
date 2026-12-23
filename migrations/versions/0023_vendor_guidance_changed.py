"""Permit matched Fortinet vendor guidance change notices.

Revision ID: 0023_vendor_guidance_changed
Revises: 0022_severity_escalation
"""

from __future__ import annotations

from alembic import op

revision = "0023_vendor_guidance_changed"
down_revision = "0022_severity_escalation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_outbox_event_type", "notification_outbox", type_="check")
    op.create_check_constraint("ck_outbox_event_type", "notification_outbox",
                               "event_type IN ('NEW_AFFECTED', 'REOPENED_AFFECTED', "
                               "'SEVERITY_ESCALATED', 'VENDOR_GUIDANCE_CHANGED')")


def downgrade() -> None:
    op.drop_constraint("ck_outbox_event_type", "notification_outbox", type_="check")
    op.create_check_constraint("ck_outbox_event_type", "notification_outbox",
                               "event_type IN ('NEW_AFFECTED', 'REOPENED_AFFECTED', "
                               "'SEVERITY_ESCALATED')")
