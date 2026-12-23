"""Extend immutable audit events to security and delivery actions.

Revision ID: 0012_audit_actions
Revises: 0011_oauth_customer_scope
"""

from __future__ import annotations

from alembic import op

revision = "0012_audit_actions"
down_revision = "0011_oauth_customer_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events",
                               "action IN ('SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', "
                               "'LOGIN_SUCCEEDED', 'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', "
                               "'NOTIFICATION_DELIVERED', "
                               "'NOTIFICATION_FAILED')")


def downgrade() -> None:
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events",
                               "action IN ('SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED')")
