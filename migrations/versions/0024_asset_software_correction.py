"""Permit auditing CMDB software column corrections."""

from alembic import op

revision = "0024_asset_software_correction"
down_revision = "0023_vendor_guidance_changed"
branch_labels = None
depends_on = None

PREVIOUS_ACTIONS = (
    "'SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', 'LOGIN_SUCCEEDED', "
    "'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
    "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED'"
)


def upgrade() -> None:
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events",
                               f"action IN ({PREVIOUS_ACTIONS}, 'ASSET_SOFTWARE_CORRECTED')")


def downgrade() -> None:
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events", f"action IN ({PREVIOUS_ACTIONS})")
