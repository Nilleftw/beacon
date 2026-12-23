"""Converge main and the deployed Carbon directory pilot without re-stamping data."""

from alembic import op

revision = "0037_carbon_directory"
down_revision = ("0036_awaiting_verification", "0030_site_lifecycle")
branch_labels = None
depends_on = None

_MAIN = (
    "'SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', 'LOGIN_SUCCEEDED', "
    "'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
    "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED', 'ASSET_SOFTWARE_CORRECTED', "
    "'ASSET_TEAM_CHANGED', 'SITE_RENAMED', 'SITE_RETIRED', 'SITE_RESTORED', "
    "'ASSET_IDENTITY_CHANGED', 'ASSET_RETIRED', 'ASSET_RESTORED', "
    "'SITE_REMOVED', 'ASSET_REMOVED', 'ASSET_CUSTOMER_CHANGED'"
)


def upgrade() -> None:
    # Existing main databases have already run 0034 without the pilot codes.
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action", "audit_events",
        f"action IN ({_MAIN}, 'CUSTOMER_CREATED', 'CUSTOMER_RENAMED', 'SITE_DECOMMISSIONED', 'SITE_DELETED')",
    )


def downgrade() -> None:
    # Preserve the compatible CHECK at the two-parent point. Removing a
    # historical audit action from that point could discard pilot history.
    pass
