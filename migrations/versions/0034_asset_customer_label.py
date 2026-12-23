"""Add optional customer labels without changing tenants or physical sites."""

import sqlalchemy as sa
from alembic import op

revision = "0034_asset_customer_label"
down_revision = "0033_inventory_retirement"
branch_labels = None
depends_on = None

_ACTIONS = (
    "'SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', 'LOGIN_SUCCEEDED', "
    "'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
    "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED', 'ASSET_SOFTWARE_CORRECTED', "
    "'ASSET_TEAM_CHANGED', 'SITE_RENAMED', 'SITE_RETIRED', 'SITE_RESTORED', "
    "'ASSET_IDENTITY_CHANGED', 'ASSET_RETIRED', 'ASSET_RESTORED', 'SITE_REMOVED', 'ASSET_REMOVED'"
)


def upgrade() -> None:
    op.add_column("assets", sa.Column("customer_name", sa.String(120), nullable=True))
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action", "audit_events", f"action IN ({_ACTIONS}, 'ASSET_CUSTOMER_CHANGED', "
        "'CUSTOMER_RENAMED', 'SITE_DECOMMISSIONED', 'SITE_DELETED')",
    )


def downgrade() -> None:
    # Preserve recorded changes rather than silently dropping their audit events.
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events", f"action IN ({_ACTIONS})")
    op.drop_column("assets", "customer_name")
