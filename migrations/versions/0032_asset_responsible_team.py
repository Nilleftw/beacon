"""Add optional tenant-owned operational team labels to assets."""

import sqlalchemy as sa
from alembic import op

revision = "0032_asset_responsible_team"
down_revision = "0031_cisco_ios_scope"
branch_labels = None
depends_on = None

PREVIOUS_ACTIONS = (
    "'SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', 'LOGIN_SUCCEEDED', "
    "'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
    "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED', 'ASSET_SOFTWARE_CORRECTED'"
)


def upgrade() -> None:
    # The deployed Carbon pilot added this same nullable column out of band.
    if not any(column["name"] == "responsible_team"
               for column in sa.inspect(op.get_bind()).get_columns("assets")):
        op.add_column("assets", sa.Column("responsible_team", sa.String(120), nullable=True))
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action", "audit_events",
        f"action IN ({PREVIOUS_ACTIONS}, 'ASSET_TEAM_CHANGED', 'CUSTOMER_RENAMED', "
        "'SITE_RENAMED', 'SITE_DECOMMISSIONED', 'SITE_RESTORED', 'SITE_DELETED')",
    )


def downgrade() -> None:
    # Do not silently delete audit events; removing their permitted action will
    # fail transactionally if assignments have already been recorded.
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events",
        f"action IN ({PREVIOUS_ACTIONS})")
    op.drop_column("assets", "responsible_team")
