"""Add optional, customer-scoped Site IDs without changing site UUIDs."""

import sqlalchemy as sa
from alembic import op

revision = "0041_site_code"
down_revision = "0040_customer_lifecycle"
branch_labels = None
depends_on = None

_ACTIONS = (
    "'SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', 'LOGIN_SUCCEEDED', "
    "'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
    "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED', 'ASSET_SOFTWARE_CORRECTED', "
    "'ASSET_TEAM_CHANGED', 'SITE_RENAMED', 'SITE_RETIRED', 'SITE_RESTORED', "
    "'ASSET_IDENTITY_CHANGED', 'ASSET_RETIRED', 'ASSET_RESTORED', "
    "'SITE_REMOVED', 'ASSET_REMOVED', 'ASSET_CUSTOMER_CHANGED', 'CUSTOMER_CREATED', "
    "'CUSTOMER_RENAMED', 'SITE_DECOMMISSIONED', 'SITE_DELETED', "
    "'CUSTOMER_RETIRED', 'CUSTOMER_RESTORED', 'CUSTOMER_REMOVED'"
)


def upgrade() -> None:
    op.add_column("sites", sa.Column("site_code", sa.String(7), nullable=True))
    op.create_check_constraint("ck_site_code_format", "sites",
                               """site_code IS NULL OR site_code COLLATE "C" ~ '^[A-Z0-9]{1,7}$'""")
    op.create_unique_constraint("uq_site_code_in_tenant", "sites", ["tenant_id", "site_code"])
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action", "audit_events", f"action IN ({_ACTIONS}, 'SITE_ID_CHANGED')",
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text("""
        SELECT EXISTS (SELECT 1 FROM sites WHERE site_code IS NOT NULL)
        OR EXISTS (SELECT 1 FROM audit_events WHERE action = 'SITE_ID_CHANGED')
    """)):
        raise RuntimeError("Preserve recorded Site IDs and audit history before downgrading.")
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events", f"action IN ({_ACTIONS})")
    op.drop_constraint("uq_site_code_in_tenant", "sites", type_="unique")
    op.drop_constraint("ck_site_code_format", "sites", type_="check")
    op.drop_column("sites", "site_code")
