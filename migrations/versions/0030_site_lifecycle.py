"""Recognize the deployed pilot's directory lifecycle revision.

The alternate pilot did not have main's asset-product migrations. On databases
that already installed main inventory retirement, this branch has no DDL to
replay. A database stamped with this revision skips this upgrade normally.
"""

import sqlalchemy as sa
from alembic import op

revision = "0030_site_lifecycle"
down_revision = "0029_advisory_dates"
branch_labels = None
depends_on = None

_ACTIONS = (
    "'SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', 'LOGIN_SUCCEEDED', "
    "'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
    "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED', 'ASSET_SOFTWARE_CORRECTED'"
)


def upgrade() -> None:
    if any(column["name"] == "retired_at" for column in sa.inspect(op.get_bind()).get_columns("sites")):
        return
    op.add_column("sites", sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True))
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action", "audit_events",
        f"action IN ({_ACTIONS}, 'CUSTOMER_RENAMED', 'SITE_RENAMED', 'SITE_DECOMMISSIONED', "
        "'SITE_RESTORED', 'SITE_DELETED')",
    )


def downgrade() -> None:
    # Main owns the shared column after 0033. Never drop it from both branches.
    inspector = sa.inspect(op.get_bind())
    if any(column["name"] == "retired_at" for column in inspector.get_columns("assets")):
        return
    if not any(column["name"] == "retired_at" for column in inspector.get_columns("sites")):
        return
    if op.get_bind().scalar(sa.text("SELECT EXISTS (SELECT 1 FROM sites WHERE retired_at IS NOT NULL)")):
        raise RuntimeError("Preserve recorded site retirement state before downgrading.")
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events", f"action IN ({_ACTIONS})")
    op.drop_column("sites", "retired_at")
