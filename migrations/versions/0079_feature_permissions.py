"""Extend custom role permissions without removing legacy effective grants."""

from importlib import import_module

import sqlalchemy as sa
from alembic import op

revision = "0079_feature_permissions"
down_revision = "0078_backup_request_audit"
branch_labels = None
depends_on = None

PERMISSIONS = (
    "edit_devices",
    "decommission_devices",
    "legacy_viewer_read",
    "overview_read",
    "advisories_read",
    "customers_read",
    "devices_read",
    "firmware_read",
    "models_read",
    "settings_read",
    "audit_read",
    "advisories_write",
    "customers_write",
    "devices_write",
    "models_write",
    "reports_export",
)
old = import_module("migrations.versions.0071_admin_recovery")


def upgrade() -> None:
    op.drop_constraint("ck_managed_local_permissions", "managed_local_roles", type_="check")
    # Prior custom-only accounts implicitly inherited Viewer. Preserve that
    # behavior on the roles themselves, including future assignment of those roles.
    op.execute("UPDATE managed_local_roles SET permissions = array_append(permissions, 'legacy_viewer_read')")
    values = ",".join(f"'{value}'" for value in PERMISSIONS)
    op.create_check_constraint(
        "ck_managed_local_permissions",
        "managed_local_roles",
        f"cardinality(permissions) BETWEEN 1 AND {len(PERMISSIONS)} "
        "AND array_position(permissions, NULL) IS NULL "
        f"AND permissions <@ ARRAY[{values}]::varchar[]",
    )
    op.add_column(
        "managed_local_accounts",
        sa.Column("api_access", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.execute(
        "UPDATE managed_local_accounts SET api_access=true WHERE roles @> ARRAY['operator']::varchar[]"
    )
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action",
        "audit_events",
        old.old.PREVIOUS[:-1]
        + ", "
        + ", ".join(
            f"'{action}'"
            for action in (
                *old.actions,
                "ACCOUNT_TEAM_CHANGED",
                "BACKUP_REQUESTED",
                "ACCOUNT_API_ACCESS_CHANGED",
            )
        )
        + ")",
    )


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading permission policy.")
