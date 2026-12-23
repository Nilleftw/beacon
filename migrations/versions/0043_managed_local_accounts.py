"""Add local account lifecycle beside configured bootstrap accounts."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY

revision = "0043_managed_local_accounts"
down_revision = "0042_long_site_code"
branch_labels = None
depends_on = None

_ACTIONS = (
    "SITE_CREATED ASSET_CREATED WORKFLOW_CHANGED LOGIN_SUCCEEDED LOGOUT_SUCCEEDED FINDINGS_EXPORTED "
    "NOTIFICATION_DELIVERED NOTIFICATION_FAILED ASSET_VERSION_CHANGED ASSET_SOFTWARE_CORRECTED "
    "ASSET_TEAM_CHANGED SITE_RENAMED SITE_RETIRED SITE_RESTORED ASSET_IDENTITY_CHANGED ASSET_RETIRED "
    "ASSET_RESTORED SITE_REMOVED ASSET_REMOVED ASSET_CUSTOMER_CHANGED CUSTOMER_CREATED CUSTOMER_RENAMED "
    "SITE_DECOMMISSIONED SITE_DELETED CUSTOMER_RETIRED CUSTOMER_RESTORED CUSTOMER_REMOVED SITE_ID_CHANGED"
)
_ACCOUNT_ACTIONS = "ACCOUNT_CREATED ACCOUNT_BLOCKED ACCOUNT_PASSWORD_RESET ACCOUNT_PASSWORD_CHANGED"
_PRINCIPAL = "NULLIF(current_setting('fortiwatch.directory_principal_id', true), '')::uuid"


def _audit_constraint(actions: str) -> None:
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    literals = ", ".join(f"'{action}'" for action in actions.split())
    op.create_check_constraint("ck_audit_action", "audit_events", f"action IN ({literals})")


def upgrade() -> None:
    op.create_table(
        "managed_local_accounts",
        sa.Column("principal_id", sa.Uuid(), primary_key=True),
        sa.Column("username", sa.String(80), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(256), nullable=False),
        sa.Column("roles", ARRAY(sa.String(40)), nullable=False, server_default="{viewer}"),
        sa.CheckConstraint(
            "cardinality(roles) BETWEEN 1 AND 16 AND array_position(roles, NULL) IS NULL",
            name="ck_managed_local_roles",
        ),
        sa.Column("blocked_at", sa.DateTime(timezone=True)),
        sa.Column("temporary_until", sa.DateTime(timezone=True)),
        sa.CheckConstraint("""username COLLATE "C" ~ '^[a-z0-9_.-]{3,80}$'""",
                           name="ck_managed_local_username"),
    )
    op.create_table(
        "managed_local_roles",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("name", sa.String(80), unique=True, nullable=False),
        sa.Column("permissions", ARRAY(sa.String(40)), nullable=False),
        sa.CheckConstraint(
            "cardinality(permissions) BETWEEN 1 AND 2 AND array_position(permissions, NULL) IS NULL "
            "AND permissions <@ ARRAY['edit_devices','decommission_devices']::varchar[]",
            name="ck_managed_local_permissions",
        ),
    )
    for table in ("tenants", "sites"):
        op.execute(f"""
            CREATE POLICY managed_local_directory ON {table} FOR SELECT USING (
                EXISTS (SELECT 1 FROM managed_local_accounts
                        WHERE principal_id = {_PRINCIPAL}
                          AND blocked_at IS NULL AND temporary_until IS NULL)
            )
        """)
    _audit_constraint(f"{_ACTIONS} {_ACCOUNT_ACTIONS} ACCOUNT_ROLES_CHANGED ACCOUNT_ROLE_CREATED")


def downgrade() -> None:
    populated = op.get_bind().scalar(sa.text(
        "SELECT EXISTS (SELECT 1 FROM managed_local_accounts UNION ALL SELECT 1 FROM managed_local_roles)"
    ))
    if populated:
        raise RuntimeError("Preserve managed account identities before downgrading.")
    _audit_constraint(_ACTIONS)
    for table in ("sites", "tenants"):
        op.execute(f"DROP POLICY managed_local_directory ON {table}")
    op.drop_table("managed_local_roles")
    op.drop_table("managed_local_accounts")
