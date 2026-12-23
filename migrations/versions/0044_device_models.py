"""Add the scoped shared device model catalogue."""
from uuid import UUID

import sqlalchemy as sa
from alembic import op

revision = "0044_device_models"
down_revision = "0043_managed_local_accounts"
branch_labels = None
depends_on = None

_ACTIONS = (
    "SITE_CREATED ASSET_CREATED WORKFLOW_CHANGED LOGIN_SUCCEEDED LOGOUT_SUCCEEDED FINDINGS_EXPORTED "
    "NOTIFICATION_DELIVERED NOTIFICATION_FAILED ASSET_VERSION_CHANGED ASSET_SOFTWARE_CORRECTED "
    "ASSET_TEAM_CHANGED SITE_RENAMED SITE_RETIRED SITE_RESTORED ASSET_IDENTITY_CHANGED ASSET_RETIRED "
    "ASSET_RESTORED SITE_REMOVED ASSET_REMOVED ASSET_CUSTOMER_CHANGED CUSTOMER_CREATED CUSTOMER_RENAMED "
    "SITE_DECOMMISSIONED SITE_DELETED CUSTOMER_RETIRED CUSTOMER_RESTORED CUSTOMER_REMOVED SITE_ID_CHANGED "
    "ACCOUNT_CREATED ACCOUNT_BLOCKED ACCOUNT_PASSWORD_RESET ACCOUNT_PASSWORD_CHANGED "
    "ACCOUNT_ROLES_CHANGED ACCOUNT_ROLE_CREATED"
)
_NEW_ACTIONS = "DEVICE_MODEL_ADDED DEVICE_MODEL_RENAMED"
_KEY = "lower(btrim(regexp_replace(name, '[[:space:]]+', ' ', 'g')))"


def _audit_constraint(actions: str) -> None:
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    literals = ", ".join(f"'{action}'" for action in actions.split())
    op.create_check_constraint("ck_audit_action", "audit_events", f"action IN ({literals})")


def upgrade() -> None:
    models = op.create_table(
        "device_models",
        sa.Column("vendor", sa.String(40), primary_key=True),
        sa.Column("family", sa.String(80), primary_key=True),
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("key", sa.String(80), sa.Computed(_KEY)),
        sa.UniqueConstraint("vendor", "family", "key", name="uq_device_model_canonical_name"),
    )
    names = op.create_table(
        "device_model_names",
        sa.Column("vendor", sa.String(40), primary_key=True),
        sa.Column("family", sa.String(80), primary_key=True),
        sa.Column("key", sa.String(80), sa.Computed(_KEY), primary_key=True),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("model_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["vendor", "family", "model_id"],
            ["device_models.vendor", "device_models.family", "device_models.id"],
            name="fk_device_model_name",
        ),
        sa.CheckConstraint("length(key) > 0", name="ck_nonempty_device_model_name"),
    )
    # Fortinet model-name provenance is documented in docs/SOURCES.md.
    for model_id, (name, aliases) in enumerate((
        ("FortiGate 90G", ("FG-90G", "FortiGate-90G")),
        ("FortiGate 91G", ("FG-91G", "FortiGate-91G")),
        ("FortiGate VM", ("FortiGate-VM",)),
        ("FortiGate 30D", ("FG-30D", "FortiGate-30D")),
    ), 1):
        stable_id = UUID(int=model_id)
        op.bulk_insert(models, [{"vendor": "fortinet", "family": "FortiGate", "id": stable_id, "name": name}])
        op.bulk_insert(names, [
            {"vendor": "fortinet", "family": "FortiGate", "model_id": stable_id, "name": alias}
            for alias in (name, *aliases)
        ])
    _audit_constraint(f"{_ACTIONS} {_NEW_ACTIONS}")


def downgrade() -> None:
    populated = op.get_bind().scalar(sa.text(
        "SELECT EXISTS (SELECT 1 FROM audit_events "
        "WHERE action IN ('DEVICE_MODEL_ADDED', 'DEVICE_MODEL_RENAMED'))"
    ))
    if populated:
        raise RuntimeError("Preserve the device model catalogue and its audit history before downgrading.")
    _audit_constraint(_ACTIONS)
    op.drop_table("device_model_names")
    op.drop_table("device_models")
