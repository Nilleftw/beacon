"""Backfill catalog entries without rewriting device observations."""
from importlib import import_module

import sqlalchemy as sa
from alembic import op

revision = "0045_inventory_model_catalogue"
down_revision = "0044_device_models"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from fortiwatch.device_models import recorded_model

    for table in ("device_models", "device_model_names"):
        op.add_column(table, sa.Column(
            "inventory_only", sa.Boolean(), nullable=False, server_default=sa.false(),
        ))
    previous = import_module("migrations.versions.0044_device_models")
    previous._audit_constraint(previous._ACTIONS + " " + previous._NEW_ACTIONS
                               + " DEVICE_MODEL_REPLACED DEVICE_MODEL_REMOVED")
    conn = op.get_bind()
    if conn.scalar(sa.text("SELECT row_security_active('assets'::regclass)")):
        raise RuntimeError("Inventory model backfill needs a migration role that can read every tenant.")
    labels = conn.execute(sa.text(
        "SELECT DISTINCT vendor, product, model FROM assets WHERE model IS NOT NULL AND btrim(model) <> '' "
        "ORDER BY vendor, product, model"
    )).all()
    for vendor, product, model in labels:
        if model.isprintable():
            recorded_model(conn, vendor, product, model)


def downgrade() -> None:
    conn = op.get_bind()
    if conn.scalar(sa.text(
        "SELECT EXISTS (SELECT 1 FROM audit_events WHERE action IN "
        "('DEVICE_MODEL_REPLACED', 'DEVICE_MODEL_REMOVED') OR "
        "(action = 'DEVICE_MODEL_RENAMED' AND object_id IN "
        "(SELECT id FROM device_models WHERE inventory_only)))"
    )):
        raise RuntimeError("Preserve model catalogue changes before downgrading.")
    conn.execute(sa.text("DELETE FROM device_model_names WHERE inventory_only"))
    conn.execute(sa.text("DELETE FROM device_models WHERE inventory_only"))
    previous = import_module("migrations.versions.0044_device_models")
    previous._audit_constraint(previous._ACTIONS + " " + previous._NEW_ACTIONS)
    op.drop_column("device_model_names", "inventory_only")
    op.drop_column("device_models", "inventory_only")
