"""Preserve original device observations when correcting assessed models."""

from importlib import import_module

import sqlalchemy as sa
from alembic import op

revision = "0047_device_model_corrections"
down_revision = "0046_fortinet_rating_evidence"
branch_labels = None
depends_on = None


def _audit_constraint(*, correction: bool) -> None:
    base = import_module("migrations.versions.0044_device_models")
    actions = base._ACTIONS + " " + base._NEW_ACTIONS + " DEVICE_MODEL_REPLACED DEVICE_MODEL_REMOVED"
    base._audit_constraint(actions + (" DEVICE_MODEL_CORRECTED" if correction else ""))


def upgrade() -> None:
    op.add_column("assets", sa.Column("observed_model", sa.String(80), nullable=True))
    _audit_constraint(correction=True)


def downgrade() -> None:
    connection = op.get_bind()
    if connection.scalar(sa.text("SELECT row_security_active('assets'::regclass)")):
        raise RuntimeError("A database owner with access to all device observations is required.")
    if connection.scalar(sa.text("SELECT EXISTS (SELECT 1 FROM assets WHERE observed_model IS NOT NULL)")):
        raise RuntimeError("Preserve corrected device observations before downgrading.")
    _audit_constraint(correction=False)
    op.drop_column("assets", "observed_model")
