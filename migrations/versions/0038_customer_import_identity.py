"""Add optional customer code and customer-level CMDB identity."""

import sqlalchemy as sa
from alembic import op

revision = "0038_customer_import_identity"
down_revision = "0037_carbon_directory"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tenants", sa.Column("customer_code", sa.String(80), nullable=True))
    op.add_column("tenants", sa.Column("cmdb_id", sa.String(120), nullable=True))
    op.create_unique_constraint("uq_tenants_customer_code", "tenants", ["customer_code"])
    op.create_unique_constraint("uq_tenants_cmdb_id", "tenants", ["cmdb_id"])


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(
        "SELECT EXISTS(SELECT 1 FROM tenants WHERE customer_code IS NOT NULL OR cmdb_id IS NOT NULL)"
    )):
        raise RuntimeError("Preserve recorded customer references before downgrading.")
    op.drop_constraint("uq_tenants_cmdb_id", "tenants", type_="unique")
    op.drop_constraint("uq_tenants_customer_code", "tenants", type_="unique")
    op.drop_column("tenants", "cmdb_id")
    op.drop_column("tenants", "customer_code")
