"""Scope pilot imports to the operator and the customers they created."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0039_pilot_import_scope"
down_revision = "0038_customer_import_identity"
branch_labels = None
depends_on = None

PRINCIPAL = "NULLIF(current_setting('fortiwatch.directory_principal_id', true), '')::uuid"


def upgrade() -> None:
    op.add_column("tenants", sa.Column("pilot_imported_by", postgresql.UUID(as_uuid=True), nullable=True))
    op.execute(f"""CREATE POLICY pilot_import_directory ON tenants FOR SELECT
                   USING (pilot_imported_by = {PRINCIPAL})""")
    op.execute(f"""CREATE POLICY pilot_import_directory ON sites FOR SELECT USING (
                      EXISTS (SELECT 1 FROM tenants WHERE tenants.id = sites.tenant_id
                              AND tenants.pilot_imported_by = {PRINCIPAL})
                  )""")


def downgrade() -> None:
    if op.get_bind().scalar(sa.text(
        "SELECT EXISTS(SELECT 1 FROM tenants WHERE pilot_imported_by IS NOT NULL)"
    )):
        raise RuntimeError("Preserve pilot customer access before downgrading.")
    op.execute("DROP POLICY pilot_import_directory ON sites")
    op.execute("DROP POLICY pilot_import_directory ON tenants")
    op.drop_column("tenants", "pilot_imported_by")
