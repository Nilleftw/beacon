"""Allow grant-scoped workspace and site discovery for the MSP overview."""

from alembic import op

revision = "0027_msp_directory"
down_revision = "0026_cisco_source_health"
branch_labels = None
depends_on = None

PRINCIPAL = "NULLIF(current_setting('fortiwatch.directory_principal_id', true), '')::uuid"


def upgrade() -> None:
    op.execute(f"CREATE POLICY principal_directory ON principal_grants FOR SELECT "
               f"USING (principal_id = {PRINCIPAL})")
    for table, tenant_column in (("tenants", "id"), ("sites", "tenant_id")):
        op.execute(f"""
            CREATE POLICY msp_directory ON {table} FOR SELECT USING (
                EXISTS (SELECT 1 FROM principal_grants AS grants
                        WHERE grants.principal_id = {PRINCIPAL}
                          AND grants.tenant_id = {table}.{tenant_column})
                OR EXISTS (SELECT 1 FROM msp_grants AS grants
                           WHERE grants.principal_id = {PRINCIPAL})
            )
        """)


def downgrade() -> None:
    for table in ("sites", "tenants"):
        op.execute(f"DROP POLICY msp_directory ON {table}")
    op.execute("DROP POLICY principal_directory ON principal_grants")
