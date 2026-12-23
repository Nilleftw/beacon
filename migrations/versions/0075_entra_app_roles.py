"""Persist verified Entra app roles only in the authenticated session."""

import sqlalchemy as sa
from alembic import op

revision = "0075_entra_app_roles"
down_revision = "0074_account_notices"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("auth_sessions", sa.Column("entra_app_role", sa.String(20), nullable=True))
    op.create_check_constraint(
        "ck_auth_sessions_entra_app_role", "auth_sessions",
        "entra_app_role IS NULL OR (entra_app_role IN ('admin','analyst','viewer') "
        "AND entra_tenant_id IS NOT NULL AND entra_tenant_id <> '00000000-0000-0000-0000-000000000000'::uuid "
        "AND principal_id IS NOT NULL)",
    )
    for table in ("tenants", "sites"):
        op.execute(f"""CREATE POLICY entra_session_directory ON {table} FOR SELECT USING (
            EXISTS (SELECT 1 FROM auth_sessions AS s
              WHERE s.id_hash = NULLIF(current_setting('fortiwatch.directory_entra_session', true), '')
                AND s.principal_id =
                    NULLIF(current_setting('fortiwatch.directory_principal_id', true), '')::uuid
                AND s.entra_app_role IN ('admin','analyst','viewer')
                AND LEAST(s.expires_at, s.absolute_expires_at) > clock_timestamp())
        )""")


def downgrade() -> None:
    for table in ("sites", "tenants"):
        op.execute(f"DROP POLICY entra_session_directory ON {table}")
    op.drop_constraint("ck_auth_sessions_entra_app_role", "auth_sessions", type_="check")
    op.drop_column("auth_sessions", "entra_app_role")
