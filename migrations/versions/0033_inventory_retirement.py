"""Add optional retirement timestamps; all existing inventory remains active."""

import sqlalchemy as sa
from alembic import op

revision = "0033_inventory_retirement"
down_revision = "0032_asset_responsible_team"
branch_labels = None
depends_on = None

_ACTIONS = (
    "'SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', 'LOGIN_SUCCEEDED', "
    "'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
    "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED', 'ASSET_SOFTWARE_CORRECTED', 'ASSET_TEAM_CHANGED'"
)


def upgrade() -> None:
    # An existing Carbon pilot may already have active/retired site timestamps.
    if not any(column["name"] == "retired_at" for column in sa.inspect(op.get_bind()).get_columns("sites")):
        op.add_column("sites", sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("assets", sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True))

    op.execute("""
        CREATE FUNCTION fortiwatch_check_active_asset_site() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
        DECLARE closed_at timestamptz;
        BEGIN
            IF NEW.retired_at IS NOT NULL THEN RETURN NEW; END IF;
            SELECT retired_at INTO closed_at FROM public.sites
            WHERE tenant_id = NEW.tenant_id AND id = NEW.site_id FOR SHARE;
            IF closed_at IS NOT NULL THEN
                RAISE EXCEPTION 'site is retired' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END $$
    """)
    op.execute("""
        CREATE TRIGGER check_active_asset_site
        BEFORE INSERT OR UPDATE OF tenant_id, site_id, retired_at ON assets
        FOR EACH ROW EXECUTE FUNCTION fortiwatch_check_active_asset_site()
    """)
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events",
                               f"action IN ({_ACTIONS}, 'SITE_RENAMED', 'SITE_RETIRED', 'SITE_RESTORED', "
                               "'ASSET_IDENTITY_CHANGED', 'ASSET_RETIRED', 'ASSET_RESTORED', "
                               "'SITE_REMOVED', 'ASSET_REMOVED', 'CUSTOMER_RENAMED', "
                               "'SITE_DECOMMISSIONED', 'SITE_DELETED')")

    # Additional guard for any role already holding DELETE. This does not grant it.
    for table in ("sites", "assets"):
        op.execute(f"CREATE POLICY require_retirement_for_delete ON {table} AS RESTRICTIVE "
                   "FOR DELETE USING (retired_at IS NOT NULL)")


def downgrade() -> None:
    for table in ("sites", "assets"):
        op.execute(f"DROP POLICY require_retirement_for_delete ON {table}")
    op.execute("DROP TRIGGER check_active_asset_site ON assets")
    op.execute("DROP FUNCTION fortiwatch_check_active_asset_site()")
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint("ck_audit_action", "audit_events", f"action IN ({_ACTIONS})")
    # Do not silently restore retired inventory during rollback.
    for table in ("sites", "assets"):
        op.execute(f"""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM {table} WHERE retired_at IS NOT NULL) THEN
                    RAISE EXCEPTION 'Cannot remove retirement state while retired inventory exists';
                END IF;
            END $$;
        """)
        op.drop_column(table, "retired_at")
