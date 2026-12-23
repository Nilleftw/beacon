"""Add non-cascading customer lifecycle and independent team ownership."""
import sqlalchemy as sa
from alembic import op

revision = "0040_customer_lifecycle"
down_revision = "0039_pilot_import_scope"
branch_labels = None
depends_on = None

_MAIN = (
    "'SITE_CREATED', 'ASSET_CREATED', 'WORKFLOW_CHANGED', 'LOGIN_SUCCEEDED', "
    "'LOGOUT_SUCCEEDED', 'FINDINGS_EXPORTED', 'NOTIFICATION_DELIVERED', "
    "'NOTIFICATION_FAILED', 'ASSET_VERSION_CHANGED', 'ASSET_SOFTWARE_CORRECTED', "
    "'ASSET_TEAM_CHANGED', 'SITE_RENAMED', 'SITE_RETIRED', 'SITE_RESTORED', "
    "'ASSET_IDENTITY_CHANGED', 'ASSET_RETIRED', 'ASSET_RESTORED', "
    "'SITE_REMOVED', 'ASSET_REMOVED', 'ASSET_CUSTOMER_CHANGED'"
)


def upgrade() -> None:
    op.add_column("tenants", sa.Column("responsible_team", sa.String(120)))
    op.add_column("tenants", sa.Column("retired_at", sa.DateTime(timezone=True)))
    op.add_column("tenants", sa.Column("deleted_at", sa.DateTime(timezone=True)))
    op.create_check_constraint("ck_customer_deleted_requires_retired", "tenants",
                               "deleted_at IS NULL OR retired_at IS NOT NULL")
    op.execute("""
        CREATE FUNCTION fortiwatch_check_active_site_customer() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
        DECLARE closed timestamptz;
        BEGIN
            SELECT retired_at INTO closed FROM public.tenants WHERE id = NEW.tenant_id FOR SHARE;
            IF closed IS NOT NULL THEN
                RAISE EXCEPTION 'customer is retired' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END $$;
        CREATE TRIGGER check_active_site_customer
        BEFORE INSERT OR UPDATE OF tenant_id, retired_at ON sites
        FOR EACH ROW WHEN (NEW.retired_at IS NULL)
        EXECUTE FUNCTION fortiwatch_check_active_site_customer();
    """)
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action", "audit_events",
        f"action IN ({_MAIN}, 'CUSTOMER_CREATED', 'CUSTOMER_RENAMED', 'SITE_DECOMMISSIONED', "
        "'SITE_DELETED', 'CUSTOMER_RETIRED', 'CUSTOMER_RESTORED', 'CUSTOMER_REMOVED')",
    )


def downgrade() -> None:
    if op.get_bind().scalar(sa.text("""
        SELECT EXISTS (SELECT 1 FROM tenants WHERE responsible_team IS NOT NULL OR retired_at IS NOT NULL)
        OR EXISTS (SELECT 1 FROM audit_events WHERE action IN
                   ('CUSTOMER_RETIRED','CUSTOMER_RESTORED','CUSTOMER_REMOVED'))
    """)):
        raise RuntimeError("Preserve recorded customer lifecycle and audit before downgrading.")
    op.drop_constraint("ck_audit_action", "audit_events", type_="check")
    op.create_check_constraint(
        "ck_audit_action", "audit_events",
        f"action IN ({_MAIN}, 'CUSTOMER_CREATED', 'CUSTOMER_RENAMED', 'SITE_DECOMMISSIONED', 'SITE_DELETED')",
    )
    op.execute("DROP TRIGGER check_active_site_customer ON sites")
    op.execute("DROP FUNCTION fortiwatch_check_active_site_customer()")
    op.drop_constraint("ck_customer_deleted_requires_retired", "tenants", type_="check")
    for field in ("deleted_at", "retired_at", "responsible_team"):
        op.drop_column("tenants", field)
