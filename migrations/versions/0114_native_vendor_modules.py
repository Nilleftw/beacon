"""Preserve existing native sources while permitting installation-wide pause."""

from alembic import op

revision = "0114_native_vendor_modules"
down_revision = "0113_catalog_pause"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE native_vendor_modules (
            vendor text PRIMARY KEY CHECK (vendor IN ('fortinet','cisco','microsoft')),
            enabled boolean NOT NULL DEFAULT true
        );
        INSERT INTO native_vendor_modules(vendor) VALUES ('fortinet'),('cisco'),('microsoft');
        DO $$
        DECLARE expression text;
        BEGIN
          SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
          WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
          IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
          ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
          EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
            'CHECK ((%s) OR action IN (%L,%L))', expression,
            'VENDOR_MODULE_ENABLED','VENDOR_MODULE_DISABLED');
        END $$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
