"""Persist installation-wide product selection and replay generations."""

from alembic import op

revision = "0117_vendor_products"
down_revision = "0116_source_settings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE vendor_product_settings (
            vendor text PRIMARY KEY CHECK (vendor IN
              ('fortinet','cisco','microsoft','palo_alto','ubiquiti','juniper')),
            products text[] CHECK (products IS NULL OR cardinality(products) BETWEEN 1 AND 64),
            generation integer NOT NULL DEFAULT 0 CHECK (generation >= 0)
        );
        INSERT INTO vendor_product_settings(vendor) VALUES
          ('fortinet'),('cisco'),('microsoft'),('palo_alto'),('ubiquiti'),('juniper');
        ALTER TABLE cve_selection ADD COLUMN archive_product_generation integer NOT NULL DEFAULT 0;
        ALTER TABLE vendor_catalog_snapshots ADD COLUMN product_generation integer NOT NULL DEFAULT 0;
        DO $$
        DECLARE expression text;
        BEGIN
          SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
          WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
          IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
          ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
          EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
            'CHECK ((%s) OR action=%L)', expression, 'VENDOR_PRODUCTS_CHANGED');
        END $$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
