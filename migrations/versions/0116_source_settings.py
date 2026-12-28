"""Persist advisory history policy and unify effective Microsoft module selection."""

from alembic import op

revision = "0116_source_settings"
down_revision = "0115_automatic_cve_archive"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE source_history_settings (
            singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
            years integer CHECK (years BETWEEN 1 AND 3)
        );
        INSERT INTO source_history_settings DEFAULT VALUES;
        UPDATE native_vendor_modules SET enabled=enabled AND
            (SELECT automatic_enabled FROM msrc_settings WHERE singleton)
        WHERE vendor='microsoft';
        DROP TABLE msrc_settings;
        DO $$
        DECLARE expression text;
        BEGIN
          SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
          WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
          IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
          ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
          EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
            'CHECK ((%s) OR action=%L)', expression, 'ADVISORY_HISTORY_CHANGED');
        END $$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
