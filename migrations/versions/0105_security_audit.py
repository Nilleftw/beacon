"""Bound local login failure and SMTP configuration audit events."""

from alembic import op

revision = "0105_security_audit"
down_revision = "0104_legacy_alert_high"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    DO $$
    DECLARE expression text;
    BEGIN
      SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
      WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
      IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
      ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
      EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
        'CHECK ((%s) OR action IN (%L,%L,%L,%L,%L))',expression,
        'LOGIN_FAILED','LOGIN_FAILURES_SUPPRESSED','SMTP_SETTINGS_CHANGE_REQUESTED',
        'SMTP_SETTINGS_CHANGED','SMTP_SETTINGS_CHANGE_FAILED');
    END $$;
    CREATE INDEX audit_local_login_failure_window ON public.audit_events(tenant_id,created_at)
        WHERE action IN ('LOGIN_FAILED','LOGIN_FAILURES_SUPPRESSED');
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup to preserve audit records.")
