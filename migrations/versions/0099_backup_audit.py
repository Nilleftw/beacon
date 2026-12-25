"""Audit online backup requests and retrieval attempts."""

from alembic import op

revision = "0099_backup_audit"
down_revision = "0098_entra_session_renewal"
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
        'CHECK ((%s) OR action IN (%L,%L,%L))',expression,
        'BACKUP_START_REQUESTED','BACKUP_DOWNLOAD_REQUESTED','BACKUP_CANCEL_REQUESTED');
    END $$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified backup to preserve audit records.")
