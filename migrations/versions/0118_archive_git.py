"""Persist verified Git archive generation, replay cursors and recovery requests."""

from alembic import op

revision = "0118_archive_git"
down_revision = "0117_vendor_products"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE cve_selection
            ADD COLUMN archive_git_commit text CHECK (archive_git_commit ~ '^[0-9a-f]{40}$'),
            ADD COLUMN archive_git_cache text,
            ADD COLUMN archive_git_parse_failures jsonb NOT NULL DEFAULT '[]'::jsonb
                CHECK (jsonb_typeof(archive_git_parse_failures)='array'),
            ADD COLUMN archive_git_missing_ids jsonb NOT NULL DEFAULT '[]'::jsonb
                CHECK (jsonb_typeof(archive_git_missing_ids)='array');
        ALTER TABLE cve_archive_download
            ADD COLUMN git_commit text CHECK (git_commit ~ '^[0-9a-f]{40}$'),
            ADD COLUMN git_tree text CHECK (git_tree ~ '^[0-9a-f]{40}$'),
            ADD COLUMN git_cache text,
            ADD COLUMN recovery_requested integer NOT NULL DEFAULT 0 CHECK (recovery_requested >= 0),
            ADD COLUMN recovery_completed integer NOT NULL DEFAULT 0
                CHECK (recovery_completed >= 0 AND recovery_completed <= recovery_requested),
            ADD COLUMN automatic_recovery_at timestamptz,
            ADD COLUMN error_code text
                CHECK (error_code IN ('transport','integrity','continuity','capacity'));
        DO $$
        DECLARE expression text;
        BEGIN
          SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
          WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
          IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
          ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
          EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
            'CHECK ((%s) OR action=%L)', expression, 'CVE_ARCHIVE_RESYNC_REQUESTED');
        END $$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
