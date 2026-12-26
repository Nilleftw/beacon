"""Installation-wide local password throttling policy."""

from alembic import op

revision = "0106_login_protection"
down_revision = "0105_security_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE public.local_login_policy (
        singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
        failed_attempts integer NOT NULL DEFAULT 5 CHECK (failed_attempts BETWEEN 3 AND 10),
        initial_seconds integer NOT NULL DEFAULT 60 CHECK (initial_seconds BETWEEN 30 AND 300),
        maximum_minutes integer NOT NULL DEFAULT 15 CHECK (maximum_minutes BETWEEN 1 AND 60),
        CHECK (initial_seconds <= maximum_minutes * 60)
    );
    INSERT INTO public.local_login_policy DEFAULT VALUES;
    DO $$
    DECLARE expression text;
    BEGIN
      SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
      WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
      IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
      ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
      EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
        'CHECK ((%s) OR action = %L)',expression,'LOGIN_POLICY_CHANGED');
    END $$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup to preserve audit records.")
