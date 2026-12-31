"""Persist session policy and monotonically tighten existing authenticated sessions."""
from alembic import op

revision = "0123_session_policy"
down_revision = "0122_public_hardware_catalog"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE public.session_policy (
          singleton boolean PRIMARY KEY CHECK(singleton),
          idle_minutes integer NOT NULL CHECK(idle_minutes BETWEEN 5 AND 60),
          maximum_minutes integer NOT NULL CHECK(maximum_minutes BETWEEN 15 AND 1440),
          CHECK(idle_minutes<=maximum_minutes)
        );
        INSERT INTO public.session_policy VALUES(true,30,480);
        REVOKE ALL ON public.session_policy FROM PUBLIC;
        ALTER TABLE public.auth_sessions
            ADD COLUMN idle_timeout_minutes integer CHECK(idle_timeout_minutes BETWEEN 5 AND 60),
            ADD COLUMN last_activity_at timestamptz;
        -- Preserve the existing deadlines exactly. The old 30-minute idle
        -- deadline only gives a lower bound for last activity if capped by
        -- absolute expiry. Use the conservative estimate on future tightening.
        UPDATE public.auth_sessions SET idle_timeout_minutes=30,
          last_activity_at=greatest(created_at,least(clock_timestamp(),
                                      coalesce(entra_idle_expires_at,expires_at)-interval '30 minutes'))
          WHERE principal_id IS NOT NULL;
        DO $audit$
        DECLARE expression text;
        BEGIN
          SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
          WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
          IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
          ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
          EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
            'CHECK ((%s) OR action=%L)', expression,'SESSION_POLICY_CHANGED');
        END $audit$;
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading session policy.")
