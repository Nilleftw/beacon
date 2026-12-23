"""Separate protected worker readiness from the managed delivery heartbeat."""

from alembic import op

revision = "0060_bootstrap_recovery_ready"
down_revision = "0059_bootstrap_reset_mail"
branch_labels = None
depends_on = None

DDL = r"""
CREATE TABLE public.bootstrap_recovery_worker_signal (
    singleton boolean PRIMARY KEY CHECK (singleton),
    origin varchar(350) NOT NULL,
    seen_at timestamptz NOT NULL
);
CREATE FUNCTION public.signal_bootstrap_recovery_worker(p_origin text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO public.bootstrap_recovery_worker_signal (singleton,origin,seen_at)
    VALUES (true,p_origin,clock_timestamp())
    ON CONFLICT (singleton) DO UPDATE SET origin=EXCLUDED.origin, seen_at=EXCLUDED.seen_at;
$$;
CREATE FUNCTION public.bootstrap_recovery_worker_ready(p_origin text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM public.bootstrap_recovery_worker_signal
      WHERE origin=p_origin AND seen_at>clock_timestamp()-interval '75 seconds');
$$;
"""


def upgrade() -> None:
    op.execute(DDL)
    op.execute("REVOKE ALL ON FUNCTION public.signal_bootstrap_recovery_worker(text) FROM PUBLIC")
    op.execute("REVOKE ALL ON FUNCTION public.bootstrap_recovery_worker_ready(text) FROM PUBLIC")


def downgrade() -> None:
    op.execute("DROP FUNCTION public.bootstrap_recovery_worker_ready(text)")
    op.execute("DROP FUNCTION public.signal_bootstrap_recovery_worker(text)")
    op.execute("DROP TABLE public.bootstrap_recovery_worker_signal")
