"""Private bounded cleanup for managed-local recovery metadata, without delivery privileges."""
from alembic import op

revision = "0054_recovery_runtime_cleanup"
down_revision = "0053_enrollment_mail_queue"
branch_labels = None
depends_on = None

PRUNE = r"""
CREATE FUNCTION public.prune_local_recovery()
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    UPDATE public.local_reset_mail_jobs AS j
       SET status = CASE WHEN j.status = 'RUNNING' THEN 'UNCERTAIN' ELSE 'FAILED' END,
           lease_until = NULL
     WHERE j.job_id IN (
         SELECT old.job_id FROM public.local_reset_mail_jobs AS old
          WHERE (old.status = 'RUNNING' AND old.lease_until <= v_now)
             OR (old.status = 'PENDING' AND old.expires_at <= v_now)
          ORDER BY old.expires_at, old.job_id LIMIT 100 FOR UPDATE SKIP LOCKED
     );
    UPDATE public.local_enrollment_mail_jobs AS j
       SET status = CASE WHEN j.status = 'RUNNING' THEN 'UNCERTAIN' ELSE 'FAILED' END,
           proposed_email = NULL, lease_until = NULL
     WHERE j.job_id IN (
         SELECT old.job_id FROM public.local_enrollment_mail_jobs AS old
          WHERE (old.status = 'RUNNING' AND old.lease_until <= v_now)
             OR (old.status = 'PENDING' AND old.expires_at <= v_now)
          ORDER BY old.expires_at, old.job_id LIMIT 100 FOR UPDATE SKIP LOCKED
     );
    DELETE FROM public.local_recovery_challenges AS c
      WHERE (c.principal_id, c.purpose) IN (
         SELECT old.principal_id, old.purpose FROM public.local_recovery_challenges AS old
          WHERE old.expires_at <= v_now
          ORDER BY old.expires_at, old.principal_id, old.purpose LIMIT 100 FOR UPDATE SKIP LOCKED
      );
    DELETE FROM public.local_reset_mail_jobs AS j
     WHERE j.job_id IN (
         SELECT old.job_id FROM public.local_reset_mail_jobs AS old
          WHERE old.status IN ('ACCEPTED','FAILED','UNCERTAIN') AND old.next_request_at <= v_now
          ORDER BY old.next_request_at, old.job_id LIMIT 100 FOR UPDATE SKIP LOCKED
     );
    DELETE FROM public.local_enrollment_mail_jobs AS j
     WHERE j.job_id IN (
         SELECT old.job_id FROM public.local_enrollment_mail_jobs AS old
          WHERE old.status IN ('ACCEPTED','FAILED','UNCERTAIN')
            AND old.expires_at + interval '20 minutes' <= v_now
          ORDER BY old.expires_at, old.job_id LIMIT 100 FOR UPDATE SKIP LOCKED
     );
END;
$$
"""


def upgrade() -> None:
    op.execute(PRUNE)
    op.execute("REVOKE ALL ON FUNCTION public.prune_local_recovery() FROM PUBLIC")


def downgrade() -> None:
    op.execute("DROP FUNCTION public.prune_local_recovery()")
