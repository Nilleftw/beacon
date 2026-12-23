"""Private typed reset mail; only an explicitly scoped role may execute worker functions."""
import sqlalchemy as sa
from alembic import op

revision = "0052_recovery_mail_queue"
down_revision = "0051_local_recovery_boundary"
branch_labels = None
depends_on = None

CLAIM = r"""
CREATE FUNCTION public.claim_local_reset_mail(p_digest text)
RETURNS TABLE(job_id uuid, recipient text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_job public.local_reset_mail_jobs%ROWTYPE;
    v_mail text;
    v_verified timestamptz;
    v_stamp text;
    v_now timestamptz := clock_timestamp();
BEGIN
    IF p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$' THEN
        RETURN;
    END IF;
    -- Bound cleanup on every worker poll. Never reclaim a delivery in progress.
    UPDATE public.local_reset_mail_jobs AS j
       SET status = CASE WHEN j.status = 'RUNNING' THEN 'UNCERTAIN' ELSE 'FAILED' END,
           lease_until = NULL
     WHERE j.job_id IN (
         SELECT old.job_id FROM public.local_reset_mail_jobs AS old
          WHERE (old.status = 'RUNNING' AND old.lease_until <= v_now)
             OR (old.status = 'PENDING' AND old.expires_at <= v_now)
          ORDER BY old.expires_at, old.job_id LIMIT 100 FOR UPDATE SKIP LOCKED
     );
    -- Lock the account before the individual job, just like enrollment and enqueue.
    SELECT j.* INTO v_job
      FROM public.local_reset_mail_jobs AS j
      JOIN public.managed_local_accounts AS a ON a.principal_id = j.principal_id
     WHERE j.status = 'PENDING' AND j.expires_at > v_now
     ORDER BY j.expires_at, j.job_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM 1 FROM public.local_reset_mail_jobs AS j
     WHERE j.job_id = v_job.job_id AND j.status = 'PENDING' FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT r.verified_email, r.verified_at, encode(sha256(convert_to(a.password_hash, 'UTF8')), 'hex')
      INTO v_mail, v_verified, v_stamp
      FROM public.managed_local_accounts AS a
      JOIN public.local_recovery_addresses AS r ON r.principal_id = a.principal_id
     WHERE a.principal_id = v_job.principal_id AND a.blocked_at IS NULL AND a.temporary_until IS NULL;
    IF v_mail IS NULL OR v_verified IS DISTINCT FROM v_job.verified_at
       OR v_stamp IS DISTINCT FROM v_job.credential_stamp
       OR EXISTS (
           SELECT 1 FROM public.local_recovery_challenges AS c
            WHERE c.principal_id = v_job.principal_id AND c.purpose = 'reset' AND c.expires_at > v_now
              AND c.credential_stamp = v_stamp
       )
    THEN
        UPDATE public.local_reset_mail_jobs AS j SET status = 'FAILED' WHERE j.job_id = v_job.job_id;
        RETURN;
    END IF;
    INSERT INTO public.local_recovery_challenges AS c
        (principal_id, purpose, email, digest, credential_stamp, expires_at)
    VALUES (v_job.principal_id, 'reset', v_mail, p_digest, v_stamp, v_now + interval '15 minutes')
    ON CONFLICT (principal_id, purpose) DO UPDATE SET
        email = EXCLUDED.email, digest = EXCLUDED.digest, credential_stamp = EXCLUDED.credential_stamp,
        expires_at = EXCLUDED.expires_at;
    UPDATE public.local_reset_mail_jobs AS j
       SET status = 'RUNNING', lease_until = v_now + interval '60 seconds'
     WHERE j.job_id = v_job.job_id;
    RETURN QUERY SELECT v_job.job_id, v_mail;
END;
$$
"""

FINISH = r"""
CREATE FUNCTION public.finish_local_reset_mail(p_job_id uuid, p_digest text, p_status text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_final text;
BEGIN
    IF p_status IS NULL OR p_status NOT IN ('ACCEPTED', 'FAILED', 'UNCERTAIN') THEN
        RETURN NULL;
    END IF;
    UPDATE public.local_reset_mail_jobs AS j
       SET status = CASE WHEN j.lease_until <= clock_timestamp() THEN 'UNCERTAIN' ELSE p_status END,
           lease_until = NULL
     WHERE j.job_id = p_job_id AND j.status = 'RUNNING'
       AND EXISTS (
           SELECT 1 FROM public.local_recovery_challenges AS c
            WHERE c.principal_id = j.principal_id AND c.purpose = 'reset' AND c.digest = p_digest
       )
    RETURNING j.status INTO v_final;
    RETURN v_final;
END;
$$
"""


def upgrade() -> None:
    op.create_table(
        "local_reset_mail_jobs",
        sa.Column("job_id", sa.Uuid(), primary_key=True),
        sa.Column("principal_id", sa.Uuid(), sa.ForeignKey("managed_local_accounts.principal_id",
                                                          ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("credential_stamp", sa.String(64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("next_request_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_until", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "(status = 'RUNNING' AND lease_until IS NOT NULL) OR "
            "(status IN ('PENDING','ACCEPTED','FAILED','UNCERTAIN') AND lease_until IS NULL)",
            name="local_reset_mail_state_shape",
        ),
    )
    op.create_index("ix_local_reset_mail_claim", "local_reset_mail_jobs", ["status", "expires_at", "job_id"])
    op.execute(CLAIM)
    op.execute(FINISH)
    op.execute("REVOKE ALL ON FUNCTION public.claim_local_reset_mail(text) FROM PUBLIC")
    op.execute("REVOKE ALL ON FUNCTION public.finish_local_reset_mail(uuid, text, text) FROM PUBLIC")


def downgrade() -> None:
    # Do not keep usable links generated by worker jobs when removing their queue.
    op.execute("DELETE FROM public.local_recovery_challenges AS c USING public.local_reset_mail_jobs AS j "
               "WHERE c.principal_id = j.principal_id AND c.purpose = 'reset'")
    op.execute("DROP FUNCTION public.finish_local_reset_mail(uuid, text, text)")
    op.execute("DROP FUNCTION public.claim_local_reset_mail(text)")
    op.drop_table("local_reset_mail_jobs")
