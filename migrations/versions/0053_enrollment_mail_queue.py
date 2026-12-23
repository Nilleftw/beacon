"""Private verified-address enrollment delivery for a live managed-local session."""
import sqlalchemy as sa
from alembic import op

revision = "0053_enrollment_mail_queue"
down_revision = "0052_recovery_mail_queue"
branch_labels = None
depends_on = None

CLAIM = r"""
CREATE FUNCTION public.claim_local_enrollment_mail(p_digest text)
RETURNS TABLE(job_id uuid, recipient text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_job public.local_enrollment_mail_jobs%ROWTYPE;
    v_now timestamptz := clock_timestamp();
    v_has_session boolean;
    v_stamp text;
BEGIN
    IF p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$' THEN
        RETURN;
    END IF;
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
          WHERE old.purpose = 'verify' AND old.expires_at <= v_now
          ORDER BY old.expires_at, old.principal_id LIMIT 100 FOR UPDATE SKIP LOCKED
      );
    SELECT j.* INTO v_job
      FROM public.local_enrollment_mail_jobs AS j
      JOIN public.managed_local_accounts AS a ON a.principal_id = j.principal_id
     WHERE j.status = 'PENDING' AND j.expires_at > v_now
     ORDER BY j.expires_at, j.job_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM 1 FROM public.auth_sessions AS s
     WHERE s.id_hash = v_job.session_hash AND s.principal_id = v_job.principal_id
       AND s.entra_tenant_id = '00000000-0000-0000-0000-000000000000'
       AND s.expires_at > v_now AND (s.absolute_expires_at IS NULL OR s.absolute_expires_at > v_now)
       FOR KEY SHARE;
    v_has_session := FOUND;
    PERFORM 1 FROM public.local_enrollment_mail_jobs AS j
     WHERE j.job_id = v_job.job_id AND j.status = 'PENDING' FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT encode(sha256(convert_to(a.password_hash, 'UTF8')), 'hex') INTO v_stamp
      FROM public.managed_local_accounts AS a
     WHERE a.principal_id = v_job.principal_id AND a.blocked_at IS NULL AND a.temporary_until IS NULL;
    IF NOT v_has_session OR v_stamp IS DISTINCT FROM v_job.credential_stamp THEN
        UPDATE public.local_enrollment_mail_jobs AS j
           SET status = 'FAILED', proposed_email = NULL WHERE j.job_id = v_job.job_id;
        RETURN;
    END IF;
    INSERT INTO public.local_recovery_challenges AS c
        (principal_id, purpose, email, digest, credential_stamp, expires_at)
    VALUES (v_job.principal_id, 'verify', v_job.proposed_email, p_digest, v_stamp,
            v_now + interval '15 minutes')
    ON CONFLICT (principal_id, purpose) DO UPDATE SET
        email = EXCLUDED.email, digest = EXCLUDED.digest, credential_stamp = EXCLUDED.credential_stamp,
        expires_at = EXCLUDED.expires_at;
    UPDATE public.local_enrollment_mail_jobs AS j
       SET status = 'RUNNING', proposed_email = NULL, lease_until = v_now + interval '60 seconds'
     WHERE j.job_id = v_job.job_id;
    RETURN QUERY SELECT v_job.job_id, v_job.proposed_email::text;
END;
$$
"""

FINISH = r"""
CREATE FUNCTION public.finish_local_enrollment_mail(p_job_id uuid, p_digest text, p_status text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_final text;
BEGIN
    IF p_status IS NULL OR p_status NOT IN ('ACCEPTED', 'FAILED', 'UNCERTAIN') THEN
        RETURN NULL;
    END IF;
    UPDATE public.local_enrollment_mail_jobs AS j
       SET status = CASE WHEN j.lease_until <= clock_timestamp() THEN 'UNCERTAIN' ELSE p_status END,
           lease_until = NULL
     WHERE j.job_id = p_job_id AND j.status = 'RUNNING'
       AND EXISTS (
           SELECT 1 FROM public.local_recovery_challenges AS c
            WHERE c.principal_id = j.principal_id AND c.purpose = 'verify' AND c.digest = p_digest
       )
    RETURNING j.status INTO v_final;
    RETURN v_final;
END;
$$
"""


def upgrade() -> None:
    op.create_table(
        "local_enrollment_mail_jobs",
        sa.Column("job_id", sa.Uuid(), primary_key=True),
        sa.Column("principal_id", sa.Uuid(), sa.ForeignKey("managed_local_accounts.principal_id",
                                                          ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("session_hash", sa.String(64), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("proposed_email", sa.String(254)),
        sa.Column("credential_stamp", sa.String(64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_until", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "(status = 'PENDING' AND proposed_email IS NOT NULL AND lease_until IS NULL) OR "
            "(status = 'RUNNING' AND proposed_email IS NULL AND lease_until IS NOT NULL) OR "
            "(status IN ('ACCEPTED','FAILED','UNCERTAIN') "
            "AND proposed_email IS NULL AND lease_until IS NULL)",
            name="local_enrollment_mail_state_shape",
        ),
    )
    op.create_index("ix_local_enrollment_mail_claim", "local_enrollment_mail_jobs",
                    ["status", "expires_at", "job_id"])
    op.execute(CLAIM)
    op.execute(FINISH)
    op.execute("REVOKE ALL ON FUNCTION public.claim_local_enrollment_mail(text) FROM PUBLIC")
    op.execute("REVOKE ALL ON FUNCTION public.finish_local_enrollment_mail(uuid, text, text) FROM PUBLIC")


def downgrade() -> None:
    op.execute("DELETE FROM public.local_recovery_challenges AS c "
               "USING public.local_enrollment_mail_jobs AS j "
               "WHERE c.principal_id = j.principal_id AND c.purpose = 'verify'")
    op.execute("DROP FUNCTION public.finish_local_enrollment_mail(uuid, text, text)")
    op.execute("DROP FUNCTION public.claim_local_enrollment_mail(text)")
    op.drop_table("local_enrollment_mail_jobs")
