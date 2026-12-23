"""Private asynchronous recovery intake and fixed-size rate windows."""

import sqlalchemy as sa
from alembic import op

revision = "0055_recovery_http_boundary"
down_revision = "0054_recovery_runtime_cleanup"
branch_labels = None
depends_on = None

RESOLVE = r"""
CREATE FUNCTION public.resolve_local_reset_intake()
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_job public.local_reset_intake%ROWTYPE;
BEGIN
    DELETE FROM public.local_reset_intake AS i WHERE i.id = (
        SELECT old.id FROM public.local_reset_intake AS old
        WHERE old.expires_at > clock_timestamp()
        ORDER BY old.expires_at, old.id LIMIT 1 FOR UPDATE SKIP LOCKED
    ) RETURNING i.* INTO v_job;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    INSERT INTO public.local_reset_mail_jobs AS j
        (job_id, principal_id, status, verified_at, credential_stamp, expires_at, next_request_at)
    SELECT v_job.id, a.principal_id, 'PENDING', r.verified_at,
           encode(sha256(convert_to(a.password_hash, 'UTF8')), 'hex'),
           v_job.expires_at, clock_timestamp() + interval '15 minutes'
      FROM public.managed_local_accounts AS a
      JOIN public.local_recovery_addresses AS r ON r.principal_id = a.principal_id
     WHERE encode(sha256(convert_to(a.username, 'UTF8')), 'hex') = v_job.username_digest
       AND a.blocked_at IS NULL AND a.temporary_until IS NULL AND r.verified_at IS NOT NULL
       AND NOT EXISTS (
           SELECT 1 FROM public.local_recovery_challenges AS c
            WHERE c.principal_id = a.principal_id AND c.purpose = 'reset' AND c.expires_at > clock_timestamp()
       )
     FOR UPDATE OF a
    ON CONFLICT (principal_id) DO UPDATE SET
        job_id = EXCLUDED.job_id, status = EXCLUDED.status, verified_at = EXCLUDED.verified_at,
        credential_stamp = EXCLUDED.credential_stamp, expires_at = EXCLUDED.expires_at,
        next_request_at = EXCLUDED.next_request_at, lease_until = NULL
    WHERE j.job_id <> EXCLUDED.job_id AND j.next_request_at <= clock_timestamp()
      AND (j.status IN ('ACCEPTED','FAILED','UNCERTAIN')
           OR (j.status = 'PENDING' AND j.expires_at <= clock_timestamp()));
END;
$$
"""

PRUNE = r"""
CREATE FUNCTION public.prune_local_recovery_intake()
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM public.local_reset_intake AS i WHERE i.id IN (
        SELECT old.id FROM public.local_reset_intake AS old
        WHERE old.expires_at <= clock_timestamp()
        ORDER BY old.expires_at, old.id LIMIT 100 FOR UPDATE SKIP LOCKED
    );
$$
"""

SIGNALS = (
    """
    CREATE FUNCTION public.signal_local_recovery_worker(p_origin text) RETURNS void
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        INSERT INTO public.local_recovery_worker_signal (singleton, origin, seen_at)
        VALUES (true, p_origin, clock_timestamp())
        ON CONFLICT (singleton) DO UPDATE SET origin = EXCLUDED.origin, seen_at = EXCLUDED.seen_at;
    $$
    """,
    """
    CREATE FUNCTION public.local_recovery_worker_ready(p_origin text) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        SELECT EXISTS(
            SELECT 1 FROM public.local_recovery_worker_signal
             WHERE origin = p_origin AND seen_at > clock_timestamp() - interval '75 seconds'
        );
    $$
    """,
)

FUNCTIONS = (
    "public.resolve_local_reset_intake()",
    "public.prune_local_recovery_intake()",
    "public.signal_local_recovery_worker(text)",
    "public.local_recovery_worker_ready(text)",
)


def upgrade() -> None:
    op.create_table(
        "local_reset_intake",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("username_digest", sa.String(64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_local_reset_intake_expiry", "local_reset_intake", ["expires_at", "id"])
    op.create_table(
        "local_recovery_rate_windows",
        sa.Column("purpose", sa.String(8), primary_key=True),
        sa.Column("dimension", sa.String(8), primary_key=True),
        sa.Column("slot", sa.Integer(), primary_key=True),
        sa.Column("window_id", sa.BigInteger(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "purpose IN ('request','redeem','enroll','confirm')", name="recovery_rate_purpose"
        ),
        sa.CheckConstraint("dimension IN ('account','network','global')", name="recovery_rate_dimension"),
        sa.CheckConstraint("slot BETWEEN 0 AND 2047", name="recovery_rate_slot"),
        sa.CheckConstraint("attempts BETWEEN 1 AND 160", name="recovery_rate_attempts"),
    )
    op.create_table(
        "local_recovery_worker_signal",
        sa.Column("singleton", sa.Boolean(), primary_key=True),
        sa.Column("origin", sa.String(350), nullable=False),
        sa.Column("seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("singleton = true", name="recovery_worker_singleton"),
    )
    for statement in (RESOLVE, PRUNE, *SIGNALS):
        op.execute(statement)
    for signature in FUNCTIONS:
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")


def downgrade() -> None:
    for signature in reversed(FUNCTIONS):
        op.execute(f"DROP FUNCTION {signature}")
    op.drop_table("local_recovery_worker_signal")
    op.drop_table("local_recovery_rate_windows")
    op.drop_table("local_reset_intake")
