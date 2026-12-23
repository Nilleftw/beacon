"""Limit web SMTP diagnostics to a narrow queue and status interface."""

from alembic import op

revision = "0065_smtp_test_intake"
down_revision = "0064_cisco_non_firewall_scope"
branch_labels = None
depends_on = None

DDL = r"""
CREATE FUNCTION public.request_smtp_test(p_key uuid, p_recipient text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    now_at timestamptz := clock_timestamp();
BEGIN
    IF p_key IS NULL OR p_recipient IS NULL OR length(p_recipient) > 254
       OR p_recipient !~ '^[!-~]+@[A-Za-z0-9.-]+$' THEN
        RETURN 'INVALID';
    END IF;
    PERFORM pg_advisory_xact_lock(1385026630, 7);
    IF EXISTS (SELECT 1 FROM public.smtp_test_outbox WHERE id = p_key) THEN
        RETURN 'QUEUED';
    END IF;
    UPDATE public.smtp_test_outbox SET status='FAILED', recipient=NULL
    WHERE id IN (SELECT id FROM public.smtp_test_outbox WHERE status='PENDING'
            AND next_attempt_at < now_at - interval '15 minutes' LIMIT 100 FOR UPDATE SKIP LOCKED);
    IF EXISTS (SELECT 1 FROM public.smtp_test_outbox
        WHERE status IN ('PENDING','RUNNING') AND next_attempt_at > now_at - interval '1 minute') THEN
        RETURN 'THROTTLED';
    END IF;
    IF (SELECT count(*) FROM public.smtp_test_outbox WHERE status IN ('PENDING','RUNNING')) >= 3 THEN
        RETURN 'THROTTLED';
    END IF;
    IF EXISTS(SELECT 1 FROM public.smtp_test_outbox
              WHERE next_attempt_at > now_at - interval '30 seconds') THEN
        RETURN 'THROTTLED';
    END IF;
    INSERT INTO public.smtp_test_outbox(id, recipient, status, attempts, next_attempt_at)
    VALUES(p_key, p_recipient, 'PENDING', 0, now_at);
    RETURN 'QUEUED';
END;
$$;

CREATE FUNCTION public.smtp_test_status(p_key uuid) RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT status FROM public.smtp_test_outbox WHERE id=p_key;
$$;
REVOKE ALL ON FUNCTION public.request_smtp_test(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.smtp_test_status(uuid) FROM PUBLIC;
"""


def upgrade() -> None:
    op.execute(DDL)


def downgrade() -> None:
    op.execute("DROP FUNCTION public.smtp_test_status(uuid)")
    op.execute("DROP FUNCTION public.request_smtp_test(uuid, text)")
