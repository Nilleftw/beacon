"""Allow the private SMTP diagnostic queue to send a synthetic notification."""

from alembic import op

revision = "0092_notification_test"
down_revision = "0091_entra_mail_access"
branch_labels = None
depends_on = None

DDL = r"""
ALTER TABLE public.smtp_test_outbox ADD COLUMN kind varchar(12) NOT NULL DEFAULT 'smtp'
    CHECK (kind IN ('smtp','notification'));
CREATE FUNCTION public.request_notification_test(p_key uuid,p_recipient text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    result text;
    existing_kind text;
BEGIN
    PERFORM pg_advisory_xact_lock(1385026630,7);
    SELECT kind INTO existing_kind FROM public.smtp_test_outbox WHERE id=p_key;
    IF FOUND THEN
        IF existing_kind='notification' THEN RETURN 'QUEUED'; END IF;
        RETURN 'INVALID';
    END IF;
    result := public.request_smtp_test(p_key,p_recipient);
    IF result='QUEUED' THEN
        UPDATE public.smtp_test_outbox SET kind='notification' WHERE id=p_key;
    END IF;
    RETURN result;
END;
$$;
REVOKE ALL ON FUNCTION public.request_notification_test(uuid,text) FROM PUBLIC;
"""

def upgrade() -> None:
    op.execute(DDL)


def downgrade() -> None:
    op.execute("DROP FUNCTION public.request_notification_test(uuid,text)")
    op.execute("""
        DELETE FROM public.smtp_test_outbox WHERE kind='notification'
    """)
    op.execute("ALTER TABLE public.smtp_test_outbox DROP COLUMN kind")
