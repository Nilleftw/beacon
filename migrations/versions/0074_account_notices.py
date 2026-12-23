"""Queue transactional notices for changes to a local account's security settings."""

from alembic import op

revision = "0074_account_notices"
down_revision = "0073_login_admission"
branch_labels = None
depends_on = None

DDL = """
CREATE TABLE public.account_security_notices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    recipient varchar(254) NOT NULL,
    kind text NOT NULL CHECK (kind IN ('PASSWORD_CHANGED', 'RECOVERY_EMAIL_CHANGED')),
    expires_at timestamptz NOT NULL DEFAULT (clock_timestamp() + interval '30 minutes')
);

CREATE FUNCTION public.capture_account_security_notice()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE destination text;
DECLARE event_kind text;
BEGIN
    IF TG_TABLE_NAME = 'local_recovery_addresses' THEN
        IF OLD.verified_at IS NOT NULL AND NEW.verified_at IS NOT NULL
           AND OLD.verified_email IS DISTINCT FROM NEW.verified_email THEN
            destination := OLD.verified_email;
        END IF;
        event_kind := 'RECOVERY_EMAIL_CHANGED';
    ELSIF TG_TABLE_NAME = 'bootstrap_recovery_address' THEN
        IF OLD.principal_id = NEW.principal_id AND OLD.email IS DISTINCT FROM NEW.email THEN
            destination := OLD.email;
        END IF;
        event_kind := 'RECOVERY_EMAIL_CHANGED';
    ELSIF TG_TABLE_NAME = 'managed_local_accounts' THEN
        IF NEW.temporary_until IS NULL AND NEW.blocked_at IS NULL
           AND OLD.password_hash IS DISTINCT FROM NEW.password_hash THEN
            SELECT a.verified_email INTO destination
              FROM public.local_recovery_addresses AS a
             WHERE a.principal_id = NEW.principal_id AND a.verified_at IS NOT NULL;
        END IF;
        event_kind := 'PASSWORD_CHANGED';
    ELSIF TG_TABLE_NAME = 'bootstrap_local_credential' THEN
        IF OLD.state = 'ACTIVE' AND NEW.state = 'ACTIVE'
           AND OLD.principal_id = NEW.principal_id
           AND OLD.password_hash IS DISTINCT FROM NEW.password_hash THEN
            SELECT a.email INTO destination
              FROM public.bootstrap_recovery_address AS a
             WHERE a.singleton AND a.principal_id = NEW.principal_id;
        END IF;
        event_kind := 'PASSWORD_CHANGED';
    END IF;

    IF destination IS NOT NULL THEN
        -- Serialize capacity checks. Neither the worker nor cleanup waits on this lock.
        PERFORM pg_advisory_xact_lock(879540489, 1);
        IF (SELECT count(*) FROM public.account_security_notices) < 1024 THEN
            INSERT INTO public.account_security_notices (recipient, kind)
                VALUES (destination, event_kind);
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION public.claim_account_security_notice()
RETURNS TABLE (recipient text, kind text)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM public.account_security_notices AS n
     WHERE n.id = (
        SELECT p.id FROM public.account_security_notices AS p
         WHERE p.expires_at > clock_timestamp()
         ORDER BY p.expires_at, p.id LIMIT 1 FOR UPDATE SKIP LOCKED
     )
     RETURNING n.recipient::text, n.kind;
$$;

CREATE FUNCTION public.prune_account_security_notices()
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM public.account_security_notices AS n
     WHERE n.id IN (
        SELECT p.id FROM public.account_security_notices AS p
         WHERE p.expires_at <= clock_timestamp()
         ORDER BY p.expires_at, p.id LIMIT 100 FOR UPDATE SKIP LOCKED
     );
$$;

REVOKE ALL ON TABLE public.account_security_notices FROM PUBLIC;
REVOKE ALL ON FUNCTION public.capture_account_security_notice() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.claim_account_security_notice() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.prune_account_security_notices() FROM PUBLIC;
"""

TRIGGERS = (
    ("local_recovery_addresses", "verified_email"),
    ("bootstrap_recovery_address", "email"),
    ("managed_local_accounts", "password_hash"),
    ("bootstrap_local_credential", "password_hash"),
)


def upgrade() -> None:
    op.execute(DDL)
    for table, field in TRIGGERS:
        op.execute(f"""
            CREATE TRIGGER capture_account_security_notice AFTER UPDATE OF {field} ON public.{table}
            FOR EACH ROW EXECUTE FUNCTION public.capture_account_security_notice()
        """)


def downgrade() -> None:
    for table, _ in TRIGGERS:
        op.execute(f"DROP TRIGGER capture_account_security_notice ON public.{table}")
    op.execute("""
        DROP FUNCTION public.capture_account_security_notice();
        DROP FUNCTION public.claim_account_security_notice();
        DROP FUNCTION public.prune_account_security_notices();
        DROP TABLE public.account_security_notices;
    """)
