"""Finite, revocable local API credentials; no bearer secrets retained."""
from alembic import op

revision = "0120_api_tokens"
down_revision = "0119_network_vendors"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        DO $audit$
        DECLARE expression text;
        BEGIN
          SELECT pg_get_expr(conbin,conrelid) INTO expression FROM pg_constraint
          WHERE conrelid='public.audit_events'::regclass AND conname='ck_audit_action';
          IF expression IS NULL THEN RAISE EXCEPTION 'Missing audit constraint'; END IF;
          ALTER TABLE public.audit_events DROP CONSTRAINT ck_audit_action;
          EXECUTE format('ALTER TABLE public.audit_events ADD CONSTRAINT ck_audit_action '
            'CHECK ((%s) OR action IN (%L,%L,%L))', expression,
            'API_TOKEN_CREATED','API_TOKEN_REVOKED','API_TOKEN_WRITE_REQUESTED');
        END $audit$;
        CREATE TABLE public.api_tokens (
            id uuid PRIMARY KEY,
            principal_id uuid NOT NULL REFERENCES public.managed_local_accounts(principal_id),
            name varchar(80) NOT NULL,
            digest varchar(64) NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
            scopes varchar(40)[] NOT NULL CHECK (
                cardinality(scopes) BETWEEN 1 AND 6 AND scopes <@
                ARRAY['customers_read','devices_read','devices_write','advisories_read',
                      'models_read','firmware_read']::varchar(40)[]),
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            expires_at timestamptz NOT NULL,
            last_used_at timestamptz,
            revoked_at timestamptz,
            rate_minute timestamptz,
            rate_count integer NOT NULL DEFAULT 0 CHECK (rate_count BETWEEN 0 AND 120),
            CHECK (expires_at > created_at AND expires_at <= created_at + interval '365 days')
        );
        CREATE INDEX ix_api_tokens_principal ON public.api_tokens(principal_id);
        CREATE TABLE public.api_token_intake (
            singleton boolean PRIMARY KEY CHECK (singleton),
            rate_minute timestamptz NOT NULL,
            rate_count integer NOT NULL CHECK (rate_count BETWEEN 0 AND 1200)
        );
        INSERT INTO public.api_token_intake VALUES (true, date_trunc('minute',clock_timestamp()), 0);
        -- Permanent invalidation upon gate removal, blocking, password change/reset
        -- or removal. Security definer so the existing recovery identity needs no token grants.
        CREATE FUNCTION public.invalidate_api_tokens() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
        BEGIN
            IF NOT NEW.api_access OR NEW.blocked_at IS NOT NULL OR NEW.removed_at IS NOT NULL
              OR NEW.temporary_until IS NOT NULL OR OLD.password_hash IS DISTINCT FROM NEW.password_hash
            THEN UPDATE public.api_tokens SET revoked_at=clock_timestamp()
                 WHERE principal_id=NEW.principal_id AND revoked_at IS NULL;
            END IF;
            RETURN NEW;
        END;
        $$;
        REVOKE ALL ON FUNCTION public.invalidate_api_tokens() FROM PUBLIC;
        CREATE TRIGGER invalidate_api_tokens AFTER UPDATE OF api_access,blocked_at,removed_at,
            temporary_until,password_hash ON public.managed_local_accounts
        FOR EACH ROW EXECUTE FUNCTION public.invalidate_api_tokens();
    """)


def downgrade() -> None:
    raise RuntimeError("Restore a verified pre-upgrade backup before downgrading.")
