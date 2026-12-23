"""Fresh database-native Operators and scoped self-service password rotation."""
from alembic import op

revision = "0069_operator_password"
down_revision = "0068_managed_account_profile"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A fresh installation has no legacy credential or backup to cut over.
    op.execute("""
        ALTER TABLE public.bootstrap_local_credential
          ALTER COLUMN backup_id DROP NOT NULL,
          ADD COLUMN initial_hash text,
          ADD COLUMN change_key_digest bytea,
          ADD CONSTRAINT native_operator_active CHECK (backup_id IS NOT NULL OR state = 'ACTIVE');
        CREATE TABLE public.bootstrap_password_nonce (
          singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton), nonce bytea NOT NULL
        );
        REVOKE ALL ON public.bootstrap_password_nonce FROM PUBLIC;
        CREATE TABLE public.bootstrap_password_reads (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(), principal_id uuid NOT NULL,
          accessed_at timestamptz NOT NULL DEFAULT clock_timestamp()
        );
        REVOKE ALL ON public.bootstrap_password_reads FROM PUBLIC;
    """)
    op.execute(r"""
        CREATE FUNCTION public.change_operator_password(
            actor uuid, workspace uuid, account_name text, auth text, marker text,
            prior text, replacement text, change_key text, session_hash text
        ) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
        DECLARE
            binding public.bootstrap_local_credential%ROWTYPE;
        BEGIN
            SELECT * INTO binding FROM public.bootstrap_recovery_scope(
                actor, workspace, account_name, auth, marker
            );
            IF NOT FOUND OR binding.change_key_digest IS NULL
               OR binding.change_key_digest IS DISTINCT FROM sha256(convert_to(change_key, 'UTF8'))
               OR prior IS DISTINCT FROM binding.password_hash
               OR replacement IS NULL OR length(replacement) <> 146
               OR replacement !~ '^scrypt:32768:8:1:[a-f0-9]{64}:[a-f0-9]{64}$'
               OR replacement IN (prior, binding.tombstone_hash)
            THEN RETURN false; END IF;
            IF binding.initial_hash IS DISTINCT FROM prior THEN
                PERFORM 1 FROM public.auth_sessions AS s
                  WHERE s.id_hash = session_hash AND s.principal_id = actor
                    AND s.selected_customer_tenant_id = workspace
                    AND s.entra_tenant_id = '00000000-0000-0000-0000-000000000000'
                    AND s.expires_at > clock_timestamp()
                    AND (s.absolute_expires_at IS NULL OR s.absolute_expires_at > clock_timestamp())
                  FOR KEY SHARE;
                IF NOT FOUND THEN RETURN false; END IF;
            END IF;
            UPDATE public.bootstrap_local_credential SET password_hash = replacement WHERE singleton;
            DELETE FROM public.bootstrap_password_nonce;
            DELETE FROM public.bootstrap_recovery_challenges WHERE principal_id = actor;
            DELETE FROM public.auth_sessions WHERE principal_id = actor
                AND entra_tenant_id = '00000000-0000-0000-0000-000000000000';
            INSERT INTO public.audit_events (tenant_id, id, actor_id, action, object_id)
                VALUES (workspace, gen_random_uuid(), actor, 'ACCOUNT_PASSWORD_CHANGED', actor);
            RETURN true;
        END;
        $$;
        REVOKE ALL ON FUNCTION public.change_operator_password(uuid,uuid,text,text,text,text,text,text,text)
            FROM PUBLIC;
    """)


def downgrade() -> None:
    op.execute("""
        DROP FUNCTION public.change_operator_password(uuid,uuid,text,text,text,text,text,text,text);
        ALTER TABLE public.bootstrap_local_credential ALTER COLUMN backup_id SET NOT NULL,
          DROP COLUMN initial_hash, DROP COLUMN change_key_digest, DROP CONSTRAINT native_operator_active;
        DO $$ BEGIN IF EXISTS (SELECT FROM public.bootstrap_password_reads) THEN
          RAISE EXCEPTION 'Restore the matching backup to preserve password access history';
        END IF; END $$;
        DROP TABLE public.bootstrap_password_nonce;
        DROP TABLE public.bootstrap_password_reads;
    """)
