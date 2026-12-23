"""Expire generated setup passwords and permit the stronger scrypt profile."""
from alembic import op
from sqlalchemy import text

revision = "0072_password_bootstrap"
down_revision = "0071_admin_recovery"
branch_labels = None
depends_on = None

CHANGE = r"""
CREATE OR REPLACE FUNCTION public.change_operator_password(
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
               OR replacement !~ '^scrypt:32768:8:[13]:[a-f0-9]{64}:[a-f0-9]{64}$'
               OR replacement IN (prior, binding.tombstone_hash)
            THEN RETURN false; END IF;
            IF binding.initial_hash = prior AND (
                binding.initial_expires_at IS NULL OR binding.initial_expires_at <= clock_timestamp()
            ) THEN RETURN false; END IF;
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
            UPDATE public.bootstrap_local_credential
                SET password_hash = replacement, initial_expires_at = NULL WHERE singleton;
            DELETE FROM public.bootstrap_password_nonce;
            DELETE FROM public.bootstrap_recovery_challenges WHERE principal_id = actor;
            DELETE FROM public.auth_sessions WHERE principal_id = actor
                AND entra_tenant_id = '00000000-0000-0000-0000-000000000000';
            INSERT INTO public.audit_events (tenant_id, id, actor_id, action, object_id)
                VALUES (workspace, gen_random_uuid(), actor, 'ACCOUNT_PASSWORD_CHANGED', actor);
            RETURN true;
        END;
        $$
"""

ROTATE = r"""
CREATE OR REPLACE FUNCTION public.redeem_bootstrap_recovery_reset(
    p_principal uuid, p_workspace uuid, p_username text, p_mode text, p_marker_stamp text,
    p_token_digest text, p_current_stamp text, p_new_hash text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    scoped public.bootstrap_local_credential%ROWTYPE;
    v_now timestamptz := clock_timestamp();
BEGIN
    SELECT * INTO scoped FROM public.bootstrap_recovery_scope(
        p_principal, p_workspace, p_username, p_mode, p_marker_stamp
    );
    IF NOT FOUND OR p_new_hash IS NULL OR length(p_new_hash) <> 146
       OR p_new_hash !~ '^scrypt:32768:8:[13]:[a-f0-9]{64}:[a-f0-9]{64}$'
       OR p_new_hash IN (scoped.tombstone_hash, scoped.password_hash)
       OR p_current_stamp IS DISTINCT FROM encode(sha256(convert_to(scoped.password_hash, 'UTF8')), 'hex')
    THEN
        RETURN false;
    END IF;
    DELETE FROM public.bootstrap_recovery_challenges AS c
      USING public.bootstrap_recovery_address AS a
      WHERE c.principal_id = scoped.principal_id AND c.purpose = 'reset'
        AND c.digest = p_token_digest AND c.expires_at > v_now AND c.credential_stamp = p_current_stamp
        AND a.singleton AND a.principal_id = scoped.principal_id AND a.email = c.email;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    UPDATE public.bootstrap_local_credential AS b
        SET password_hash = p_new_hash, initial_expires_at = NULL WHERE b.singleton;
    DELETE FROM public.bootstrap_recovery_challenges AS c WHERE c.principal_id = scoped.principal_id;
    DELETE FROM public.auth_sessions AS s
     WHERE s.principal_id = scoped.principal_id
       AND s.entra_tenant_id = '00000000-0000-0000-0000-000000000000';
    UPDATE public.local_login_attempts AS a SET failures=0, locked_until=NULL
     WHERE a.username=scoped.username;
    INSERT INTO public.audit_events (tenant_id, id, actor_id, action, object_id)
    VALUES (scoped.workspace_id, gen_random_uuid(), scoped.principal_id,
            'ACCOUNT_PASSWORD_RECOVERED', scoped.principal_id);
    RETURN true;
END;
$$
"""


def upgrade() -> None:
    op.execute("""
        ALTER TABLE public.bootstrap_local_credential ADD COLUMN initial_expires_at timestamptz;
        UPDATE public.bootstrap_local_credential
           SET initial_expires_at = activated_at + interval '1 hour'
         WHERE initial_hash = password_hash;
    """)
    op.execute(CHANGE)
    op.execute(ROTATE)
    op.execute("""
        CREATE FUNCTION public.lock_operator_login_credential(
            actor uuid, workspace uuid, account_name text, auth text, marker text, prior_stamp text
        ) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
            SELECT EXISTS (
                SELECT 1 FROM public.bootstrap_recovery_scope(
                    actor, workspace, account_name, auth, marker
                ) AS b
                WHERE b.initial_hash IS DISTINCT FROM b.password_hash
                  AND prior_stamp = encode(sha256(convert_to(b.password_hash, 'UTF8')), 'hex')
            );
        $$;
        REVOKE ALL ON FUNCTION public.lock_operator_login_credential(uuid,uuid,text,text,text,text)
          FROM PUBLIC;
    """)


def downgrade() -> None:
    # A running installation must use its matching backup, but an empty
    # authentication schema may be rolled back for isolated migration tests.
    connection = op.get_bind()
    if connection.scalar(text("""
        SELECT EXISTS (SELECT 1 FROM public.bootstrap_local_credential)
            OR EXISTS (SELECT 1 FROM public.managed_local_accounts
                       WHERE password_hash LIKE 'scrypt:32768:8:3:%')
    """)):
        raise RuntimeError("Restore a matching backup; downgrade would discard setup expiry metadata.")
    old_change = CHANGE.replace("[13]", "1").replace(
        "            IF binding.initial_hash = prior AND (\n"
        "                binding.initial_expires_at IS NULL "
        "OR binding.initial_expires_at <= clock_timestamp()\n"
        "            ) THEN RETURN false; END IF;\n", "",
    ).replace("password_hash = replacement, initial_expires_at = NULL", "password_hash = replacement")
    old_rotate = ROTATE.replace("[13]", "1").replace(
        "password_hash = p_new_hash, initial_expires_at = NULL", "password_hash = p_new_hash",
    )
    op.execute(old_change)
    op.execute(old_rotate)
    op.execute("DROP FUNCTION public.lock_operator_login_credential(uuid,uuid,text,text,text,text)")
    op.execute("ALTER TABLE public.bootstrap_local_credential DROP COLUMN initial_expires_at")
