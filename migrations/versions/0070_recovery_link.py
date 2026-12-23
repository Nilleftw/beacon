"""Allow the emailed verification proof to be confirmed from any browser."""

from alembic import op

revision = "0070_recovery_link"
down_revision = "0069_operator_password"
branch_labels = None
depends_on = None

OLD_VERIFY = r"""
CREATE OR REPLACE FUNCTION public.confirm_bootstrap_recovery_email(
    p_principal uuid, p_workspace uuid, p_username text, p_mode text,
    p_marker_stamp text, p_token_digest text, p_session text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    scoped public.bootstrap_local_credential%ROWTYPE;
    recipient text;
    v_now timestamptz := clock_timestamp();
BEGIN
    SELECT * INTO scoped FROM public.bootstrap_recovery_scope(
        p_principal, p_workspace, p_username, p_mode, p_marker_stamp
    );
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM 1 FROM public.auth_sessions AS s
      WHERE s.id_hash = p_session AND s.principal_id = scoped.principal_id
        AND s.selected_customer_tenant_id = scoped.workspace_id
        AND s.entra_tenant_id = '00000000-0000-0000-0000-000000000000'
        AND s.expires_at > v_now AND (s.absolute_expires_at IS NULL OR s.absolute_expires_at > v_now)
        FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    DELETE FROM public.bootstrap_recovery_challenges AS c
      WHERE c.principal_id = scoped.principal_id AND c.purpose = 'verify'
        AND c.digest = p_token_digest AND c.session_hash = p_session AND c.expires_at > v_now
        AND c.credential_stamp = encode(sha256(convert_to(scoped.password_hash, 'UTF8')), 'hex')
      RETURNING c.email INTO recipient;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    INSERT INTO public.bootstrap_recovery_address (singleton, principal_id, email, verified_at)
    VALUES (true, scoped.principal_id, recipient, clock_timestamp())
    ON CONFLICT (singleton) DO UPDATE SET
        principal_id = EXCLUDED.principal_id, email = EXCLUDED.email, verified_at = EXCLUDED.verified_at;
    DELETE FROM public.bootstrap_recovery_challenges AS c
     WHERE c.principal_id = scoped.principal_id AND c.purpose = 'reset';
    INSERT INTO public.audit_events (tenant_id, id, actor_id, action, object_id)
    VALUES (scoped.workspace_id, gen_random_uuid(), scoped.principal_id,
            'ACCOUNT_RECOVERY_EMAIL_VERIFIED', scoped.principal_id);
    RETURN true;
END;
$$
"""

NEW_VERIFY = r"""
CREATE OR REPLACE FUNCTION public.confirm_bootstrap_recovery_email(
    p_principal uuid, p_workspace uuid, p_username text, p_mode text,
    p_marker_stamp text, p_token_digest text, p_session text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    scoped public.bootstrap_local_credential%ROWTYPE;
    recipient text;
    v_now timestamptz := clock_timestamp();
BEGIN
    SELECT * INTO scoped FROM public.bootstrap_recovery_scope(
        p_principal, p_workspace, p_username, p_mode, p_marker_stamp
    );
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    DELETE FROM public.bootstrap_recovery_challenges AS c
      WHERE c.principal_id = scoped.principal_id AND c.purpose = 'verify'
        AND c.digest = p_token_digest AND c.expires_at > v_now
        AND c.credential_stamp = encode(sha256(convert_to(scoped.password_hash, 'UTF8')), 'hex')
      RETURNING c.email INTO recipient;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    INSERT INTO public.bootstrap_recovery_address (singleton, principal_id, email, verified_at)
    VALUES (true, scoped.principal_id, recipient, clock_timestamp())
    ON CONFLICT (singleton) DO UPDATE SET
        principal_id = EXCLUDED.principal_id, email = EXCLUDED.email, verified_at = EXCLUDED.verified_at;
    DELETE FROM public.bootstrap_recovery_challenges AS c
     WHERE c.principal_id = scoped.principal_id AND c.purpose = 'reset';
    INSERT INTO public.audit_events (tenant_id, id, actor_id, action, object_id)
    VALUES (scoped.workspace_id, gen_random_uuid(), scoped.principal_id,
            'ACCOUNT_RECOVERY_EMAIL_VERIFIED', scoped.principal_id);
    RETURN true;
END;
$$
"""


def upgrade() -> None:
    op.execute(NEW_VERIFY)


def downgrade() -> None:
    op.execute(OLD_VERIFY)
