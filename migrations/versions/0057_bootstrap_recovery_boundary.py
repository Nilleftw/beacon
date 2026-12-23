"""Private, explicitly active bootstrap recovery boundary; no mail or web registration."""

import sqlalchemy as sa
from alembic import op

revision = "0057_bootstrap_recovery"
down_revision = "0056_bootstrap_credential"
branch_labels = None
depends_on = None

SCOPE_SIG = "uuid,uuid,text,text,text"
VERIFY_SIG = SCOPE_SIG + ",text,text"
PROBE_SIG = SCOPE_SIG + ",text"
ROTATE_SIG = SCOPE_SIG + ",text,text,text"

SCOPE = r"""
CREATE FUNCTION public.bootstrap_recovery_scope(
    p_principal uuid, p_workspace uuid, p_username text, p_mode text, p_marker_stamp text
) RETURNS SETOF public.bootstrap_local_credential
LANGUAGE sql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT b.* FROM public.bootstrap_local_credential AS b
     WHERE b.singleton AND b.state = 'ACTIVE' AND b.principal_id = p_principal
       AND b.workspace_id = p_workspace AND b.username = p_username AND b.auth_mode = p_mode
       AND encode(sha256(convert_to(b.tombstone_hash, 'UTF8')), 'hex') = p_marker_stamp
       AND EXISTS (
           SELECT 1 FROM public.principal_grants AS p
            WHERE p.principal_id = p_principal AND p.tenant_id = p_workspace AND p.role = 'admin'
       )
       AND EXISTS (
           SELECT 1 FROM public.msp_grants AS m WHERE m.principal_id = p_principal AND m.role = 'admin'
       )
       AND EXISTS (SELECT 1 FROM public.tenants AS t WHERE t.id = p_workspace AND t.deleted_at IS NULL)
       AND NOT EXISTS (
           SELECT 1 FROM public.managed_local_accounts AS a WHERE a.principal_id = p_principal
       )
     FOR UPDATE;
$$
"""

VERIFY = r"""
CREATE FUNCTION public.confirm_bootstrap_recovery_email(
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

PROBE = r"""
CREATE FUNCTION public.probe_bootstrap_recovery_reset(
    p_principal uuid, p_workspace uuid, p_username text, p_mode text,
    p_marker_stamp text, p_token_digest text
) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS(
        SELECT 1 FROM public.bootstrap_recovery_scope(
            p_principal, p_workspace, p_username, p_mode, p_marker_stamp
        ) AS b
        JOIN public.bootstrap_recovery_challenges AS c ON c.principal_id = b.principal_id
        JOIN public.bootstrap_recovery_address AS a ON a.principal_id = b.principal_id AND a.email = c.email
        WHERE c.purpose = 'reset' AND c.digest = p_token_digest AND c.expires_at > clock_timestamp()
          AND c.credential_stamp = encode(sha256(convert_to(b.password_hash, 'UTF8')), 'hex')
    );
$$
"""

ROTATE = r"""
CREATE FUNCTION public.redeem_bootstrap_recovery_reset(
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
       OR p_new_hash !~ '^scrypt:32768:8:1:[a-f0-9]{64}:[a-f0-9]{64}$'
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
    UPDATE public.bootstrap_local_credential AS b SET password_hash = p_new_hash WHERE b.singleton;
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

FUNCTION_NAMES = (
    "bootstrap_recovery_scope",
    "confirm_bootstrap_recovery_email",
    "probe_bootstrap_recovery_reset",
    "redeem_bootstrap_recovery_reset",
)
FUNCTIONS = tuple(
    f"public.{name}({sig})"
    for name, sig in zip(FUNCTION_NAMES, (SCOPE_SIG, VERIFY_SIG, PROBE_SIG, ROTATE_SIG), strict=True)
)


def upgrade() -> None:
    op.create_table(
        "bootstrap_recovery_address",
        sa.Column("singleton", sa.Boolean(), primary_key=True),
        sa.Column("principal_id", sa.Uuid(), nullable=False),
        sa.Column("email", sa.String(254), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("singleton = true", name="bootstrap_recovery_address_singleton"),
    )
    op.create_table(
        "bootstrap_recovery_challenges",
        sa.Column("purpose", sa.String(6), primary_key=True),
        sa.Column("principal_id", sa.Uuid(), nullable=False),
        sa.Column("email", sa.String(254), nullable=False),
        sa.Column("digest", sa.String(64), unique=True, nullable=False),
        sa.Column("credential_stamp", sa.String(64), nullable=False),
        sa.Column("session_hash", sa.String(64)),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "(purpose = 'verify' AND session_hash IS NOT NULL) OR "
            "(purpose = 'reset' AND session_hash IS NULL)",
            name="bootstrap_recovery_challenge_shape",
        ),
    )
    for statement in (SCOPE, VERIFY, PROBE, ROTATE):
        op.execute(statement)
    for signature in FUNCTIONS:
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")


def downgrade() -> None:
    for signature in reversed(FUNCTIONS):
        op.execute(f"DROP FUNCTION {signature}")
    op.drop_table("bootstrap_recovery_challenges")
    op.drop_table("bootstrap_recovery_address")
