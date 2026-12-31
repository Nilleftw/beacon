"""Fail closed when production PostgreSQL role or tenant RLS is unsafe."""

from __future__ import annotations

from sqlalchemy import Engine, text

EXPECTED_MIGRATION = "0128_hpe_catalog_scope"
TENANT_TABLES = (
    "tenants", "principal_grants", "sites", "assets", "findings", "evaluation_history",
    "workflow_events", "notification_outbox", "evaluation_jobs", "audit_events",
    "asset_observations", "finding_assignment_events", "entra_assignment_profiles",
    "finding_alert_subscriptions", "finding_alert_seen", "finding_alert_jobs",
    "external_notification_contacts", "external_notification_tokens", "report_mail_jobs",
)


def verify_production_database(engine: Engine, *, manage_local_accounts: bool = False) -> None:
    with engine.begin() as connection:
        role = connection.execute(text(
            "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication "
            "FROM pg_roles WHERE rolname = current_user"
        )).one_or_none()
        if (role is None or role.rolsuper or role.rolbypassrls or role.rolcreaterole
            or role.rolcreatedb or role.rolreplication):
            raise RuntimeError("production database role is privileged")
        revision = connection.scalar(text("SELECT version_num FROM alembic_version"))
        if revision != EXPECTED_MIGRATION:
            raise RuntimeError("production database migration mismatch")
        if connection.scalar(text("""
            SELECT EXISTS (SELECT 1 FROM unnest(ARRAY['personal_advisory_subscriptions',
              'entra_advisory_accounts','personal_advisory_jobs','personal_advisory_tokens',
              'entra_sync_context','assignment_notices','assignment_notice_preferences',
              'global_advisory_contacts','global_advisory_tokens',
              'global_advisory_jobs','global_advisory_invites']) AS t(name)
              WHERE has_table_privilege(current_user,'public.'||t.name,
                'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'))
        """)):
            raise RuntimeError("production app can directly access private subscription storage")
        bootstrap_access = connection.execute(text(
            "SELECT has_table_privilege(current_user, 'public.bootstrap_local_credential', 'SELECT'), "
            "has_table_privilege(current_user, 'public.bootstrap_local_credential', "
            "'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"
        )).one()
        if not bootstrap_access[0] or bootstrap_access[1]:
            raise RuntimeError("production bootstrap credential storage must be read-only for the app role")
        scope_access = connection.execute(text(
            "SELECT has_table_privilege(current_user, 'public.advisory_product_scopes', 'SELECT'), "
            "has_table_privilege(current_user, 'public.advisory_product_scopes', 'INSERT, UPDATE, DELETE')"
        )).one()
        if not scope_access[0] or scope_access[1]:
            raise RuntimeError("production product scope role must be read-only")
        rows = connection.execute(text(
            "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, "
            "c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user) AS role_owns_table "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relname = ANY(:names)"
        ), {"names": list(TENANT_TABLES)}).all()
        if (len(rows) != len(TENANT_TABLES) or set(row.relname for row in rows) != set(TENANT_TABLES)
            or any(not row.relrowsecurity or not row.relforcerowsecurity
                   or row.role_owns_table for row in rows)):
            raise RuntimeError("production tenant RLS is unsafe")
        report_mail_access = connection.execute(text(
            "SELECT has_table_privilege(current_user, 'public.report_mail_jobs', 'SELECT') "
            "AND has_table_privilege(current_user, 'public.report_mail_jobs', 'INSERT') "
            "AND has_table_privilege(current_user, 'public.report_mail_jobs', 'UPDATE'), "
            "has_table_privilege(current_user, 'public.report_mail_jobs', 'DELETE,TRUNCATE')"
        )).one()
        if not report_mail_access[0] or report_mail_access[1]:
            raise RuntimeError("production report mail queue privileges are unsafe")
        assignment_access = connection.execute(text(
            "SELECT has_table_privilege(current_user, 'public.finding_assignment_events', 'SELECT') "
            "AND has_table_privilege(current_user, 'public.finding_assignment_events', 'INSERT'), "
            "has_table_privilege(current_user, 'public.finding_assignment_events', 'UPDATE,DELETE,TRUNCATE')"
        )).one()
        if not assignment_access[0] or assignment_access[1]:
            raise RuntimeError("production assignment history privileges are unsafe")
        profile_access = connection.execute(text(
            "SELECT has_table_privilege(current_user, 'public.entra_assignment_profiles', 'SELECT') "
            "AND has_table_privilege(current_user, 'public.entra_assignment_profiles', 'INSERT') "
            "AND has_table_privilege(current_user, 'public.entra_assignment_profiles', 'UPDATE'), "
            "has_table_privilege(current_user, 'public.entra_assignment_profiles', 'DELETE,TRUNCATE')"
        )).one()
        if not profile_access[0] or profile_access[1]:
            raise RuntimeError("production assignment profile privileges are unsafe")
        can_write_grants = connection.scalar(text(
            "SELECT has_table_privilege(current_user, 'public.msp_grants', 'INSERT') "
            "OR has_table_privilege(current_user, 'public.msp_grants', 'UPDATE') "
            "OR has_table_privilege(current_user, 'public.msp_grants', 'DELETE') "
            "OR has_table_privilege(current_user, 'public.principal_grants', 'INSERT') "
            "OR has_table_privilege(current_user, 'public.principal_grants', 'UPDATE') "
            "OR has_table_privilege(current_user, 'public.principal_grants', 'DELETE')"
        ))
        if can_write_grants:
            raise RuntimeError("production database role can change grants")
        can_throttle_local_login = connection.scalar(text(
            "SELECT has_table_privilege(current_user, 'public.local_login_rate_windows', 'SELECT') "
            "AND has_table_privilege(current_user, 'public.local_login_rate_windows', 'INSERT') "
            "AND has_table_privilege(current_user, 'public.local_login_rate_windows', 'UPDATE') "
            "AND has_table_privilege(current_user, 'public.local_login_attempts', 'SELECT') "
            "AND has_table_privilege(current_user, 'public.local_login_attempts', 'INSERT') "
            "AND has_table_privilege(current_user, 'public.local_login_attempts', 'UPDATE') "
            "AND has_table_privilege(current_user, 'public.local_login_policy', 'SELECT') "
            "AND has_table_privilege(current_user, 'public.local_login_policy', 'UPDATE')"
        ))
        if not can_throttle_local_login:
            raise RuntimeError("production database role cannot throttle local login")
        session_access = connection.execute(text("""
            SELECT has_table_privilege(current_user,'public.session_policy','SELECT')
               AND has_column_privilege(current_user,'public.session_policy','idle_minutes','UPDATE')
               AND has_column_privilege(current_user,'public.session_policy','maximum_minutes','UPDATE'),
               has_table_privilege(current_user,'public.session_policy','INSERT,DELETE,TRUNCATE')
               OR has_column_privilege(current_user,'public.session_policy','singleton','UPDATE')
        """)).one()
        if not session_access[0] or session_access[1]:
            raise RuntimeError("production session policy privileges are unsafe")
        account_access = connection.execute(text(
            "SELECT has_table_privilege(current_user, 'public.managed_local_accounts', 'SELECT') "
            "AND has_table_privilege(current_user, 'public.managed_local_roles', 'SELECT'), "
            "has_table_privilege(current_user, 'public.managed_local_accounts', 'DELETE') "
            "OR has_table_privilege(current_user, 'public.managed_local_roles', 'UPDATE, DELETE')"
        )).one()
        if not account_access[0] or account_access[1]:
            raise RuntimeError("production managed account privileges are unsafe")
        if manage_local_accounts and not connection.scalar(text(
            "SELECT has_table_privilege(current_user, 'public.managed_local_accounts', 'INSERT') "
            "AND has_table_privilege(current_user, 'public.managed_local_accounts', 'UPDATE') "
            "AND has_table_privilege(current_user, 'public.managed_local_roles', 'INSERT')"
        )):
            raise RuntimeError("production local auth requires managed account write privileges")
        bearer_access = connection.execute(text("""
            SELECT has_table_privilege(current_user,'public.api_tokens','SELECT')
                   AND has_table_privilege(current_user,'public.api_tokens','INSERT'),
                   has_table_privilege(current_user,'public.api_tokens','DELETE,TRUNCATE')
                   OR has_column_privilege(current_user,'public.api_tokens','digest','UPDATE')
                   OR has_column_privilege(current_user,'public.api_tokens','scopes','UPDATE'),
                   has_column_privilege(current_user,'public.api_tokens','revoked_at','UPDATE')
                   AND has_column_privilege(current_user,'public.api_token_intake','rate_count','UPDATE')
        """)).one()
        if not bearer_access[0] or bearer_access[1] or not bearer_access[2]:
            raise RuntimeError("production API token privileges are unsafe")
        can_read_kev = connection.scalar(text(
            "SELECT has_table_privilege(current_user, 'public.kev_snapshots', 'SELECT') "
            "AND has_table_privilege(current_user, 'public.kev_entries', 'SELECT')"
        ))
        if not can_read_kev:
            raise RuntimeError("production database role cannot read KEV enrichment")
        can_write_kev = connection.scalar(text(
            "SELECT has_table_privilege(current_user, 'public.kev_snapshots', 'INSERT') "
            "OR has_table_privilege(current_user, 'public.kev_snapshots', 'UPDATE') "
            "OR has_table_privilege(current_user, 'public.kev_snapshots', 'DELETE') "
            "OR has_table_privilege(current_user, 'public.kev_entries', 'INSERT') "
            "OR has_table_privilege(current_user, 'public.kev_entries', 'UPDATE') "
            "OR has_table_privilege(current_user, 'public.kev_entries', 'DELETE')"
        ))
        if can_write_kev:
            raise RuntimeError("production database role can change KEV enrichment")
        epss_access = connection.execute(text(
            "SELECT has_table_privilege(current_user, 'public.epss_snapshots', 'SELECT') "
            "AND has_table_privilege(current_user, 'public.epss_scores', 'SELECT') AS can_read, "
            "has_table_privilege(current_user, 'public.epss_snapshots', 'INSERT') "
            "OR has_table_privilege(current_user, 'public.epss_snapshots', 'UPDATE') "
            "OR has_table_privilege(current_user, 'public.epss_snapshots', 'DELETE') "
            "OR has_table_privilege(current_user, 'public.epss_scores', 'INSERT') "
            "OR has_table_privilege(current_user, 'public.epss_scores', 'UPDATE') "
            "OR has_table_privilege(current_user, 'public.epss_scores', 'DELETE') AS can_write"
        )).one()
        if not epss_access.can_read or epss_access.can_write:
            raise RuntimeError("production database EPSS access is unsafe")
        rating_access = connection.execute(text(
            "SELECT has_table_privilege(current_user, 'public.fortinet_rating_evidence', 'SELECT') "
            "AND NOT has_table_privilege(current_user, 'public.fortinet_rating_evidence', "
            "'INSERT,UPDATE,DELETE,TRUNCATE')"
        )).scalar_one()
        if not rating_access:
            raise RuntimeError("production database rating access is unsafe")
        description_access = connection.execute(text(
            "SELECT has_table_privilege(current_user, 'public.advisory_descriptions', 'SELECT') "
            "AS can_read, "
            "has_table_privilege(current_user, 'public.advisory_descriptions', 'INSERT') "
            "OR has_table_privilege(current_user, 'public.advisory_descriptions', 'UPDATE') "
            "OR has_table_privilege(current_user, 'public.advisory_descriptions', 'DELETE') "
            "AS can_write"
        )).one()
        if not description_access.can_read or description_access.can_write:
            raise RuntimeError("production database description access is unsafe")
