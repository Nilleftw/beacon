"""Configure and run one service in a dedicated Beacon Compose database."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import psycopg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from psycopg import sql
from sqlalchemy import create_engine

from beacon import tls_config
from beacon.global_advisory_recipients import APP_GRANTS as GLOBAL_APP_GRANTS
from beacon.global_advisory_recipients import SMTP_GRANTS as GLOBAL_SMTP_GRANTS
from beacon.local_auth import hash_password
from beacon.password_policy import PasswordPolicyError, validate_new_password
from beacon.personal_advisories import SCOPE_GRANTS
from beacon.production_guard import verify_production_database

TLS = Path("/run/beacon/tls")
SOURCE_DIR = "/var/lib/beacon/sources"
ENTRA_SECRET = Path("/app/beacon-secrets/entra-client")
DB_NAME = "beacon"
OWNER = "beacon_owner"
APP = "beacon_app"
SOURCE = "beacon_ingest"
ENTRA_SYNC = "beacon_entra_sync"
ENTRA_SYNC_GRANTS = (
    "USAGE ON SCHEMA public",
    "EXECUTE ON FUNCTION public.entra_graph_heartbeat(uuid)",
    "EXECUTE ON FUNCTION public.claim_entra_graph_target(uuid)",
    "EXECUTE ON FUNCTION public.finish_entra_graph_target(uuid,uuid,uuid,uuid,text)",
    "EXECUTE ON FUNCTION public.claim_entra_graph_test(uuid)",
    "EXECUTE ON FUNCTION public.finish_entra_graph_test(uuid,uuid,uuid,text)",
)
SMTP = "beacon_smtp"
SMTP_GRANTS = (*GLOBAL_SMTP_GRANTS,
    "EXECUTE ON FUNCTION public.claim_report_mail()",
    "EXECUTE ON FUNCTION public.prune_report_mail()",
    "EXECUTE ON FUNCTION public.finish_report_mail(uuid,uuid,integer,text)",
    "EXECUTE ON FUNCTION public.claim_assignment_notice_mail()",
    "EXECUTE ON FUNCTION public.request_assignment_notice_recheck(uuid,text)",
    "EXECUTE ON FUNCTION public.assignment_notice_recheck_status(uuid)",
    "EXECUTE ON FUNCTION public.dispatch_assignment_notice(uuid,text)",
    "EXECUTE ON FUNCTION public.finish_assignment_notice_mail(uuid,text)",
    "EXECUTE ON FUNCTION public.claim_entra_advisory_code(text)",
    "EXECUTE ON FUNCTION public.personal_advisory_dispatch(uuid,text)",
    "EXECUTE ON FUNCTION public.request_personal_advisory_recheck(uuid,text)",
    "EXECUTE ON FUNCTION public.personal_advisory_recheck_status(uuid)",
    "EXECUTE ON FUNCTION public.claim_personal_advisory(text)",
    "EXECUTE ON FUNCTION public.finish_personal_advisory(uuid,text)",
    "USAGE ON SCHEMA public", "SELECT, INSERT, UPDATE ON smtp_test_outbox",
    "EXECUTE ON FUNCTION public.claim_finding_alert()",
    "EXECUTE ON FUNCTION public.claim_external_finding_alert(text)",
    "EXECUTE ON FUNCTION public.claim_external_verification(text)",
    "EXECUTE ON FUNCTION public.claim_external_verification_priorities(text)",
    "EXECUTE ON FUNCTION public.finish_external_verification(uuid,uuid,uuid,text)",
    "EXECUTE ON FUNCTION public.finish_finding_alert(uuid,uuid,text)",
)
RECOVERY_MAIL = "beacon_recovery_mail"
RECOVERY_CLEANUP = "beacon_recovery_cleanup"
RECOVERY_MAIL_GRANTS = (
    "EXECUTE ON FUNCTION public.claim_account_invitation(text)",
    "EXECUTE ON FUNCTION public.finish_account_invitation(uuid,text,text)",
    "EXECUTE ON FUNCTION public.claim_account_security_notice()",
    "USAGE ON SCHEMA public",
    "EXECUTE ON FUNCTION public.claim_local_reset_mail(text)",
    "EXECUTE ON FUNCTION public.finish_local_reset_mail(uuid,text,text)",
    "EXECUTE ON FUNCTION public.claim_local_enrollment_mail(text)",
    "EXECUTE ON FUNCTION public.finish_local_enrollment_mail(uuid,text,text)",
    "EXECUTE ON FUNCTION public.resolve_local_reset_intake()",
    "EXECUTE ON FUNCTION public.signal_local_recovery_worker(text)",
    "EXECUTE ON FUNCTION public.claim_bootstrap_enrollment_mail(text)",
    "EXECUTE ON FUNCTION public.finish_bootstrap_enrollment_mail(uuid,text,text)",
    "EXECUTE ON FUNCTION public.resolve_bootstrap_reset_intake()",
    "EXECUTE ON FUNCTION public.claim_bootstrap_reset_mail(text)",
    "EXECUTE ON FUNCTION public.finish_bootstrap_reset_mail(uuid,text,text)",
    "EXECUTE ON FUNCTION public.signal_bootstrap_recovery_worker(text)",
)
RECOVERY_CLEANUP_GRANTS = (
    "EXECUTE ON FUNCTION public.prune_expired_auth_sessions()",
    "EXECUTE ON FUNCTION public.prune_assignment_notices()",
    "EXECUTE ON FUNCTION public.prune_report_mail()",
    "EXECUTE ON FUNCTION public.prune_account_invitations()",
    "EXECUTE ON FUNCTION public.prune_account_security_notices()",
    "USAGE ON SCHEMA public", "EXECUTE ON FUNCTION public.prune_local_recovery()",
    "EXECUTE ON FUNCTION public.prune_local_recovery_intake()",
    "EXECUTE ON FUNCTION public.cleanup_bootstrap_recovery()",
    "EXECUTE ON FUNCTION public.prune_bootstrap_reset_mail()",
)
# Assignment actions and their scoped inbox are part of the base authenticated app,
# including deployments that do not configure password-recovery workers.
ASSIGNMENT_APP_GRANTS = (
    "EXECUTE ON FUNCTION public.known_entra_assignment_targets(uuid,uuid)",
    "EXECUTE ON FUNCTION public.assignment_notice_preference(uuid,uuid,uuid)",
    "EXECUTE ON FUNCTION public.set_assignment_notice_preference(uuid,uuid,uuid,boolean)",
    "EXECUTE ON FUNCTION public.record_assignment_notice(uuid,uuid,uuid,uuid)",
    "EXECUTE ON FUNCTION public.list_assignment_notices(uuid,uuid,uuid)",
    "EXECUTE ON FUNCTION public.assignment_notice_history(uuid,uuid,uuid,boolean,integer,integer)",
    "EXECUTE ON FUNCTION public.assignment_notice_counts(uuid,uuid,uuid)",
    "EXECUTE ON FUNCTION public.assignment_notice_unread(uuid,uuid,uuid)",
    "EXECUTE ON FUNCTION public.read_assignment_notices(uuid,uuid,uuid,uuid)",
)
RECOVERY_APP_GRANTS = (
    "SELECT, INSERT, UPDATE ON local_recovery_rate_windows",
    "INSERT ON local_reset_intake",
    "SELECT, INSERT, UPDATE ON local_enrollment_mail_jobs",
    "SELECT, INSERT, UPDATE ON local_recovery_addresses",
    "SELECT, INSERT, UPDATE, DELETE ON local_recovery_challenges",
    "EXECUTE ON FUNCTION public.local_recovery_worker_ready(text)",
    "EXECUTE ON FUNCTION public.bootstrap_recovery_worker_ready(text)",
    "EXECUTE ON FUNCTION public.submit_bootstrap_reset_intake(uuid,text,uuid,uuid,text,text,text)",
    "EXECUTE ON FUNCTION public.queue_bootstrap_enrollment(uuid,uuid,text,text,text,text,text,text,uuid)",
    "EXECUTE ON FUNCTION public.confirm_bootstrap_recovery_email(uuid,uuid,text,text,text,text,text)",
    "EXECUTE ON FUNCTION public.probe_bootstrap_recovery_reset(uuid,uuid,text,text,text,text)",
    "EXECUTE ON FUNCTION public.redeem_bootstrap_recovery_reset(uuid,uuid,text,text,text,text,text,text)",
)
LOCK = 1198874301

NETBOX_APP_GRANTS = (
    "SELECT, INSERT, UPDATE ON netbox_configuration",
    "SELECT, INSERT ON netbox_connection_identities",
    "SELECT, INSERT, UPDATE(baseline_firmware) ON netbox_asset_links",
    "EXECUTE ON FUNCTION public.netbox_foreign_link(uuid,bigint)",
)

APP_GRANTS = (*GLOBAL_APP_GRANTS, *SCOPE_GRANTS, *ASSIGNMENT_APP_GRANTS,
    "SELECT, INSERT, UPDATE(revoked_at,last_used_at,rate_minute,rate_count) ON api_tokens",
    "SELECT, UPDATE(rate_minute,rate_count) ON api_token_intake",
    "SELECT, UPDATE(enabled, ready) ON cve_selection",
    "SELECT, UPDATE(recovery_requested) ON cve_archive_download",
    "SELECT, UPDATE(enabled) ON native_vendor_modules",
    "SELECT ON vendor_catalog_snapshots",
    "SELECT, INSERT, UPDATE ON report_mail_jobs",
    "EXECUTE ON FUNCTION public.report_mail_actor_valid(uuid,text,uuid[])",
    "EXECUTE ON FUNCTION public.report_mail_ready(public.report_mail_jobs)",
    "EXECUTE ON FUNCTION public.report_mail_rate(uuid,text,uuid[],boolean,integer)",
    "EXECUTE ON FUNCTION public.report_mail_account_options(uuid,text,uuid[],boolean)",
    "EXECUTE ON FUNCTION public.report_mail_account_address(uuid,text,uuid[],uuid,boolean)",
    "EXECUTE ON FUNCTION public.bind_entra_advisory(uuid,uuid,uuid,text)",
    "EXECUTE ON FUNCTION public.entra_mail_permissions(uuid,uuid)",
    "EXECUTE ON FUNCTION public.set_entra_mail_permission(uuid,uuid,uuid,uuid,boolean)",
    "EXECUTE ON FUNCTION public.invalidate_entra_mail(uuid)",
    "EXECUTE ON FUNCTION public.bind_entra_sync_context(uuid,uuid,uuid)",
    "EXECUTE ON FUNCTION public.entra_sync_status()",
    "EXECUTE ON FUNCTION public.entra_graph_config_status()",
    "EXECUTE ON FUNCTION public.configure_entra_graph(uuid,uuid)",
    "EXECUTE ON FUNCTION public.request_entra_graph_test(uuid,uuid,uuid)",
    "EXECUTE ON FUNCTION public.enable_entra_graph(uuid,uuid)",
    "EXECUTE ON FUNCTION public.entra_advisory_action(uuid,text,text,text,text[])",
    "EXECUTE ON FUNCTION public.personal_advisory_status(uuid)",
    "EXECUTE ON FUNCTION public.configure_personal_advisory_subscription(uuid,boolean,text[])",
    "EXECUTE ON FUNCTION public.personal_advisory_candidates()",
    "EXECUTE ON FUNCTION public.enqueue_personal_advisory(text,text,text[],jsonb)",
    "EXECUTE ON FUNCTION public.unsubscribe_personal_advisory(text)",
    "SELECT, INSERT, UPDATE, DELETE ON external_notification_contacts",
    "SELECT, DELETE ON external_notification_tokens",
    "EXECUTE ON FUNCTION public.redeem_external_notification_token(text,text)",
    "SELECT, INSERT, UPDATE ON account_invitations",
    "SELECT, INSERT, UPDATE ON finding_alert_subscriptions, finding_alert_jobs",
    "SELECT, INSERT ON finding_alert_seen",
    "EXECUTE ON FUNCTION public.finding_alert_options()",
    "USAGE ON SCHEMA public",
    "SELECT ON tenants, principal_grants, msp_grants, sites, assets, alembic_version",
    "SELECT, INSERT, DELETE ON team_registry",
    "UPDATE (name) ON team_registry",
    "SELECT, INSERT, UPDATE, DELETE ON user_team_memberships",
    "SELECT ON bootstrap_local_credential, local_recovery_addresses",
    "EXECUTE ON FUNCTION public.change_operator_password(uuid,uuid,text,text,text,text,text,text,text)",
    "EXECUTE ON FUNCTION public.lock_operator_login_credential(uuid,uuid,text,text,text,text)",
    "EXECUTE ON FUNCTION public.request_smtp_test(uuid,text)",
    "EXECUTE ON FUNCTION public.request_notification_test(uuid,text)",
    "EXECUTE ON FUNCTION public.smtp_test_status(uuid)",
    "SELECT, INSERT ON msrc_requests",
    "SELECT, UPDATE(years) ON source_history_settings",
    "SELECT, UPDATE(products, excluded_products, generation) ON vendor_product_settings",
    "SELECT ON advisories, advisory_revisions, advisory_product_scopes, advisory_descriptions,"
    " fortinet_rating_evidence, ingestion_runs, kev_snapshots, kev_entries, epss_snapshots, epss_scores",
    "SELECT ON findings, evaluation_history, audit_events, asset_observations",
    "INSERT ON sites, assets, evaluation_history, audit_events, asset_observations",
    "SELECT, INSERT ON workflow_events, finding_assignment_events, managed_local_roles",
    "SELECT, INSERT, UPDATE ON entra_assignment_profiles",
    "SELECT, UPDATE ON local_login_policy",
    "SELECT, UPDATE(idle_minutes, maximum_minutes) ON session_policy",
    *NETBOX_APP_GRANTS,
    "SELECT, INSERT, UPDATE ON findings, notification_outbox, evaluation_jobs, local_login_attempts, "
    "local_login_rate_windows,"
    " managed_local_accounts",
    "SELECT, INSERT, UPDATE, DELETE ON auth_sessions, device_models, device_model_names",
    "UPDATE ON assets",
    "UPDATE (name, retired_at, site_code) ON sites",
    "UPDATE (name, customer_code, cmdb_id, responsible_team, retired_at, deleted_at) ON tenants",
    "INSERT (id, name, customer_code, cmdb_id) ON tenants",
    "DELETE ON sites, assets",
)
SOURCE_GRANTS = (
    "SELECT, UPDATE(available, ready, archive_baseline_sha256, archive_delta_sha256, "
    "archive_cutoff_year, archive_product_generation, archive_current_ids, archive_baseline_failures, "
    "archive_delta_failures, archive_git_commit, archive_git_cache, archive_git_parse_failures, "
    "archive_git_missing_ids) ON cve_selection",
    "SELECT, UPDATE(state, checked_at, last_success_at, release_tag, published_at, "
    "baseline_sha256, delta_sha256, git_commit, git_tree, git_cache, recovery_completed, "
    "automatic_recovery_at, error_code) ON cve_archive_download",
    "SELECT ON native_vendor_modules",
    "SELECT, INSERT, UPDATE ON vendor_catalog_snapshots",
    "EXECUTE ON FUNCTION public.seed_public_panos_models(jsonb)",
    "EXECUTE ON FUNCTION public.seed_public_network_models(text,text,jsonb)",
    "SELECT, INSERT ON advisory_live_publications",
    "USAGE ON SCHEMA public",
    "SELECT, INSERT ON advisories, advisory_revisions, advisory_product_scopes, advisory_descriptions,"
    " fortinet_rating_evidence, kev_snapshots, kev_entries",
    "SELECT, INSERT, UPDATE ON ingestion_runs",
    "SELECT, DELETE, UPDATE(lease_id,lease_until) ON msrc_requests",
    "SELECT ON source_history_settings",
    "SELECT ON vendor_product_settings",
)
SOURCE_COMMANDS = {
    "fortinet": ("tools.run_fortinet_source_worker", "BEACON_ENABLE_SOURCE_WORKER"),
    "fortinet-history": ("tools.run_fortinet_history_worker", "BEACON_ENABLE_HISTORY_WORKER"),
    "cisco": ("tools.run_cisco_source_worker", "BEACON_ENABLE_CISCO_WORKER"),
    "msrc": ("tools.run_msrc_source_worker", "BEACON_ENABLE_MSRC_WORKER"),
    "kev": ("tools.run_kev_source_worker", "BEACON_ENABLE_KEV_WORKER"),
    "cvelist": ("tools.cvelist_lab", "BEACON_ENABLE_CVE_LIST_LAB"),
    "vendor-catalog": ("tools.vendor_catalog_worker", "BEACON_ENABLE_VENDOR_CATALOG"),
}


def secret(key: str) -> str:
    value = os.environ.get(key, "")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", value):
        raise ValueError(f"{key} must be a generated URL-safe secret")
    return value


def db_url(role: str, password: str, *, driver: bool = True) -> str:
    scheme = "postgresql+psycopg" if driver else "postgresql"
    return f"{scheme}://{role}:{password}@db:5432/{DB_NAME}"


def bind_address() -> ipaddress.IPv4Address:
    address = ipaddress.IPv4Address(os.environ.get("BEACON_RUNTIME_BIND_ADDRESS", "127.0.0.1"))
    if address != ipaddress.IPv4Address("127.0.0.1") and not any(
        address in ipaddress.IPv4Network(network)
        for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("BEACON_RUNTIME_BIND_ADDRESS must be loopback or a private LAN IPv4 address")
    return address


def host_port() -> int:
    port = int(os.environ.get("BEACON_RUNTIME_HTTPS_PORT", "8443"))
    if port != 443 and not 1024 <= port <= 65535:
        raise ValueError("BEACON_RUNTIME_HTTPS_PORT must be 443 or 1024–65535")
    return port


def native_origin(port: int | None = None) -> str:
    configured = os.environ.get("BEACON_RUNTIME_PUBLIC_ORIGIN", "")
    if configured:
        origin = tls_config.canonical_origin(configured)
        if not tls_config.managed_mode() and urlsplit(origin).hostname != str(bind_address()):
            raise ValueError("A DNS-native HTTPS origin requires deployment-managed TLS")
        return origin
    if tls_config.managed_mode():
        raise ValueError("Deployment-managed TLS requires BEACON_PUBLIC_ORIGIN")
    port = host_port() if port is None else port
    return tls_config.canonical_origin(f"https://{bind_address()}:{port}")


def managed_validation() -> tls_config.ManagedTLS:
    if not tls_config.managed_mode():
        raise ValueError("Select deployment-managed TLS before certificate validation")
    return tls_config.validate_managed(tls_config.MANAGED, native_origin())


def check_managed_context(candidate: tls_config.ManagedTLS) -> None:
    # Validate OpenSSL compatibility with the actual listener before any database migration.
    with tempfile.TemporaryDirectory() as directory:
        chain, key_path = candidate.stage(Path(directory) / "validated")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(chain), str(key_path))


def initialize_tls() -> None:
    key_path, cert_path = TLS / "server.key", TLS / "server.crt"
    if key_path.exists() != cert_path.exists():
        raise ValueError("Incomplete TLS volume; restore the key and certificate before starting")
    address = bind_address()
    addresses = {address, ipaddress.IPv4Address("127.0.0.1")}
    if key_path.exists():
        # The bootstrap pair remains a separate explicit host-admin fallback.
        if tls_config.managed_mode():
            return
        certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
        try:
            names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        except x509.ExtensionNotFound as exc:
            raise ValueError("Existing TLS certificate is missing IP identities") from exc
        if not addresses.issubset(names.value.get_values_for_type(x509.IPAddress)):
            raise ValueError("Existing TLS certificate does not cover the configured address")
        return
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, str(address))])
    now = datetime.now(UTC)
    identities = x509.SubjectAlternativeName([x509.IPAddress(value) for value in sorted(addresses)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
            .add_extension(identities, critical=False)
            .sign(key, hashes.SHA256()))
    fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def provision_role(conn: psycopg.Connection, name: str, password: str, grants: tuple[str, ...]) -> None:
    role = conn.execute(
        "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication, rolcanlogin,"
        " EXISTS (SELECT 1 FROM pg_auth_members WHERE member = pg_roles.oid)"
        " FROM pg_roles WHERE rolname = %s", (name,),
    ).fetchone()
    if role is None:
        conn.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT PASSWORD {}").format(
            sql.Identifier(name), sql.Literal(password)))
    elif role != (False, False, False, False, False, True, False):
        raise RuntimeError(f"Existing role {name} has unexpected privileges")
    # Keep configured credentials stable; do not silently rotate a running install's passwords.
    for grant in grants:
        conn.execute(sql.SQL("GRANT " + grant + " TO {}").format(sql.Identifier(name)))


def provision_recovery_roles(conn: psycopg.Connection, reserved: set[str]) -> None:
    specs = (
        (RECOVERY_MAIL, "BEACON_RUNTIME_RECOVERY_MAIL_DB_PASSWORD", RECOVERY_MAIL_GRANTS),
        (RECOVERY_CLEANUP, "BEACON_RUNTIME_RECOVERY_CLEANUP_DB_PASSWORD", RECOVERY_CLEANUP_GRANTS),
    )
    configured = [spec for spec in specs if os.environ.get(spec[1])]
    if not configured:
        return
    if len(configured) != len(specs):
        raise ValueError("Configure both recovery delivery and cleanup database credentials")
    for role, setting, grants in configured:
        password = secret(setting)
        if password in reserved:
            raise ValueError("Use separate recovery service database credentials")
        reserved.add(password)
        provision_role(conn, role, password, grants)
        unsafe = conn.execute(
            "SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m','f') "
            "AND has_table_privilege(%s, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')) "
            "OR has_schema_privilege(%s, 'public', 'CREATE')",
            (role, role),
        ).fetchone()
        if unsafe != (False,):
            raise RuntimeError("Recovery service has unexpected database access")


def auth_mode() -> str:
    mode = os.environ.get("BEACON_RUNTIME_AUTH_MODE", "local")
    if mode not in {"local", "oidc"}:
        raise ValueError("BEACON_RUNTIME_AUTH_MODE must be local or oidc")
    return mode


def entra_test_viewer(tenant: UUID, operator: UUID, evaluator: UUID) -> UUID | None:
    if auth_mode() == "local":
        return None
    viewer = UUID(os.environ["BEACON_RUNTIME_ENTRA_TEST_VIEWER_ID"])
    if viewer in {tenant, operator, evaluator, UUID(int=0)}:
        raise ValueError("Entra test viewer must be a distinct Entra user object ID")
    return viewer


def web_auth_env(port: int) -> dict[str, str]:
    mode = auth_mode()
    operator = {
        "BEACON_LOCAL_USERNAME": os.environ.get("BEACON_RUNTIME_OPERATOR_NAME", "operator"),
        "BEACON_LOCAL_PASSWORD_HASH": os.environ["BEACON_RUNTIME_OPERATOR_HASH"],
        "BEACON_BOOTSTRAP_DATABASE_CREDENTIAL": os.environ.get(
            "BEACON_RUNTIME_BOOTSTRAP_DATABASE_CREDENTIAL", "0"
        ),
        "BEACON_LOCAL_PRINCIPAL_ID": os.environ["BEACON_RUNTIME_OPERATOR_ID"],
        "BEACON_LOCAL_CUSTOMER_TENANT_ID": os.environ["BEACON_RUNTIME_TENANT_ID"],
    }
    if mode == "local":
        return {
            "BEACON_AUTH_MODE": "local",
            "BEACON_PUBLIC_ORIGIN": native_origin(port),
            **operator,
        }
    with ENTRA_SECRET.open("rb") as stream:
        raw = stream.read(4099)
    credential = raw.decode("utf-8").rstrip("\r\n")
    if len(raw) > 4098 or not 32 <= len(credential) <= 4096 or "\n" in credential or "\r" in credential:
        raise ValueError("Invalid Entra client secret file")
    return {
        **operator,
        "BEACON_AUTH_MODE": "oidc",
        "BEACON_ENTRA_VIEWER_ID": os.environ["BEACON_RUNTIME_ENTRA_TEST_VIEWER_ID"],
        "BEACON_PUBLIC_ORIGIN": os.environ["BEACON_RUNTIME_ENTRA_PUBLIC_ORIGIN"],
        "BEACON_ENTRA_TENANT_ID": str(UUID(os.environ["BEACON_RUNTIME_ENTRA_TENANT_ID"])),
        "BEACON_ENTRA_CLIENT_ID": str(UUID(os.environ["BEACON_RUNTIME_ENTRA_CLIENT_ID"])),
        "BEACON_ENTRA_CLIENT_SECRET": credential,
        "BEACON_ENTRA_DEFAULT_WORKSPACE_ID": str(UUID(os.environ["BEACON_RUNTIME_TENANT_ID"])),
    }


def provision_backup(conn: psycopg.Connection, password: str) -> None:
    # Separate login for this single-application cluster. No blanket future grants.
    if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname='beacon_backup'").fetchone():
        conn.execute(sql.SQL("CREATE ROLE beacon_backup LOGIN NOINHERIT BYPASSRLS "
                             "CONNECTION LIMIT 2 PASSWORD {}").format(sql.Literal(password)))
    if not conn.execute(
        "SELECT 1 FROM pg_roles WHERE rolname='beacon_backup' AND rolbypassrls AND rolcanlogin "
        "AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolinherit) "
        "AND rolconnlimit=2 AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=pg_roles.oid "
        "OR roleid=pg_roles.oid)"
    ).fetchone():
        raise RuntimeError("Unsafe backup role")
    conn.execute("ALTER ROLE beacon_backup SET default_transaction_read_only = on")
    conn.execute("GRANT USAGE ON SCHEMA public TO beacon_backup")
    conn.execute("GRANT SELECT ON ALL TABLES IN SCHEMA public TO beacon_backup")
    conn.execute("GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO beacon_backup")
    if conn.execute(
        "SELECT FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p','v') "
        "AND has_table_privilege('beacon_backup',oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')"
    ).fetchone():
        raise RuntimeError("Unexpected write access for backup role")
    if conn.execute(
        "SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace AND prosecdef "
        "AND has_function_privilege('beacon_backup',oid,'EXECUTE')"
    ).fetchone():
        raise RuntimeError("Unexpected privileged function access for backup role")


def setup() -> None:
    from beacon.token_restore import clear_ready_marker, require_setup_ready, revoke_restored_tokens

    restore_tokens = require_setup_ready(TLS)
    # Reject an invalid managed certificate before migrating or starting the service.
    if tls_config.managed_mode():
        check_managed_context(managed_validation())
    owner_password, app_password, source_password = (
        secret("BEACON_RUNTIME_OWNER_DB_PASSWORD"),
        secret("BEACON_RUNTIME_APP_DB_PASSWORD"),
        secret("BEACON_RUNTIME_SOURCE_DB_PASSWORD"),
    )
    if len({owner_password, app_password, source_password}) != 3:
        raise ValueError("Use separate credentials for owner, app and ingestion")
    tenant, operator, evaluator = (
        UUID(os.environ[key])
        for key in ("BEACON_RUNTIME_TENANT_ID", "BEACON_RUNTIME_OPERATOR_ID", "BEACON_RUNTIME_EVALUATOR_ID")
    )
    if len({tenant, operator, evaluator, UUID(int=0)}) != 4:
        raise ValueError("Installation identities must be distinct, nonzero UUIDs")
    viewer = entra_test_viewer(tenant, operator, evaluator)
    with psycopg.connect(db_url(OWNER, owner_password, driver=False), autocommit=True) as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_lock(%s)", (LOCK,))
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True,
                       env={**os.environ, "BEACON_DATABASE_URL": db_url(OWNER, owner_password)})
        with conn.transaction():
            if restore_tokens:
                revoke_restored_tokens(conn)
            if os.environ.get("BEACON_RUNTIME_BACKUP_DB_PASSWORD"):
                provision_backup(conn, secret("BEACON_RUNTIME_BACKUP_DB_PASSWORD"))
            provision_role(conn, APP, app_password, APP_GRANTS)
            recovery_mode = os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ENABLED", "0")
            recovery_credentials = all(
                os.environ.get(key)
                for key in (
                    "BEACON_RUNTIME_RECOVERY_MAIL_DB_PASSWORD",
                    "BEACON_RUNTIME_RECOVERY_CLEANUP_DB_PASSWORD",
                )
            )
            if recovery_mode == "1" and not recovery_credentials:
                raise ValueError("Recovery HTTP requires the isolated delivery and cleanup roles")
            if recovery_mode in {"auto", "1"} and recovery_credentials:
                provision_role(conn, APP, app_password, RECOVERY_APP_GRANTS)
            provision_role(conn, SOURCE, source_password, SOURCE_GRANTS)
            if os.environ.get("BEACON_RUNTIME_SMTP_DB_PASSWORD"):
                smtp_password = secret("BEACON_RUNTIME_SMTP_DB_PASSWORD")
                if smtp_password in {owner_password, app_password, source_password}:
                    raise ValueError("Use a separate SMTP queue database credential")
                provision_role(conn, SMTP, smtp_password, SMTP_GRANTS)
                unsafe_smtp = conn.execute(
                    "SELECT EXISTS(SELECT 1 FROM pg_tables WHERE schemaname = 'public' "
                    "AND tablename <> 'smtp_test_outbox' AND "
                    "has_table_privilege(%s, format('%%I.%%I', schemaname, tablename), "
                    "'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')) "
                    "OR has_schema_privilege(%s, 'public', 'CREATE')",
                    (SMTP, SMTP),
                ).fetchone()
                if unsafe_smtp != (False,):
                    raise RuntimeError("SMTP worker has unexpected database access")
            if os.environ.get("BEACON_RUNTIME_ENTRA_SYNC_DB_PASSWORD"):
                graph_password = secret("BEACON_RUNTIME_ENTRA_SYNC_DB_PASSWORD")
                if graph_password in {owner_password, app_password, source_password,
                                      os.environ.get("BEACON_RUNTIME_SMTP_DB_PASSWORD"),
                                      os.environ.get("BEACON_RUNTIME_RECOVERY_MAIL_DB_PASSWORD"),
                                      os.environ.get("BEACON_RUNTIME_RECOVERY_CLEANUP_DB_PASSWORD")}:
                    raise ValueError("Use a separate Entra sync database credential")
                provision_role(conn, ENTRA_SYNC, graph_password, ENTRA_SYNC_GRANTS)
                unsafe_graph = conn.execute(
                    "SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                    "WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f') AND "
                    "has_table_privilege(%s,c.oid,"
                    "'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')) "
                    "OR has_schema_privilege(%s,'public','CREATE')", (ENTRA_SYNC, ENTRA_SYNC),
                ).fetchone()
                if unsafe_graph != (False,):
                    raise RuntimeError("Entra sync role has unexpected database access")
            provision_recovery_roles(
                conn,
                {
                    owner_password,
                    app_password,
                    source_password,
                    os.environ.get("BEACON_RUNTIME_SMTP_DB_PASSWORD", ""),
                },
            )
            installed = conn.execute(
                "SELECT EXISTS(SELECT 1 FROM tenants),"
                " EXISTS(SELECT 1 FROM msp_grants WHERE principal_id = %s AND role = 'admin'),"
                " EXISTS(SELECT 1 FROM msp_grants WHERE principal_id = %s AND role = 'analyst')",
                (operator, evaluator),
            ).fetchone()
            from beacon.source_settings import deployment_years

            conn.execute(
                "UPDATE source_history_settings SET years=%s WHERE singleton AND years IS NULL",
                (deployment_years(),),
            )
            if installed == (False, False, False):
                from beacon.vendor_modules import NATIVE, PUBLIC, archive_configured, initial_selection

                selected = initial_selection(
                    os.environ.get("BEACON_INITIAL_VENDOR_MODULES", ""), archive=archive_configured(),
                )
                if selected is not None:
                    conn.execute(
                        "UPDATE native_vendor_modules SET enabled=(vendor=ANY(%s))",
                        (sorted(selected & NATIVE),),
                    )
                    if archive_configured():
                        conn.execute(
                            "UPDATE cve_selection SET enabled=(vendor=ANY(%s)),ready=false "
                            "WHERE vendor=ANY(%s)",
                            (sorted(selected & PUBLIC), sorted(PUBLIC)),
                        )
                conn.execute("INSERT INTO tenants (id, name) VALUES (%s, %s)",
                             (tenant, "Beacon workspace"))
                for principal, role in ((operator, "admin"), (evaluator, "analyst")):
                    conn.execute(
                        "INSERT INTO principal_grants (tenant_id, principal_id, role) VALUES (%s, %s, %s)",
                        (tenant, principal, role),
                    )
                    conn.execute("INSERT INTO msp_grants (principal_id, role) VALUES (%s, %s)",
                                 (principal, role))
                if "BEACON_RUNTIME_SEED_HASH" in os.environ or "BEACON_RUNTIME_INITIAL_KEY" in os.environ:
                    if "BEACON_RUNTIME_INITIAL_KEY" in os.environ:
                        from tools.initial_password import derive_password

                        nonce = secrets.token_bytes(32)
                        conn.execute("INSERT INTO public.bootstrap_password_nonce (nonce) VALUES (%s)",
                                     (nonce,))
                        seed = hash_password(derive_password(secret("BEACON_RUNTIME_INITIAL_KEY"), nonce))
                    else:
                        seed = os.environ["BEACON_RUNTIME_SEED_HASH"]
                    conn.execute(
                        "INSERT INTO public.bootstrap_local_credential "
                        "(singleton,principal_id,workspace_id,username,auth_mode,state,password_hash,"
                        "tombstone_hash,activated_at,initial_hash,initial_expires_at) "
                        "VALUES (true,%s,%s,'operator',%s,'ACTIVE',%s,%s,clock_timestamp(),%s,"
                        "CASE WHEN %s THEN clock_timestamp() + interval '1 hour' END)",
                        (
                            operator,
                            tenant,
                            "hybrid" if viewer else "local",
                            seed,
                            os.environ["BEACON_RUNTIME_OPERATOR_HASH"],
                            seed if "BEACON_RUNTIME_INITIAL_KEY" in os.environ else None,
                            "BEACON_RUNTIME_INITIAL_KEY" in os.environ,
                        ),
                    )
                if viewer is not None:
                    conn.execute(
                        "INSERT INTO principal_grants (tenant_id, principal_id, role) "
                        "VALUES (%s, %s, 'viewer')",
                        (tenant, viewer),
                    )
            elif installed != (True, True, True) or not conn.execute(
                "SELECT 1 FROM principal_grants WHERE tenant_id = %s AND principal_id = %s "
                "AND role = 'admin'",
                (tenant, operator),
            ).fetchone():
                raise RuntimeError("Configuration does not match the database; no accounts changed")
            elif viewer is not None and not conn.execute(
                "SELECT 1 FROM principal_grants WHERE tenant_id = %s AND principal_id = %s "
                "AND role = 'viewer' AND NOT EXISTS (SELECT 1 FROM msp_grants WHERE principal_id = %s)",
                (tenant, viewer, viewer),
            ).fetchone():
                raise RuntimeError("Entra test setup requires a fresh stack or a pre-existing Viewer grant")
            if digest := os.environ.get("BEACON_RUNTIME_CHANGE_DIGEST"):
                conn.execute(
                    "UPDATE public.bootstrap_local_credential SET change_key_digest=decode(%s,'hex') "
                    "WHERE principal_id=%s AND workspace_id=%s AND state='ACTIVE' "
                    "AND change_key_digest IS NULL", (digest, operator, tenant),
                )
        engine = create_engine(db_url(APP, app_password))
        try:
            verify_production_database(engine, manage_local_accounts=True)
        finally:
            engine.dispose()
        with psycopg.connect(db_url(SOURCE, source_password, driver=False)) as source:
            unsafe = source.execute(
                "SELECT has_table_privilege(current_user, 'public.assets', 'SELECT,INSERT,UPDATE,DELETE')"
                " OR has_table_privilege(current_user, 'public.msp_grants', 'SELECT,INSERT,UPDATE,DELETE')"
            ).fetchone()
            if unsafe != (False,):
                raise RuntimeError("Source worker has access to tenant tables")
        if restore_tokens:
            # Revocations were committed above, while setup still holds its database lock.
            clear_ready_marker(TLS)
    initialize_tls()
    print("Database migration and service accounts verified.")


def exec_python(module: str, *args: str, env: dict[str, str]) -> None:
    os.execve(sys.executable, [sys.executable, "-m", module, *args], {**os.environ, **env})


def web() -> None:
    port = host_port()
    auth = web_auth_env(port)
    origin = native_origin(port)
    proxy = os.environ.get("BEACON_LOCAL_PROXY_ORIGIN") or None
    if auth["BEACON_PUBLIC_ORIGIN"] != origin:
        proxy = auth["BEACON_PUBLIC_ORIGIN"]
    cert_path, key_path = TLS / "server.crt", TLS / "server.key"
    if tls_config.managed_mode():
        candidate = managed_validation()
        cert_path, key_path = candidate.stage(tls_config.ACTIVE)
        metadata = candidate.metadata(origin, proxy)
    else:
        metadata = tls_config.startup_metadata(cert_path, origin, proxy)
    # Confirm the exact selected files are compatible with the listening TLS stack.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert_path), str(key_path))
    recovery = os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ENABLED") in {"auto", "1"}
    redact_access = (auth["BEACON_AUTH_MODE"] == "oidc" or recovery
                     or os.environ.get("BEACON_RUNTIME_ENTRA_SETTINGS_DIR"))
    logging = ("--no-access-log",) if redact_access else ()
    exec_python("uvicorn", "beacon.web_app:create_app", "--factory", "--host", "0.0.0.0",
                "--port", "8443", "--ssl-keyfile", str(key_path),
                "--ssl-certfile", str(cert_path), "--no-proxy-headers", *logging, env={
                    "BEACON_ENV": "production",
                    tls_config.STATUS_ENV: json.dumps(metadata),
                    "BEACON_WEB_VARIANT": "web",
                    "BEACON_ENABLE_PRODUCTION_API": "1",
                    # This launcher disables Uvicorn proxy headers; the recovery limiter uses its socket peer.
                    "BEACON_RECOVERY_SOCKET_PEER": "1",
                    "BEACON_DATABASE_URL": db_url(APP, secret("BEACON_RUNTIME_APP_DB_PASSWORD")),
                    "BEACON_SESSION_KEY": secret("BEACON_RUNTIME_SESSION_KEY"),
                    **auth,
                })


def evaluator(module: str = "tools.run_prod_worker") -> None:
    exec_python(module, env={
        "BEACON_ENV": "production",
        "BEACON_ENABLE_PRODUCTION_WORKER": "1",
        "BEACON_DATABASE_URL": db_url(APP, secret("BEACON_RUNTIME_APP_DB_PASSWORD")),
        "BEACON_WORKER_TENANT_ID": os.environ["BEACON_RUNTIME_TENANT_ID"],
        "BEACON_WORKER_PRINCIPAL_ID": os.environ["BEACON_RUNTIME_EVALUATOR_ID"],
        "BEACON_WORKER_ALL_AUTHORIZED_CUSTOMERS": "1",
    })


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    services = ("configure", "setup", "web", "evaluator", "health", "tls-validate", *SOURCE_COMMANDS)
    services += ("checker-plan", "checker", "checker-status")
    parser.add_argument("service", choices=services)
    service = parser.parse_args().service
    if service == "configure":
        password = sys.stdin.readline(1026).rstrip("\n")
        try:
            validate_new_password(password, username="operator")
        except PasswordPolicyError as exc:
            sys.exit(f"{exc.code}: {exc}")
        for key in (
            "BEACON_RUNTIME_OWNER_DB_PASSWORD",
            "BEACON_RUNTIME_APP_DB_PASSWORD",
            "BEACON_RUNTIME_SOURCE_DB_PASSWORD",
            "BEACON_RUNTIME_SMTP_DB_PASSWORD",
            "BEACON_RUNTIME_RECOVERY_MAIL_DB_PASSWORD",
            "BEACON_RUNTIME_RECOVERY_CLEANUP_DB_PASSWORD",
            "BEACON_RUNTIME_SESSION_KEY",
        ):
            print(f"{key}={secrets.token_urlsafe(48)}")
        for key in ("BEACON_RUNTIME_TENANT_ID", "BEACON_RUNTIME_OPERATOR_ID", "BEACON_RUNTIME_EVALUATOR_ID"):
            print(f"{key}={uuid4()}")
        print(f"BEACON_RUNTIME_OPERATOR_HASH='{hash_password(password)}'")
    elif service == "setup":
        setup()
    elif service == "web":
        web()
    elif service == "evaluator":
        evaluator()
    elif service == "checker-plan":
        evaluator("tools.compose_checker")
    elif service in ("checker", "checker-status"):
        exec_python("tools.compose_checker", service, env={})
    elif service == "tls-validate":
        candidate = managed_validation()
        check_managed_context(candidate)
        print(json.dumps(candidate.metadata(native_origin(), None), indent=2))
    elif service == "health":
        if tls_config.managed_mode():
            tls_config.managed_health(tls_config.ACTIVE, native_origin())
        else:
            context = ssl.create_default_context(cafile=str(TLS / "server.crt"))
            with urllib.request.urlopen("https://127.0.0.1:8443/health/ready", context=context, timeout=2):
                pass
    else:
        module, flag = SOURCE_COMMANDS[service]
        archive = SOURCE_DIR
        options: tuple[str, ...] = ()
        if service == "cvelist":
            archive = "/var/lib/beacon/cvelist/cves.zip"
            module = "tools.cvelist_selection"
        elif service == "cisco":
            options = ("--supported-families", "--include-history")
        elif service == "fortinet-history":
            enabled = os.environ.get("BEACON_RUNTIME_FORTINET_HISTORY_ENABLED", "0")
            if enabled not in {"0", "1"}:
                raise ValueError("BEACON_RUNTIME_FORTINET_HISTORY_ENABLED must be 0 or 1")
            if enabled == "0":
                print("Fortinet historical sync is disabled.")
                return
            archive += "/fortinet-history"
            options = ("--limit", "20", "--interval-seconds", "180", "--refresh-seconds", "604800")
        exec_python(module, archive, *options, env={
            flag: "1",
            "BEACON_DATABASE_URL": db_url(SOURCE, secret("BEACON_RUNTIME_SOURCE_DB_PASSWORD")),
        })


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError, psycopg.Error) as exc:
        # Connection errors may include installation details; do not echo raw exceptions.
        if isinstance(exc, (ValueError, KeyError, RuntimeError)):
            print(str(exc), file=sys.stderr)
        else:
            print(f"Compose service failed: {type(exc).__name__}", file=sys.stderr)
        raise SystemExit(1) from None
