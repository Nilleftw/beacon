"""Run PostgreSQL integration tests via the integration-only Compose service."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4

import psycopg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from psycopg import sql
from sqlalchemy import create_engine, insert

from beacon.cisco_db import import_cisco, sync_reviewed_firewall
from beacon.db import Base, MspGrant, PrincipalGrant, Tenant
from beacon.findings import evaluate_asset
from beacon.global_advisory_recipients import APP_GRANTS as GLOBAL_APP_GRANTS
from beacon.importer import import_csaf, import_cvrf, sync_current_to_db
from beacon.inventory import AssetInput, TrustedPrincipal, create_asset, create_site, update_asset_team
from beacon.kev import KEV_URL
from beacon.kev_db import import_kev
from beacon.local_auth import hash_password
from beacon.personal_advisories import SCOPE_GRANTS
from beacon.production_guard import EXPECTED_MIGRATION, TENANT_TABLES
from tools.compose_service import NETBOX_APP_GRANTS
from tools.work_demo import SITE_NAME, seed_work_demo

ROOT = Path(__file__).resolve().parents[1]


def generate_demo_login() -> tuple[str, str]:
    """Return a fresh disposable login password and its stored hash."""
    password = secrets.token_urlsafe(24)
    return password, hash_password(password)


def demo_certificate(directory: Path, host: str = "127.0.0.1") -> tuple[Path, Path]:
    """Create a one-day certificate for the disposable demo's exact IP address."""
    from datetime import UTC, datetime, timedelta

    key = ec.generate_private_key(ec.SECP256R1())
    address = ipaddress.ip_address(host)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(minutes=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(address),
        ]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path, cert_path = directory / "demo.key", directory / "demo.crt"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return key_path, cert_path


def free_port(host: str = "127.0.0.1") -> int:
    with socket.socket() as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def lan_ipv4() -> str:
    """Pick one active private Wi-Fi/Ethernet IPv4 address, never a public bind."""
    try:
        probe = subprocess.run(["ip", "-j", "-4", "addr", "show", "scope", "global"],
                               capture_output=True, text=True, check=False, timeout=3)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("LAN address discovery failed") from exc
    if probe.returncode:
        raise RuntimeError("LAN address discovery failed")
    try:
        interfaces = json.loads(probe.stdout)
    except ValueError as exc:
        raise RuntimeError("LAN address discovery returned invalid data") from exc
    if not isinstance(interfaces, list):
        raise RuntimeError("LAN address discovery returned invalid data")
    candidates: list[tuple[int, str]] = []
    for interface in interfaces:
        if not isinstance(interface, dict):
            continue
        name = interface.get("ifname", "")
        if "UP" not in interface.get("flags", []) or not isinstance(name, str):
            continue
        if name.startswith("wl"):
            priority = 0
        elif name.startswith(("en", "eth")):
            priority = 1
        else:
            continue
        for info in interface.get("addr_info", []):
            if not isinstance(info, dict):
                continue
            host = info.get("local")
            try:
                address = ipaddress.IPv4Address(host)
            except (ValueError, ipaddress.AddressValueError):
                continue
            if address.is_private and not address.is_loopback and not address.is_link_local:
                candidates.append((priority, str(address)))
    if not candidates:
        raise RuntimeError("no active private LAN IPv4 address found")
    return min(candidates)[1]


def restore_drill(project: str, port: int, password: str) -> int:
    """Dump synthetic DB, restore into a fresh DB and verify data and schema."""
    container = f"{project}_db_1"
    marker_id = uuid4()
    with psycopg.connect(host="127.0.0.1", port=port, dbname="beacon_test",
                         user="beacon_test", password=password) as connection:
        connection.execute("INSERT INTO tenants (id, name) VALUES (%s, %s)",
                           (marker_id, "Synthetic restore marker"))
    dump = subprocess.run([
        "podman", "exec", container, "pg_dump", "-Fc", "-U", "beacon_test",
        "-d", "beacon_test",
    ], capture_output=True, check=False)
    if dump.returncode or not dump.stdout:
        print("Synthetic database dump failed.", file=sys.stderr)
        return 2
    with psycopg.connect(host="127.0.0.1", port=port, dbname="postgres",
                         user="beacon_test", password=password, autocommit=True) as connection:
        connection.execute("CREATE DATABASE beacon_restore_check")
    restored = subprocess.run([
        "podman", "exec", "-i", container, "pg_restore", "--no-owner",
        "-U", "beacon_test", "-d", "beacon_restore_check",
    ], input=dump.stdout, capture_output=True, check=False)
    if restored.returncode:
        print("Synthetic database restore failed.", file=sys.stderr)
        return 2
    tables = sorted(set(Base.metadata.tables) | {
        "session_policy", "local_login_policy", "local_login_attempts", "local_login_rate_windows",
        "entra_advisory_accounts",
        "personal_advisory_subscriptions", "personal_advisory_jobs", "personal_advisory_tokens",
        "assignment_notices", "assignment_notice_preferences", "api_tokens", "api_token_intake",
    })
    counts: list[dict[str, int]] = []
    for database in ("beacon_test", "beacon_restore_check"):
        with psycopg.connect(host="127.0.0.1", port=port, dbname=database,
                             user="beacon_test", password=password) as connection:
            table_counts: dict[str, int] = {}
            for table in tables:
                row = connection.execute(
                    sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table))
                ).fetchone()
                if row is None:
                    raise RuntimeError("restore count query returned no row")
                table_counts[table] = int(row[0])
            counts.append(table_counts)
            version = connection.execute("SELECT version_num FROM alembic_version").fetchone()
            if version is None or version[0] != EXPECTED_MIGRATION:
                print(f"Unexpected schema revision in {database}.", file=sys.stderr)
                return 2
            if database == "beacon_restore_check":
                guard = (ROOT / "docs/OPERATIONS.md").read_text().split(
                    "-- Prevent replay from this restored copy; preserve historical delivery results.", 1
                )[1].split("COMMIT;", 1)[0]
                connection.execute(guard)
                unsafe = connection.execute("""
                    SELECT EXISTS(SELECT 1 FROM entra_advisory_accounts WHERE approved OR eligible
                      OR mailbox IS NOT NULL OR digest IS NOT NULL OR pending IS NOT NULL)
                    OR EXISTS(SELECT 1 FROM assignment_notice_preferences WHERE enabled)
                    OR EXISTS(SELECT 1 FROM assignment_notices WHERE mail_status IN ('PENDING','RUNNING'))
                    OR EXISTS(SELECT 1 FROM personal_advisory_subscriptions WHERE enabled)
                    OR EXISTS(SELECT 1 FROM personal_advisory_jobs WHERE status IN ('PENDING','RUNNING'))
                    OR EXISTS(SELECT 1 FROM personal_advisory_tokens)
                    OR has_function_privilege('public',
                      'set_entra_mail_permission(uuid,uuid,uuid,uuid,boolean)','EXECUTE')
                """).fetchone()
                if unsafe != (False,):
                    raise RuntimeError("Restored personal mail is unsafe")
                marker = connection.execute(
                    "SELECT name FROM tenants WHERE id = %s", (marker_id,),
                ).fetchone()
                if marker != ("Synthetic restore marker",):
                    print("Restored tenant marker differs.", file=sys.stderr)
                    return 2
                policies = connection.execute(
                    "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'public' AND c.relname = ANY(%s)", (list(TENANT_TABLES),),
                ).fetchall()
                if len(policies) != len(TENANT_TABLES) or not all(
                    enabled and forced for _, enabled, forced in policies
                ):
                    print("Restored tenant RLS is incomplete.", file=sys.stderr)
                    return 2
                triggers = connection.execute(
                    "SELECT tgname FROM pg_trigger WHERE tgname = ANY(%s)",
                    (["advisory_revision_immutable", "evaluation_history_immutable",
                      "workflow_events_immutable", "audit_events_immutable",
                      "asset_observations_immutable", "kev_entries_immutable",
                      "kev_snapshots_immutable", "epss_scores_immutable",
                      "epss_snapshots_immutable", "advisory_descriptions_immutable",
                      "fortinet_rating_evidence_immutable"],),
                ).fetchall()
                if len(triggers) != 11:
                    print("Restored immutable triggers are incomplete.", file=sys.stderr)
                    return 2
    if counts[0] != counts[1]:
        print("Restored database row counts differ.", file=sys.stderr)
        return 2
    print(json.dumps({"restore_drill": "passed", "tables_compared": len(tables),
                      "tenant_rows": counts[1]["tenants"]}, sort_keys=True))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-limit", type=int, default=0)
    parser.add_argument("--demo", action="store_true", help="serve a disposable synthetic P1 demo")
    parser.add_argument("--local-demo", action="store_true",
                        help="serve a disposable synthetic HTTPS demo with local login")
    parser.add_argument("--lan-demo", action="store_true",
                        help="serve the disposable HTTPS demo on a private LAN address")
    parser.add_argument("--cisco-firewall-demo", action="store_true",
                        help="seed synthetic ASA and FTD devices and fetch the reviewed official advisories")
    parser.add_argument("--work-demo", action="store_true",
                        help="prepare a single site with four synthetic devices and reviewed advisories")
    parser.add_argument("--web-smoke", action="store_true",
                        help="verify the built web interface with the real API and a synthetic database")
    parser.add_argument("--windows-live", action="store_true",
                        help="exercise Windows Server with live public MSRC and synthetic inventory")
    parser.add_argument("--advisory-workflow", action="store_true",
                        help="focus --web-smoke on the real-API Advisory details workflow")
    parser.add_argument("--accounts", action="store_true",
                        help="focus --web-smoke on local account administration")
    parser.add_argument("--restore-drill", action="store_true",
                        help="dump and restore the disposable synthetic test database")
    args = parser.parse_args()
    if args.windows_live and (not args.web_smoke or args.accounts or args.advisory_workflow):
        parser.error("--windows-live requires --web-smoke alone")
    if sum((args.demo, args.local_demo, args.lan_demo, args.web_smoke)) > 1:
        parser.error("choose only one demo mode")
    if not 0 <= args.live_limit <= 50:
        parser.error("--live-limit must be between 0 and 50")
    if (args.advisory_workflow or args.accounts) and not args.web_smoke:
        parser.error("focused web checks require --web-smoke")
    if args.advisory_workflow and args.accounts:
        parser.error("choose one focused Carbon check")
    local_login_demo = args.local_demo or args.lan_demo or args.web_smoke
    if args.web_smoke:
        if args.live_limit or args.work_demo or args.cisco_firewall_demo or args.restore_drill:
            parser.error("--web-smoke uses only its own synthetic fixtures")
        if not (ROOT / "web/dist/index.html").is_file():
            parser.error("run make build first")
    if args.cisco_firewall_demo and not (args.demo or local_login_demo):
        parser.error("--cisco-firewall-demo requires a demo mode")
    if args.work_demo and (not local_login_demo or args.cisco_firewall_demo or args.live_limit):
        parser.error("--work-demo requires local or LAN login and its own source set")
    demo_host = lan_ipv4() if args.lan_demo else "127.0.0.1"
    password = secrets.token_urlsafe(32)
    app_password = secrets.token_urlsafe(32)
    port = free_port()
    project = f"beacon-integration-{os.getpid()}"
    env = os.environ.copy()
    env["BEACON_TEST_DB_PASSWORD"] = password
    env["BEACON_TEST_DB_PORT"] = str(port)
    env["BEACON_DATABASE_URL"] = (
        f"postgresql+psycopg://beacon_test:{quote(password, safe='')}"
        f"@127.0.0.1:{port}/beacon_test"
    )
    app_role = f"beacon_app_{os.getpid()}"
    env["BEACON_APP_DATABASE_URL"] = (
        f"postgresql+psycopg://{app_role}:{quote(app_password, safe='')}"
        f"@127.0.0.1:{port}/beacon_test"
    )
    compose = [str(ROOT / ".venv/bin/podman-compose"), "-f", str(ROOT / "compose.test.yaml"), "-p", project]
    started = False
    try:
        up = subprocess.run([*compose, "up", "-d"], cwd=ROOT, env=env, capture_output=True, check=False)
        if up.returncode:
            print("Integration database failed to start (Compose).", file=sys.stderr)
            return 2
        started = True
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            try:
                with psycopg.connect(
                    host="127.0.0.1", port=port, dbname="beacon_test",
                    user="beacon_test", password=password, connect_timeout=2,
                ):
                    break
            except psycopg.OperationalError:
                time.sleep(0.5)
        else:
            print("Integration database did not become ready.", file=sys.stderr)
            return 2
        migrate = subprocess.run(
            [str(ROOT / ".venv/bin/python"), "-m", "alembic", "upgrade", "head"],
            cwd=ROOT, env=env, check=False,
        )
        if migrate.returncode:
            return migrate.returncode
        with psycopg.connect(
            host="127.0.0.1", port=port, dbname="beacon_test",
            user="beacon_test", password=password,
        ) as connection:
            if args.windows_live:
                from tools.compose_service import SOURCE_GRANTS

                source_password = secrets.token_urlsafe(32)
                windows_source_url = (f"postgresql+psycopg://windows_source:{source_password}"
                              f"@127.0.0.1:{port}/beacon_test")
                connection.execute(sql.SQL("CREATE ROLE windows_source LOGIN PASSWORD {}").format(
                    sql.Literal(source_password)))
                for grant in SOURCE_GRANTS:
                    connection.execute(sql.SQL("GRANT {} TO windows_source").format(sql.SQL(grant)))
            connection.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(app_role), sql.Literal(app_password)
                ),
            )
            connection.execute(
                sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(app_role))
            )
            for grant in (*GLOBAL_APP_GRANTS, *SCOPE_GRANTS, *NETBOX_APP_GRANTS,
                "SELECT, INSERT, UPDATE(revoked_at,last_used_at,rate_minute,rate_count) ON api_tokens",
                "SELECT, UPDATE(rate_minute,rate_count) ON api_token_intake",
                "SELECT, UPDATE(enabled, ready) ON cve_selection",
                "SELECT, UPDATE(recovery_requested) ON cve_archive_download",
                "SELECT, UPDATE(enabled) ON native_vendor_modules",
                "SELECT, UPDATE(products, excluded_products, generation) ON vendor_product_settings",
                "SELECT ON vendor_catalog_snapshots",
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
                "EXECUTE ON FUNCTION public.known_entra_assignment_targets(uuid,uuid)",
                "EXECUTE ON FUNCTION public.assignment_notice_preference(uuid,uuid,uuid)",
                "EXECUTE ON FUNCTION public.set_assignment_notice_preference(uuid,uuid,uuid,boolean)",
                "EXECUTE ON FUNCTION public.record_assignment_notice(uuid,uuid,uuid,uuid)",
                "EXECUTE ON FUNCTION public.list_assignment_notices(uuid,uuid,uuid)",
                "EXECUTE ON FUNCTION public.assignment_notice_history"
                "(uuid,uuid,uuid,boolean,integer,integer)",
                "EXECUTE ON FUNCTION public.assignment_notice_counts(uuid,uuid,uuid)",
                "EXECUTE ON FUNCTION public.assignment_notice_unread(uuid,uuid,uuid)",
                "EXECUTE ON FUNCTION public.read_assignment_notices(uuid,uuid,uuid,uuid)",
                "EXECUTE ON FUNCTION public.configure_personal_advisory_subscription(uuid,boolean,text[])",
                "EXECUTE ON FUNCTION public.personal_advisory_candidates()",
                "EXECUTE ON FUNCTION public.enqueue_personal_advisory(text,text,text[],jsonb)",
                "EXECUTE ON FUNCTION public.unsubscribe_personal_advisory(text)",
                "SELECT, INSERT, UPDATE, DELETE ON external_notification_contacts",
                "SELECT, DELETE ON external_notification_tokens",
                "EXECUTE ON FUNCTION public.redeem_external_notification_token(text,text)",
                "EXECUTE ON FUNCTION public.request_smtp_test(uuid,text)",
                "EXECUTE ON FUNCTION public.request_notification_test(uuid,text)",
                "EXECUTE ON FUNCTION public.smtp_test_status(uuid)",
                "SELECT, INSERT, UPDATE ON finding_alert_subscriptions, finding_alert_jobs",
                "SELECT, INSERT, UPDATE ON report_mail_jobs",
                "EXECUTE ON FUNCTION public.report_mail_actor_valid(uuid,text,uuid[])",
                "EXECUTE ON FUNCTION public.report_mail_ready(public.report_mail_jobs)",
                "EXECUTE ON FUNCTION public.report_mail_rate(uuid,text,uuid[],boolean,integer)",
                "EXECUTE ON FUNCTION public.report_mail_account_options(uuid,text,uuid[],boolean)",
                "EXECUTE ON FUNCTION public.report_mail_account_address(uuid,text,uuid[],uuid,boolean)",
                "SELECT, INSERT ON finding_alert_seen",
                "EXECUTE ON FUNCTION public.finding_alert_options()",
            ):
                connection.execute(sql.SQL("GRANT {} TO {}").format(sql.SQL(grant), sql.Identifier(app_role)))

            connection.execute(sql.SQL(
                "GRANT SELECT ON tenants, principal_grants, sites, assets TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT, DELETE ON team_registry TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT UPDATE (name) ON team_registry TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON user_team_memberships TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT ON msp_grants TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT INSERT ON sites, assets TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT ON advisories, advisory_revisions, advisory_product_scopes, "
                "findings, evaluation_history TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT INSERT, UPDATE ON findings TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT INSERT ON evaluation_history TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT ON workflow_events, finding_assignment_events TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE ON entra_assignment_profiles TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE ON notification_outbox TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT ON msrc_requests TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, UPDATE(years) ON source_history_settings TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT ON ingestion_runs TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT ON kev_snapshots, kev_entries TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT ON epss_snapshots, epss_scores TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT ON advisory_descriptions, fortinet_rating_evidence TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE ON evaluation_jobs TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT ON audit_events TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT ON asset_observations TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT UPDATE ON assets TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT UPDATE (name, retired_at, site_code) ON sites TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT UPDATE (name, customer_code, cmdb_id, responsible_team, retired_at, deleted_at)"
                " ON tenants TO {}"
            ).format(sql.Identifier(app_role)))
            if args.web_smoke:
                connection.execute(sql.SQL(
                    "GRANT INSERT (id, name, customer_code, cmdb_id) ON tenants TO {}"
                ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT DELETE ON sites TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON auth_sessions TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, UPDATE ON local_login_policy TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, UPDATE(idle_minutes, maximum_minutes) ON session_policy TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE ON local_login_attempts, local_login_rate_windows, "
                "managed_local_accounts, account_invitations TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT ON managed_local_roles TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT ON bootstrap_local_credential, local_recovery_addresses TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON device_models TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON device_model_names TO {}"
            ).format(sql.Identifier(app_role)))
            connection.execute(sql.SQL(
                "GRANT SELECT ON alembic_version TO {}"
            ).format(sql.Identifier(app_role)))
        if args.demo or local_login_demo:
            tenant_id, principal_id = uuid4(), uuid4()
            live_archive: tempfile.TemporaryDirectory[str] | None = None
            owner_engine = create_engine(env["BEACON_DATABASE_URL"])
            app_engine = create_engine(env["BEACON_APP_DATABASE_URL"])
            try:
                with owner_engine.begin() as connection:
                    connection.execute(insert(Tenant).values(
                        id=tenant_id, name="Synthetic Customer A",
                        customer_code="LAB" if args.windows_live else None,
                    ))
                    connection.execute(insert(PrincipalGrant).values(
                        tenant_id=tenant_id, principal_id=principal_id, role="admin",
                    ))
                    if args.web_smoke:
                        connection.execute(insert(MspGrant).values(principal_id=principal_id, role="admin"))
                if args.work_demo:
                    principal = TrustedPrincipal(principal_id)
                    try:
                        seed_work_demo(
                            owner_engine, app_engine, tenant_id, principal, ROOT / "data/work-demo",
                        )
                    except (OSError, ValueError, RuntimeError) as exc:
                        print(f"Work demo preparation failed: {type(exc).__name__}", file=sys.stderr)
                        return 2
                else:
                    fixture = ROOT / "tests/fixtures/live-csaf/fg-ir-26-247.csaf.json"
                    source_url = (
                        "https://filestore.fortinet.com/fortiguard/psirt/"
                        "csaf_improper-certificate-validation-in-radius-protocol_fg-ir-26-247.json"
                    )
                    import_csaf(owner_engine, fixture.read_bytes(), source_url)
                    cisco_path = "2026/cisco-sa-synthetic-iosxe.json"
                    cisco_raw = json.dumps({
                        "document": {"csaf_version": "2.0", "category": "csaf_security_advisory",
                                     "tracking": {"id": "cisco-sa-synthetic-iosxe", "status": "final"}},
                        "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
                            "branches": [{"category": "product_family",
                                "name": "Cisco IOS XE Software",
                                "branches": [{"category": "product_version", "name": "17.9",
                                    "branches": [{"category": "service_pack", "name": "17.9.4",
                                        "product": {"name": "17.9.4",
                                                    "product_id": "CSAFPID-SYNTHETIC"}}]}]}]}]},
                        "vulnerabilities": [{"product_status": {
                            "known_affected": ["CSAFPID-SYNTHETIC"]}}],
                    }).encode()
                    cisco_checksum = (hashlib.sha512(cisco_raw).hexdigest()
                                      + "  cisco-sa-synthetic-iosxe.json").encode()
                    import_cisco(owner_engine, cisco_raw, cisco_checksum, cisco_path)
                    principal = TrustedPrincipal(principal_id)
                    site = create_site(app_engine, principal, tenant_id, "Synthetic Site")
                    for hostname, version in (
                        ("manager.example", "7.4.9"),
                        ("unknown.example", "7.4.9 build6002"),
                    ):
                        asset = create_asset(app_engine, principal, tenant_id, AssetInput(
                            site, hostname, "fortinet", "fortimanager", version,
                        ))
                        evaluate_asset(app_engine, principal, tenant_id, asset,
                                       "fortinet", "FG-IR-26-247")
                        if args.web_smoke and hostname == "manager.example":
                            update_asset_team(
                                app_engine, principal, tenant_id, asset, None, "Network & Security East",
                            )
                    if args.advisory_workflow:
                        other_tenant = uuid4()
                        with owner_engine.begin() as connection:
                            connection.execute(insert(Tenant).values(
                                id=other_tenant, name="Synthetic Customer B",
                            ))
                        other_site = create_site(app_engine, principal, other_tenant, "Synthetic Site B")
                        for customer, customer_site, hostname in (
                            (tenant_id, site, "batch-first.example"),
                            (tenant_id, site, "batch-second.example"),
                            (other_tenant, other_site, "other-customer.example"),
                        ):
                            asset = create_asset(app_engine, principal, customer, AssetInput(
                                customer_site, hostname, "fortinet", "fortimanager", "7.4.9",
                            ))
                            evaluate_asset(app_engine, principal, customer, asset, "fortinet", "FG-IR-26-247")
                    if args.web_smoke:
                        # The CVRF fallback has no structured version rows in the revision API.
                        fallback = ROOT / "tests/fixtures/fortinet-cvrf/synthetic-fg-ir-21-165.xml"
                        import_cvrf(owner_engine, fallback.read_bytes(),
                                    "https://fortiguard.fortinet.com/psirt/cvrf/FG-IR-21-165")
                        kev = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
                        kev["vulnerabilities"][0]["cveID"] = "CVE-2026-126232"
                        import_kev(owner_engine, json.dumps(kev).encode(), KEV_URL)
                    cisco_asset = create_asset(app_engine, principal, tenant_id, AssetInput(
                        site, "iosxe-synthetic.example", "cisco", "ios_xe", "17.9.4",
                    ))
                    evaluate_asset(app_engine, principal, tenant_id, cisco_asset,
                                   "cisco", "cisco-sa-synthetic-iosxe")
                    if args.cisco_firewall_demo:
                        with tempfile.TemporaryDirectory(prefix="beacon-cisco-firewall-demo-") as archive:
                            firewall_advisories = sync_reviewed_firewall(owner_engine, Path(archive))
                        firewall_site = create_site(app_engine, principal, tenant_id, "Cisco Firewall Lab")
                        for hostname, product, version, model in (
                            ("asa-lab.example", "asa", "9.20.3.4", "FPR-1010"),
                            ("ftd-lab.example", "ftd", "7.4.2", "FPR-2110"),
                        ):
                            firewall_asset = create_asset(app_engine, principal, tenant_id, AssetInput(
                                firewall_site, hostname, "cisco", product, version, model=model,
                            ))
                            for advisory in firewall_advisories:
                                result = evaluate_asset(app_engine, principal, tenant_id, firewall_asset,
                                                        "cisco", str(advisory["advisory_id"]))
                                if result["match_state"] != "AFFECTED":
                                    raise RuntimeError("reviewed Cisco firewall demo did not match")
                if args.live_limit:
                    live_archive = tempfile.TemporaryDirectory(prefix="beacon-live-demo-")
                    try:
                        live = sync_current_to_db(
                            owner_engine, Path(live_archive.name), args.live_limit,
                        )
                        live_status = ("PARTIAL" if live["failures"] else
                                       "LIMITED" if live["attempted"] < live["discovered"]
                                       else "COMPLETE")
                        print(json.dumps({
                            "live_current_feed": live_status,
                            "discovered": live["discovered"],
                            "attempted": live["attempted"],
                            "imported": len(live["imported"]),
                            "failure_count": len(live["failures"]),
                        }, sort_keys=True), flush=True)
                    except (OSError, ValueError, TimeoutError) as exc:
                        print(json.dumps({
                            "live_current_feed": "FAILED", "error_type": type(exc).__name__,
                        }), flush=True)
            finally:
                app_engine.dispose()
                owner_engine.dispose()
            api_port, web_port = free_port(), free_port(demo_host)
            env.update({"BEACON_DATABASE_URL": env["BEACON_APP_DATABASE_URL"],
                        "BEACON_API_TARGET": f"http://127.0.0.1:{api_port}"})
            tls_directory: Path | None = None
            demo_password = ""
            if local_login_demo:
                env.pop("BEACON_DEV_AUTH", None)
                demo_password, demo_password_hash = generate_demo_login()
                env.update({
                    "BEACON_ENV": "production", "BEACON_AUTH_MODE": "local",
                    "BEACON_ENABLE_PRODUCTION_API": "1",
                    "BEACON_ENABLE_PRODUCTION_WORKER": "1",
                    "BEACON_WORKER_TENANT_ID": str(tenant_id),
                    "BEACON_WORKER_PRINCIPAL_ID": str(principal_id),
                    "BEACON_PUBLIC_ORIGIN": f"https://{demo_host}:{web_port}",
                    "BEACON_DEMO_BIND_HOST": demo_host,
                    "BEACON_SESSION_KEY": secrets.token_urlsafe(48),
                    "BEACON_LOCAL_USERNAME": "operator",
                    "BEACON_LOCAL_PASSWORD_HASH": demo_password_hash,
                    "BEACON_LOCAL_PRINCIPAL_ID": str(principal_id),
                    "BEACON_LOCAL_CUSTOMER_TENANT_ID": str(tenant_id),
                })
                tls_directory = Path(tempfile.mkdtemp(prefix="beacon-tls-"))
                key_path, cert_path = demo_certificate(tls_directory, demo_host)
                env["BEACON_DEMO_TLS_KEY"] = str(key_path)
                env["BEACON_DEMO_TLS_CERT"] = str(cert_path)
            else:
                env.update({
                    "BEACON_ENV": "development", "BEACON_DEV_AUTH": "1",
                    "BEACON_DEV_TENANT_ID": str(tenant_id),
                    "BEACON_DEV_PRINCIPAL_ID": str(principal_id),
                })
            api_entry = ("beacon.production:create_app_from_env" if local_login_demo
                         else "beacon.api:create_app")
            processes: list[subprocess.Popen[bytes]] = []
            try:
                if args.web_smoke:
                    env.pop("BEACON_WEB_VARIANT", None)
                    env.update({
                        "UVICORN_SSL_KEYFILE": env["BEACON_DEMO_TLS_KEY"],
                        "UVICORN_SSL_CERTFILE": env["BEACON_DEMO_TLS_CERT"],
                    })
                    processes.append(subprocess.Popen([
                        "make", "start", f"WEB_PORT={web_port}",
                    ], cwd=ROOT, env=env, start_new_session=True))
                    node = shutil.which("node")
                    if node is None:
                        raise RuntimeError("Node is required for the web browser check")
                    if args.windows_live:
                        for module, worker_env in (
                            ("tools.run_msrc_source_worker", {
                                "BEACON_ENABLE_MSRC_WORKER": "1",
                                "BEACON_DATABASE_URL": windows_source_url,
                            }),
                            ("tools.run_prod_worker", env),
                        ):
                            processes.append(subprocess.Popen(
                                [str(ROOT / ".venv/bin/python"), "-m", module],
                                cwd=ROOT, env=worker_env, start_new_session=True,
                            ))
                    result = subprocess.run(
                        [node, ("web/windows-review.cjs" if args.windows_live else
                                "web/accounts-api-review.cjs" if args.accounts
                                else "web/browser-api-review.cjs")],
                        cwd=ROOT, env={
                            **os.environ,
                            "WEB_SMOKE_URL": f"https://127.0.0.1:{web_port}",
                            "WEB_SMOKE_PASSWORD": demo_password,
                            "WEB_ADVISORY_WORKFLOW": str(int(args.advisory_workflow)),
                        }, check=False, timeout=150 if args.windows_live else 90,
                    )
                    return result.returncode
                processes.append(subprocess.Popen([
                    str(ROOT / ".venv/bin/python"), "-m", "uvicorn",
                    api_entry,
                    "--factory", "--no-proxy-headers", "--host", "127.0.0.1", "--port", str(api_port),
                ], cwd=ROOT, env=env, start_new_session=True))
                processes.append(subprocess.Popen([
                    str(ROOT / "tools/pnpm.sh"), "--dir", "frontend", "dev", "--port",
                    str(web_port), "--strictPort",
                ], cwd=ROOT, env=env, start_new_session=True))
                worker_module = ("tools.run_prod_worker" if local_login_demo
                                 else "tools.run_dev_worker")
                processes.append(subprocess.Popen([
                    str(ROOT / ".venv/bin/python"), "-m", worker_module,
                ], cwd=ROOT, env=env, start_new_session=True))
                if local_login_demo:
                    label = "LAN" if args.lan_demo else "local"
                    print(f"Synthetic {label} login demo: https://{demo_host}:{web_port}", flush=True)
                    print("Username: operator", flush=True)
                    print(f"Temporary password: {demo_password}", flush=True)
                    demo_password = ""
                    print("Accept the temporary self-signed certificate.", flush=True)
                    if args.lan_demo:
                        print("Open this address on a phone on the same local network.", flush=True)
                else:
                    print(f"Synthetic development demo: http://127.0.0.1:{web_port}", flush=True)
                if args.work_demo:
                    print(f"Demo route: Sites → {SITE_NAME} → Findings", flush=True)
                print("Ctrl-C stops the servers and temporary database.", flush=True)
                while all(process.poll() is None for process in processes):
                    time.sleep(0.5)
                return 2
            except KeyboardInterrupt:
                return 0
            finally:
                for process in reversed(processes):
                    process.terminate()
                for process in reversed(processes):
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                if tls_directory is not None:
                    shutil.rmtree(tls_directory)
                if live_archive is not None:
                    live_archive.cleanup()
        tests = subprocess.run(
            [str(ROOT / ".venv/bin/python"), "-m", "pytest", "-q", "-m", "integration"],
            cwd=ROOT, env=env, check=False,
        )
        if tests.returncode:
            return tests.returncode
        if args.restore_drill:
            return restore_drill(project, port, password)
        if args.live_limit == 0:
            return 0
        with tempfile.TemporaryDirectory(prefix="beacon-live-") as archive:
            live = subprocess.run(
                [str(ROOT / ".venv/bin/python"), "-m", "beacon", "sync-current-db",
                 archive, "--limit", str(args.live_limit)],
                cwd=ROOT, env=env, capture_output=True, check=False,
            )
            if live.returncode:
                print("Live current-feed database sync failed; see source status.", file=sys.stderr)
                return live.returncode
            summary = json.loads(live.stdout)
            print(json.dumps({
                "discovered": summary["discovered"],
                "attempted": summary["attempted"],
                "imported": len(summary["imported"]),
                "failures": len(summary["failures"]),
            }, sort_keys=True))
            return 0
    finally:
        if started:
            old_handler = signal.signal(signal.SIGINT, signal.SIG_IGN)
            try:
                subprocess.run([*compose, "down", "-v"], cwd=ROOT, env=env,
                               capture_output=True, check=False)
            finally:
                signal.signal(signal.SIGINT, old_handler)


if __name__ == "__main__":
    raise SystemExit(main())
