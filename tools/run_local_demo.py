"""Run the persistent Beacon demo with synthetic inventory."""

from __future__ import annotations

import argparse
import fcntl
import getpass
import ipaddress
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote
from uuid import UUID, uuid4

import psycopg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from psycopg import sql
from sqlalchemy import create_engine, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from beacon.db import Asset, PrincipalGrant, Site, Tenant
from beacon.inventory import AssetInput, TrustedPrincipal, create_asset, create_site
from beacon.local_auth import _valid_hash, hash_password
from tools.run_integration import lan_ipv4
from tools.run_persistent_fortinet_source import (
    ROOT,
    STORE,
    _compose,
    _compose_env,
    _password,
    _port,
    _ready,
)

APP_ROLE = "beacon_pilot_app"


def _web_port(host: str) -> int:
    raw = os.environ.get("BEACON_PILOT_PORT", "8443")
    try:
        port = int(raw)
    except ValueError as exc:
        raise ValueError("invalid pilot HTTPS port") from exc
    if not 1024 <= port <= 65535:
        raise ValueError("invalid pilot HTTPS port")
    with socket.socket() as probe:
        try:
            probe.bind((host, port))
        except OSError as exc:
            raise RuntimeError("pilot HTTPS port is unavailable") from exc
    return port


def _secret(name: str) -> str:
    path = STORE / name
    if path.is_symlink():
        raise ValueError("pilot secret path must not be a symlink")
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if path.stat().st_mode & 0o077:
            raise ValueError("pilot secret file has unsafe permissions")
        value = path.read_text().strip()
        if len(value) < 32:
            raise ValueError("pilot secret file is invalid")
        return value
    value = secrets.token_urlsafe(48)
    with os.fdopen(handle, "w") as stream:
        stream.write(value + "\n")
    return value


def _identity() -> tuple[UUID, UUID]:
    path = STORE / "pilot-identity.json"
    if path.is_symlink():
        raise ValueError("pilot identity path must not be a symlink")
    if path.exists():
        if path.stat().st_mode & 0o077:
            raise ValueError("pilot identity file has unsafe permissions")
        data = json.loads(path.read_text())
        if not isinstance(data, dict) or set(data) != {"tenant_id", "principal_id"}:
            raise ValueError("invalid pilot identity file")
        return UUID(data["tenant_id"]), UUID(data["principal_id"])
    tenant_id, principal_id = uuid4(), uuid4()
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w") as stream:
        json.dump({"tenant_id": str(tenant_id), "principal_id": str(principal_id)}, stream)
    return tenant_id, principal_id


def _password_hash() -> str:
    path = STORE / "pilot-password-hash"
    if path.is_symlink():
        raise ValueError("pilot password path must not be a symlink")
    if path.exists():
        if path.stat().st_mode & 0o077:
            raise ValueError("pilot password hash has unsafe permissions")
        value = path.read_text().strip()
        if not _valid_hash(value):
            raise ValueError("pilot password hash is invalid")
        return value
    password = getpass.getpass("Choose persistent synthetic pilot password (16+ characters): ")
    encoded = hash_password(password)
    password = ""
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w") as stream:
        stream.write(encoded + "\n")
    return encoded


def _certificate(host: str) -> tuple[Path, Path]:
    key_path, cert_path = STORE / "pilot.key", STORE / "pilot.crt"
    if key_path.is_symlink() or cert_path.is_symlink():
        raise ValueError("pilot certificate path must not be a symlink")
    if key_path.exists() and cert_path.exists():
        if key_path.stat().st_mode & 0o077:
            raise ValueError("pilot TLS key has unsafe permissions")
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if (ipaddress.ip_address(host) in san.get_values_for_type(x509.IPAddress)
            and cert.not_valid_after_utc > datetime.now(UTC) + timedelta(days=1)):
            return key_path, cert_path
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) - timedelta(minutes=1))
            .not_valid_after(datetime.now(UTC) + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address(host)),
            ]), critical=False).sign(key, hashes.SHA256()))
    handle = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "wb") as stream:
        stream.write(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key_path, cert_path


def _grant_app_role(owner_url: str, app_password: str, *, carbon: bool = False) -> None:
    with psycopg.connect(owner_url.replace("postgresql+psycopg://", "postgresql://", 1)) as connection:
        exists = connection.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (APP_ROLE,)).fetchone()
        if exists is None:
            connection.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(APP_ROLE), sql.Literal(app_password)))
        # These grants belong only to the loopback-database synthetic pilot.
        # Fail before touching privileges if the migrated protective policies are absent.
        policy_rows = connection.execute("""
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, p.polpermissive,
                   p.polcmd, pg_catalog.pg_get_expr(p.polqual, p.polrelid)
            FROM pg_catalog.pg_policy p
            JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relname IN ('sites', 'assets')
              AND p.polname = 'require_retirement_for_delete'
        """).fetchall()
        if set(policy_rows) != {
            ("sites", True, True, False, "d", "(retired_at IS NOT NULL)"),
            ("assets", True, True, False, "d", "(retired_at IS NOT NULL)"),
        }:
            raise RuntimeError("required inventory retirement policies not present in the pilot")
        safe_role = connection.execute("""
            SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)
            FROM pg_catalog.pg_roles WHERE rolname = %s
        """, (APP_ROLE,)).fetchone()
        if safe_role != (True,):
            raise RuntimeError("pilot app database role bypasses inventory safety")
        grants: tuple[str, ...] = (
            "USAGE ON SCHEMA public",
            "SELECT ON tenants, principal_grants, sites, assets, msp_grants",
            "SELECT ON bootstrap_local_credential, local_recovery_addresses",
            "SELECT ON advisories, advisory_revisions, advisory_product_scopes, findings, evaluation_history",
            "SELECT ON ingestion_runs, kev_snapshots, kev_entries, epss_snapshots, epss_scores",
            "SELECT ON advisory_descriptions, fortinet_rating_evidence",
            "SELECT ON audit_events, asset_observations",
            "SELECT ON alembic_version",
            "INSERT ON sites, assets, evaluation_history, audit_events, asset_observations",
            "SELECT, INSERT ON workflow_events, finding_assignment_events",
            "SELECT, INSERT, UPDATE ON entra_assignment_profiles",
            "SELECT, INSERT, DELETE ON team_registry",
            "UPDATE (name) ON team_registry",
            "SELECT, INSERT, UPDATE, DELETE ON user_team_memberships",
            "SELECT, UPDATE ON local_login_policy",
            "SELECT, UPDATE(idle_minutes, maximum_minutes) ON session_policy",
            "SELECT, INSERT, UPDATE ON findings, notification_outbox, evaluation_jobs",
            "SELECT, INSERT, UPDATE, DELETE ON auth_sessions",
            "SELECT, INSERT, UPDATE(revoked_at,last_used_at,rate_minute,rate_count) ON api_tokens",
            "SELECT, UPDATE(rate_minute,rate_count) ON api_token_intake",
            "SELECT, INSERT, UPDATE ON local_login_attempts, local_login_rate_windows",
            "UPDATE ON assets",
            "UPDATE (name, retired_at, site_code) ON sites",
            "DELETE ON sites, assets",
        )
        if carbon:
            grants += (
                "UPDATE (name, customer_code, cmdb_id, responsible_team, retired_at, deleted_at)"
                " ON tenants",
                "INSERT (id, name, customer_code, cmdb_id) ON tenants",
            )
        for grant in grants:
            connection.execute(sql.SQL("GRANT " + grant + " TO {}").format(sql.Identifier(APP_ROLE)))


def _seed(owner_url: str, app_url: str, tenant_id: UUID, principal_id: UUID) -> None:
    owner = create_engine(owner_url)
    app = create_engine(app_url)
    try:
        with owner.begin() as connection:
            tenants = set(connection.scalars(select(Tenant.id)))
            if tenants - {tenant_id}:
                raise RuntimeError("pilot database contains an unexpected customer")
            if tenant_id not in tenants:
                connection.execute(insert(Tenant).values(
                    id=tenant_id, name="Synthetic MSP Workspace"))
            else:
                connection.execute(update(Tenant).where(
                    Tenant.id == tenant_id, Tenant.name == "Synthetic Pilot Customer",
                ).values(name="Synthetic MSP Workspace"))
            connection.execute(insert(PrincipalGrant).values(
                tenant_id=tenant_id, principal_id=principal_id, role="admin",
            ).on_conflict_do_nothing())
        principal = TrustedPrincipal(principal_id)
        with owner.begin() as connection:
            site_id = connection.scalar(select(Site.id).where(
                Site.tenant_id == tenant_id, Site.name == "Synthetic Site"))
        if site_id is None:
            site_id = create_site(app, principal, tenant_id, "Synthetic Site")
        with owner.begin() as connection:
            asset_id = connection.scalar(select(Asset.id).where(
                Asset.tenant_id == tenant_id, Asset.site_id == site_id,
                Asset.hostname == "manager.example"))
        if asset_id is None:
            create_asset(app, principal, tenant_id, AssetInput(
                site_id, "manager.example", "fortinet", "fortimanager", "7.4.9"))
    finally:
        app.dispose()
        owner.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loopback", action="store_true", help="bind only to this computer")
    parser.add_argument("--ui", choices=("legacy", "web"), default="web",
                        help="serve the current or legacy frontend")
    args = parser.parse_args()
    if STORE.is_symlink():
        parser.error("pilot store must not be a symlink")
    STORE.mkdir(parents=True, exist_ok=True, mode=0o700)
    STORE.chmod(0o700)
    with (STORE / "runner.lock").open("a+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("source store or pilot is already active")
        host = "127.0.0.1" if args.loopback else lan_ipv4()
        port = _port()
        owner_password = _password()
        env = _compose_env(owner_password, port)
        _compose(env, "up")
        processes: list[subprocess.Popen[bytes]] = []
        try:
            _ready(owner_password, port)
            owner_url = (f"postgresql+psycopg://beacon_source:"
                         f"{quote(owner_password, safe='')}@127.0.0.1:{port}/beacon_source")
            env["BEACON_DATABASE_URL"] = owner_url
            migrated = subprocess.run([str(ROOT / ".venv/bin/python"), "-m", "alembic",
                                       "upgrade", "head"], cwd=ROOT, env=env, check=False)
            if migrated.returncode:
                return migrated.returncode
            app_password = _secret("pilot-app-password")
            session_key = _secret("pilot-session-key")
            tenant_id, principal_id = _identity()
            _grant_app_role(owner_url, app_password, carbon=args.ui == "web")
            app_url = (f"postgresql+psycopg://{APP_ROLE}:{quote(app_password, safe='')}"
                       f"@127.0.0.1:{port}/beacon_source")
            _seed(owner_url, app_url, tenant_id, principal_id)
            password_hash = _password_hash()
            frontend_package, frontend_build = (
                ("web", "build") if args.ui == "web"
                else ("frontend", "build")
            )
            built = subprocess.run([str(ROOT / "tools/pnpm.sh"), "--dir", frontend_package,
                                    frontend_build], cwd=ROOT, check=False)
            if built.returncode:
                raise RuntimeError(f"{args.ui} pilot frontend build failed")
            key_path, cert_path = _certificate(host)
            web_port = _web_port(host)
            env.update({
                "BEACON_ENV": "production", "BEACON_AUTH_MODE": "local",
                "BEACON_WEB_VARIANT": args.ui,
                "BEACON_ENABLE_PRODUCTION_API": "1",
                "BEACON_ENABLE_PRODUCTION_WORKER": "1",
                "BEACON_WORKER_TENANT_ID": str(tenant_id),
                "BEACON_WORKER_PRINCIPAL_ID": str(principal_id),
                "BEACON_PUBLIC_ORIGIN": f"https://{host}:{web_port}",
                "BEACON_SESSION_KEY": session_key,
                "BEACON_LOCAL_USERNAME": "operator",
                "BEACON_LOCAL_PASSWORD_HASH": password_hash,
                "BEACON_LOCAL_PRINCIPAL_ID": str(principal_id),
                "BEACON_LOCAL_CUSTOMER_TENANT_ID": str(tenant_id),
                "BEACON_ENABLE_SOURCE_WORKER": "1",
                "BEACON_DATABASE_URL": app_url,
            })
            processes.append(subprocess.Popen([
                str(ROOT / ".venv/bin/python"), "-m", "uvicorn",
                "beacon.web_app:create_app", "--factory", "--no-proxy-headers", "--host", host,
                "--port", str(web_port), "--ssl-keyfile", str(key_path),
                "--ssl-certfile", str(cert_path),
            ], cwd=ROOT, env=env, start_new_session=True))
            processes.append(subprocess.Popen([
                str(ROOT / ".venv/bin/python"), "-m", "tools.run_prod_worker",
            ], cwd=ROOT, env=env, start_new_session=True))
            source_env = {**os.environ, "BEACON_DATABASE_URL": owner_url,
                          "BEACON_ENABLE_SOURCE_WORKER": "1"}
            processes.append(subprocess.Popen([
                str(ROOT / ".venv/bin/python"), "-m", "tools.run_fortinet_source_worker",
                str(STORE / "archive"),
            ], cwd=ROOT, env=source_env, start_new_session=True))
            if os.environ.get("BEACON_ENABLE_HISTORY_WORKER") == "1":
                processes.append(subprocess.Popen([
                    str(ROOT / ".venv/bin/python"), "-m", "tools.run_fortinet_history_worker",
                    str(STORE / "history"), "--refresh-seconds", "86400",
                ], cwd=ROOT, env=source_env, start_new_session=True))
            cisco_env = {**source_env, "BEACON_ENABLE_CISCO_WORKER": "1"}
            processes.append(subprocess.Popen([
                str(ROOT / ".venv/bin/python"), "-m", "tools.run_cisco_source_worker",
                str(STORE / "archive"),
            ], cwd=ROOT, env=cisco_env, start_new_session=True))
            kev_env = {**source_env, "BEACON_ENABLE_KEV_WORKER": "1"}
            processes.append(subprocess.Popen([
                str(ROOT / ".venv/bin/python"), "-m", "tools.run_kev_source_worker",
                str(STORE / "archive"),
            ], cwd=ROOT, env=kev_env, start_new_session=True))
            print(f"Local demo with synthetic inventory: https://{host}:{web_port}", flush=True)
            print("Username: operator. Accept the self-signed certificate.", flush=True)
            print("Ctrl-C stops services but retains source, synthetic data and decisions.", flush=True)
            while all(process.poll() is None for process in processes):
                time.sleep(0.5)
            return 2
        except KeyboardInterrupt:
            return 0
        finally:
            for process in reversed(processes):
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            for process in reversed(processes):
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            _compose(env, "down")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, psycopg.Error, SQLAlchemyError,
            json.JSONDecodeError) as exc:
        print(f"Demo startup failed: {type(exc).__name__}", file=sys.stderr)
        raise SystemExit(2) from exc
