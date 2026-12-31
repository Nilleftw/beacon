"""Opt-in real cold PostgreSQL snapshot recovery; no Docker or customer data.

Set BEACON_TEST_POSTGRES_BIN to PostgreSQL 17's bin directory. The test only
starts fresh disposable clusters beneath pytest's temporary directory.
"""
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, insert, select, text

from beacon import token_restore
from beacon.api import ProductionApiSettings
from beacon.db import ManagedLocalAccount
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME
from tools import compose_service

pytestmark = pytest.mark.integration


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_real_cold_snapshot_revokes_old_bearer_credentials(tmp_path, monkeypatch):
    binaries = os.environ.get("BEACON_TEST_POSTGRES_BIN")
    if not binaries:
        pytest.skip("set BEACON_TEST_POSTGRES_BIN for the isolated physical snapshot drill")
    pg = Path(binaries)
    original, snapshot, restored = (tmp_path / name for name in ("original", "snapshot", "restored"))
    original_tls, restored_tls = (tmp_path / name for name in ("original-tls", "restored-tls"))
    original_tls.mkdir()
    restored_tls.mkdir()
    current_port = free_port()
    running = []

    def run(command, *args):
        return subprocess.run(
            [str(pg / command), *map(str, args)], check=True, capture_output=True, timeout=120
        )

    def start(data, port):
        run("pg_ctl", "-D", data, "-l", tmp_path / f"{data.name}.log", "-o",
            f"-h 127.0.0.1 -p {port} -c unix_socket_directories='' -F", "-w", "start")
        running.append(data)

    def stop(data):
        run("pg_ctl", "-D", data, "-m", "fast", "-w", "stop")
        running.remove(data)

    owner_password, app_password, source_password = ("a" * 48, "b" * 48, "c" * 48)
    tenant, operator, evaluator, member = (uuid4() for _ in range(4))
    password = "synthetic-cold-restore-account-password"
    origin = "https://cold-restore.example.test"
    local = LocalAuthSettings(origin, "synthetic-cold-restore-session-key-32", "operator",
                              hash_password(password), operator, tenant)

    def db_url(role, password, *, driver=True):
        scheme = "postgresql+psycopg" if driver else "postgresql"
        return f"{scheme}://{role}:{password}@127.0.0.1:{current_port}/beacon"

    for key, value in {
        "OWNER_DB_PASSWORD": owner_password, "APP_DB_PASSWORD": app_password,
        "SOURCE_DB_PASSWORD": source_password,
        "TENANT_ID": str(tenant), "OPERATOR_ID": str(operator), "EVALUATOR_ID": str(evaluator),
        "LOCAL_RECOVERY_ENABLED": "0", "BIND_ADDRESS": "127.0.0.1",
    }.items():
        monkeypatch.setenv("BEACON_RUNTIME_" + key, value)
    monkeypatch.setattr(compose_service, "db_url", db_url)
    monkeypatch.setattr(compose_service, "TLS", original_tls)
    monkeypatch.setattr(token_restore, "TLS_DIRECTORY", original_tls)

    def client():
        settings = ProductionApiSettings("production", db_url("beacon_app", app_password), local, True)
        return TestClient(create_production_app(settings), base_url=origin)

    def login(browser):
        assert browser.post("/auth/local/login", headers={"Origin": origin},
                            json={"username": "cold-restore-user", "password": password}).status_code == 204

    def issue(browser, expected=201):
        response = browser.post("/api/account/api-tokens", headers={
            "Origin": origin, "X-CSRF-Token": browser.cookies[CSRF_COOKIE_NAME],
        }, json={"name": "CMDB read", "scopes": ["devices_read"], "days": 30})
        assert response.status_code == expected, response.text
        return response.json()

    def access(token, expected):
        with client() as bot:
            response = bot.get("/api/assets", headers={"Authorization": f"Bearer {token}"})
            assert response.status_code == expected

    try:
        run("initdb", "-D", original, "-U", "beacon_owner", "--auth=trust", "--no-locale", "-E", "UTF8")
        start(original, current_port)
        run("createdb", "-h", "127.0.0.1", "-p", current_port, "-U", "beacon_owner", "beacon")
        # A recovered pre-token schema may carry ready from the fixed host helper;
        # normal migration creates the token table before quarantine.
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "0119_network_vendors"],
                       env={**os.environ, "BEACON_DATABASE_URL": db_url("beacon_owner", owner_password)},
                       check=True, capture_output=True, timeout=120)
        original_marker = original_tls / token_restore.MARKER
        original_marker.write_bytes(token_restore.READY)
        compose_service.setup()
        assert not original_marker.exists()
        owner = create_engine(db_url("beacon_owner", owner_password))
        with owner.begin() as conn:
            conn.execute(insert(ManagedLocalAccount).values(
                principal_id=member, username="cold-restore-user", password_hash=local.password_hash,
                roles=["viewer"], api_access=True,
            ))
        owner.dispose()
        with client() as browser:
            login(browser)
            data = issue(browser)
        token, token_id = data["token"], data["item"]["id"]
        access(token, 200)
        # Ordinary setup on restart must not revoke a live bearer credential.
        compose_service.setup()
        access(token, 200)
        stop(original)
        shutil.copytree(original, snapshot)
        shutil.copytree(original_tls, restored_tls, dirs_exist_ok=True)
        start(original, current_port)
        with client() as browser:
            login(browser)
            assert browser.delete("/api/account/api-tokens/" + token_id, headers={
                "Origin": origin, "X-CSRF-Token": browser.cookies[CSRF_COOKIE_NAME],
            }).status_code == 204
        access(token, 401)
        stop(original)

        # Simulate the host helper's physical extraction order: TLS first, then
        # pending marker, then the actual byte-for-byte older pgdata snapshot.
        marker = restored_tls / token_restore.MARKER
        marker.write_bytes(token_restore.PENDING)
        shutil.copytree(snapshot, restored)
        current_port = free_port()
        start(restored, current_port)
        monkeypatch.setattr(compose_service, "TLS", restored_tls)
        monkeypatch.setattr(token_restore, "TLS_DIRECTORY", restored_tls)
        owner = create_engine(db_url("beacon_owner", owner_password))
        with owner.connect() as conn:
            assert conn.scalar(text("SELECT revoked_at IS NULL FROM api_tokens WHERE id=:id"),
                               {"id": token_id})
        # The old durable DB really contains an active token again. Even a
        # deliberately launched web app cannot authenticate while pending.
        access(token, 503)
        with pytest.raises(ValueError, match="incomplete"):
            compose_service.setup()
        with client() as browser:
            login(browser)
            issue(browser, expected=503)
        marker.write_bytes(token_restore.READY)
        access(token, 503)
        compose_service.setup()
        assert not marker.exists()
        access(token, 401)
        with owner.connect() as conn:
            assert conn.scalar(text("SELECT revoked_at IS NOT NULL FROM api_tokens WHERE id=:id"),
                               {"id": token_id})
            assert conn.scalar(select(ManagedLocalAccount.api_access).where(
                ManagedLocalAccount.principal_id == member))
        owner.dispose()
        with client() as browser:
            login(browser)
            replacement = issue(browser)["token"]
        access(replacement, 200)
        compose_service.setup()
        access(replacement, 200)
        access(token, 401)
    finally:
        for data in running[:]:
            stop(data)
