"""Owner-only bootstrap cutover against disposable PostgreSQL and synthetic HTTP sessions."""

import importlib.util
import os
import secrets
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, insert, select, text
from sqlalchemy.exc import ProgrammingError

from beacon.api import ProductionApiSettings
from beacon.auth_api import AuthApiSettings, create_auth_app
from beacon.auth_config import OidcSettings
from beacon.bootstrap_credential import (
    BootstrapCredentialUnavailable,
    activate_cutover,
    begin_cutover,
    bootstrap_password_hash,
)
from beacon.db import AuthSession, MspGrant, PrincipalGrant, Tenant
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.local_auth_api import LocalAuthApiSettings, create_local_auth_app
from beacon.production import create_production_app
from beacon.sessions import COOKIE_NAME, _digest

pytestmark = pytest.mark.integration
OLD = "disposable-retired-bootstrap-password"
NEW = "disposable-new-bootstrap-password"
ORIGIN = "https://beacon.example.test"
HEADERS = {"Origin": ORIGIN}


@pytest.fixture
def cutover():
    owner_url = os.environ.get("BEACON_DISPOSABLE_RECOVERY_DATABASE_URL")
    app_url = os.environ.get("BEACON_DISPOSABLE_RECOVERY_APP_DATABASE_URL")
    if not owner_url or not app_url:
        pytest.skip("disposable PostgreSQL roles not configured")
    owner = create_engine(owner_url, hide_parameters=True)
    app = create_engine(app_url, hide_parameters=True)
    principal, tenant, viewer, directory, client, backup = (uuid4() for _ in range(6))
    identity = "operator-" + principal.hex
    auth = LocalAuthSettings(
        ORIGIN, secrets.token_urlsafe(32), identity, hash_password(OLD), principal, tenant
    )
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM bootstrap_local_credential"))
        conn.execute(insert(Tenant).values(id=tenant, name=identity))
        conn.execute(insert(MspGrant).values(principal_id=principal, role="admin"))
        conn.execute(insert(PrincipalGrant).values(tenant_id=tenant, principal_id=principal, role="admin"))
        conn.execute(insert(PrincipalGrant).values(tenant_id=tenant, principal_id=viewer, role="viewer"))
    entra = OidcSettings(
        directory, client, ORIGIN, "synthetic-only-" * 4, auth.session_key, tenant, auth, viewer
    )
    try:
        yield owner, app, app_url, auth, entra, backup
    finally:
        with owner.begin() as conn:
            conn.execute(text("DELETE FROM bootstrap_local_credential"))
        app.dispose()
        owner.dispose()


def _client(auth, entra, app_url, mode):
    if mode == "local":
        app = create_local_auth_app(LocalAuthApiSettings(app_url, auth))
    else:
        app = create_auth_app(AuthApiSettings("production", app_url, replace(entra, emergency=auth)))
    return TestClient(app, base_url=ORIGIN)


def _login(client, name, password):
    return client.post("/auth/local/login", json={"username": name, "password": password}, headers=HEADERS)


@pytest.mark.parametrize("mode", ["local", "hybrid"])
def test_cutover_fails_closed_in_terminals_and_preserves_entra(cutover, mode):
    owner, app, app_url, old, entra, backup = cutover
    viewer_cookie = secrets.token_urlsafe(32)
    with owner.begin() as conn:
        conn.execute(
            insert(AuthSession).values(
                id_hash=_digest(old.session_key, viewer_cookie),
                csrf_hash="fixture",
                principal_id=entra.viewer_id,
                entra_tenant_id=entra.tenant_id,
                selected_customer_tenant_id=old.customer_tenant_id,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
    with _client(old, entra, app_url, mode) as browser:
        assert _login(browser, old.username, OLD).status_code == 204
        prior_local = browser.cookies[COOKIE_NAME]
    with pytest.raises(PermissionError), app.begin() as conn:
        begin_cutover(conn, old, mode=mode, verified_backup_id=backup, current_password=OLD, new_password=NEW)
    with pytest.raises(ProgrammingError), app.begin() as conn:
        conn.execute(text("UPDATE bootstrap_local_credential SET state='ACTIVE'"))
    with owner.begin() as conn:
        with pytest.raises(BootstrapCredentialUnavailable):
            begin_cutover(
                conn, old, mode=mode, verified_backup_id=backup, current_password=NEW, new_password=OLD
            )
        from beacon.password_policy import PasswordPolicyError
        with pytest.raises(PasswordPolicyError) as rejected:
            begin_cutover(conn, old, mode=mode, verified_backup_id=backup, current_password=OLD,
                          new_password="1234567890123456")
        assert rejected.value.code == "PASSWORD_BLOCKED"
        assert conn.scalar(text("SELECT count(*) FROM bootstrap_local_credential")) == 0
        plan = begin_cutover(
            conn,
            old,
            mode=mode,
            verified_backup_id=backup,
            current_password=OLD,
            new_password=NEW,
        )
        assert plan.marker not in repr(plan)
    with owner.connect() as conn:
        assert not conn.scalar(
            select(AuthSession.id_hash).where(
                AuthSession.id_hash == _digest(old.session_key, prior_local),
            )
        )
    configured = replace(old, password_hash=plan.marker, bootstrap_database_credential=True)
    for partial in (old, configured, replace(configured, bootstrap_database_credential=False)):
        with _client(partial, entra, app_url, mode) as browser:
            assert _login(browser, old.username, OLD).status_code == 401
            assert _login(browser, old.username, NEW).status_code == 401
    with owner.begin() as conn:
        with pytest.raises(BootstrapCredentialUnavailable):
            activate_cutover(conn, old, mode=mode, verified_backup_id=backup)
        with pytest.raises(BootstrapCredentialUnavailable):
            activate_cutover(conn, configured, mode=mode, verified_backup_id=uuid4())
        activate_cutover(conn, configured, mode=mode, verified_backup_id=backup)
        activate_cutover(conn, configured, mode=mode, verified_backup_id=backup)
        assert not conn.scalar(
            select(AuthSession.id_hash).where(
                AuthSession.id_hash == _digest(old.session_key, prior_local),
            )
        )
        assert conn.scalar(
            select(AuthSession.id_hash).where(
                AuthSession.id_hash == _digest(old.session_key, viewer_cookie),
            )
        )
    wrong_mode = "hybrid" if mode == "local" else "local"
    with pytest.raises(BootstrapCredentialUnavailable), app.begin() as conn:
        bootstrap_password_hash(conn, configured, wrong_mode)
    with _client(old, entra, app_url, mode) as restarted_with_stale_config:
        assert _login(restarted_with_stale_config, old.username, OLD).status_code == 401
    good = configured if mode == "local" else replace(entra, emergency=configured)
    stale = old if mode == "local" else replace(entra, emergency=old)
    with pytest.raises(RuntimeError, match="Bootstrap Operator credential state"):
        with TestClient(
            create_production_app(ProductionApiSettings("production", app_url, stale, True)), base_url=ORIGIN
        ):
            pytest.fail("stale config was allowed to start production")
    with TestClient(
        create_production_app(ProductionApiSettings("production", app_url, good, True)), base_url=ORIGIN
    ) as restarted:
        assert _login(restarted, old.username, OLD).status_code == 401
        assert _login(restarted, old.username, NEW).status_code == 204
    if mode == "hybrid":
        with _client(configured, entra, app_url, mode) as browser:
            browser.cookies.set(COOKIE_NAME, viewer_cookie)
            assert browser.get("/auth/session").json()["authenticated"] is True


def test_legacy_login_with_canonical_tombstone_denies_retired_and_current_passwords(cutover, monkeypatch):
    legacy_path = os.environ.get("BEACON_SYNTHETIC_LEGACY_AUTH_FILE")
    if not legacy_path:
        pytest.skip("exact source baseline of legacy login not configured")
    owner, app, app_url, old, entra, backup = cutover
    with owner.begin() as conn:
        plan = begin_cutover(
            conn,
            old,
            mode="local",
            verified_backup_id=backup,
            current_password=OLD,
            new_password=NEW,
        )
    spec = importlib.util.spec_from_file_location("synthetic_legacy_auth", legacy_path)
    assert spec and spec.loader
    legacy = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, legacy)
    spec.loader.exec_module(legacy)
    config = replace(old, password_hash=plan.marker, bootstrap_database_credential=False)
    for emergency in (None, replace(entra, emergency=config)):
        service = FastAPI()
        legacy.register_local_login(
            service, app, legacy.LocalAuthApiSettings(app_url, config), emergency=emergency
        )
        with TestClient(service, base_url=ORIGIN) as browser:
            assert _login(browser, old.username, OLD).status_code == 401
            assert _login(browser, old.username, NEW).status_code == 401


def test_downgrade_refuses_after_pending_and_active_binding(cutover):
    owner, _, _, old, _, backup = cutover
    with owner.begin() as conn:
        plan = begin_cutover(
            conn,
            old,
            mode="local",
            verified_backup_id=backup,
            current_password=OLD,
            new_password=NEW,
        )
    with owner.connect() as conn:
        head = conn.scalar(text("SELECT version_num FROM alembic_version"))
    config = Config("alembic.ini")
    with pytest.raises(
        RuntimeError,
        match=(r"Restore (?:a matching|a verified pre-upgrade) backup|"
               r"Destructive downgrade requires backup restore"),
    ):
        command.downgrade(config, "0055_recovery_http_boundary")
    with owner.begin() as conn:
        active = replace(old, password_hash=plan.marker, bootstrap_database_credential=True)
        activate_cutover(conn, active, mode="local", verified_backup_id=backup)
    with pytest.raises(
        RuntimeError,
        match=(r"Restore (?:a matching|a verified pre-upgrade) backup|"
               r"Destructive downgrade requires backup restore"),
    ):
        command.downgrade(config, "0055_recovery_http_boundary")
    with owner.begin() as conn:
        assert (
            conn.scalar(text("SELECT version_num FROM alembic_version"))
            == head
        )


@pytest.mark.parametrize("mode", ["local", "hybrid"])
def test_operator_change_requires_setup_then_current_session_and_password(cutover, mode):
    from beacon.sessions import CSRF_COOKIE_NAME, complete_local_login

    owner, app, url, old, entra, _ = cutover
    auth = replace(old, password_hash=hash_password(secrets.token_urlsafe(32)),
                   bootstrap_database_credential=True, change_key=secrets.token_urlsafe(32))
    with owner.begin() as conn:
        conn.execute(text("""
            INSERT INTO bootstrap_local_credential
              (singleton,principal_id,workspace_id,username,auth_mode,state,password_hash,tombstone_hash,
               activated_at,initial_hash,initial_expires_at,change_key_digest)
            VALUES (true,:p,:w,:name,:mode,'ACTIVE',CAST(:seed AS text),:marker,now(),
                    :seed,now() - interval '1 minute',sha256(convert_to(:k,'UTF8')))
        """), dict(p=old.principal_id, w=old.customer_tenant_id, name=old.username, mode=mode,
                   seed=old.password_hash, marker=auth.password_hash, k=auth.change_key))
    with app.begin() as conn:
        assert not conn.scalar(text(
            "SELECT has_table_privilege(current_user,'bootstrap_local_credential','UPDATE') "
            "OR has_table_privilege(current_user,'bootstrap_password_nonce','SELECT') "
            "OR has_table_privilege(current_user,'bootstrap_password_reads','SELECT')"
        ))
    path = "/auth/local/password"
    changed = secrets.token_urlsafe(32)
    with _client(auth, entra, url, mode) as first, _client(auth, entra, url, mode) as second:
        assert first.post(path, headers=HEADERS, json={}).status_code == 403
        assert _login(first, old.username, OLD).status_code == 401
        expired = dict(username=old.username, password=OLD, new_password=NEW)
        assert first.post("/auth/local/login", headers=HEADERS, json=expired).status_code == 401
        with owner.begin() as conn:
            conn.execute(text("UPDATE bootstrap_local_credential "
                              "SET initial_expires_at=now() + interval '1 hour' WHERE singleton"))
        assert _login(first, old.username, OLD).json()["login_state"] == "PASSWORD_SETUP_REQUIRED"
        assert not first.cookies and not first.get("/auth/session").json()["authenticated"]
        body = dict(username=old.username, password=OLD, new_password=OLD)
        assert first.post("/auth/local/login", headers=HEADERS, json=body).json() == {
            "login_state": "CHOOSE_DIFFERENT_PASSWORD"}
        body["new_password"] = "1234567890123456"
        blocked = first.post("/auth/local/login", headers=HEADERS, json=body)
        assert blocked.status_code == 422 and blocked.json() == {"error": {"code": "PASSWORD_BLOCKED"}}
        assert not first.get("/auth/session").json()["authenticated"]
        body["new_password"] = NEW
        assert first.post("/auth/local/login", headers=HEADERS, json=body).status_code == 204
        assert _login(second, old.username, OLD).status_code == 401
        assert _login(second, old.username, NEW).status_code == 204
        assert first.get("/auth/session").json()["can_change_password"]
        headers = HEADERS | {"X-CSRF-Token": first.cookies[CSRF_COOKIE_NAME]}
        payload = dict(password=NEW, new_password=changed)
        assert first.post(path, headers=HEADERS, json=payload).status_code == 403
        assert first.post(path, headers=headers | {"Origin": "https://other.example.test"},
                          json=payload).status_code == 403
        # A valid Viewer cookie and CSRF proof cannot be combined with the Operator password.
        viewer = complete_local_login(app, old.session_key, entra.viewer_id, old.customer_tenant_id)
        with _client(auth, entra, url, mode) as other:
            other.cookies.set(COOKIE_NAME, viewer.cookie)
            denied = other.post(path, headers=HEADERS | {"X-CSRF-Token": viewer.csrf}, json=payload)
            assert denied.status_code == 403
        with owner.begin() as conn:
            assert conn.scalar(select(AuthSession.id_hash).where(
                AuthSession.id_hash == _digest(old.session_key, viewer.cookie)))
        with _client(replace(auth, change_key=secrets.token_urlsafe(32)), entra, url, mode) as wrong:
            wrong.cookies.set(COOKIE_NAME, first.cookies[COOKIE_NAME])
            assert wrong.post(path, headers=headers, json=payload).status_code == 401
        assert first.post(path, headers=headers, json=payload | {"username": "other"}).status_code == 400
        assert first.post(path, headers=headers, json=payload | {"password": OLD}).status_code == 401
        assert first.post(path, headers=headers, json=payload | {"new_password": OLD}).status_code == 400
        blocked = first.post(path, headers=headers, json=payload | {"new_password": "1234567890123456"})
        assert blocked.status_code == 422 and blocked.json() == {"error": {"code": "PASSWORD_BLOCKED"}}
        assert second.get("/auth/session").json()["authenticated"]
        assert first.post(path, headers=headers, json=payload).status_code == 204
        assert first.get("/auth/session").json()["authenticated"]
        assert not second.get("/auth/session").json()["authenticated"]
    with _client(auth, entra, url, mode) as restarted:
        assert _login(restarted, old.username, NEW).status_code == 401
        assert _login(restarted, old.username, changed).status_code == 204
    with owner.begin() as conn:
        assert conn.scalar(text("SELECT count(*) FROM audit_events WHERE actor_id=:p "
                                "AND action='ACCOUNT_PASSWORD_CHANGED'"), {"p": old.principal_id}) == 2


def test_host_can_renew_only_pending_generated_password(cutover, monkeypatch):
    import json
    from types import SimpleNamespace

    from tools import initial_password as helper

    owner, _, url, old, entra, _ = cutover
    key, nonce = secrets.token_urlsafe(32), secrets.token_bytes(32)
    generated = helper.derive_password(key, nonce)
    seed = hash_password(generated)
    auth = replace(old, password_hash=hash_password(secrets.token_urlsafe(32)),
                   bootstrap_database_credential=True, change_key=secrets.token_urlsafe(32))
    manifest = json.dumps(
        {
            "BEACON_RUNTIME_INITIAL_KEY": key,
            "BEACON_RUNTIME_OWNER_DB_PASSWORD": "unused",
            "BEACON_RUNTIME_OPERATOR_ID": str(old.principal_id),
            "BEACON_RUNTIME_TENANT_ID": str(old.customer_tenant_id),
            "BEACON_RUNTIME_OPERATOR_HASH": auth.password_hash,
        }
    )
    monkeypatch.setattr(helper, "Path", lambda _: SimpleNamespace(read_text=lambda: manifest))
    monkeypatch.setattr(helper, "db_url", lambda *args, **kwargs: owner.url.render_as_string(
        hide_password=False,
    ).replace("postgresql+psycopg:", "postgresql:"))
    with owner.begin() as conn:
        conn.execute(text("""
            INSERT INTO bootstrap_local_credential
              (singleton,principal_id,workspace_id,username,auth_mode,state,password_hash,tombstone_hash,
               activated_at,initial_hash,initial_expires_at,change_key_digest)
            VALUES (true,:p,:w,:name,'local','ACTIVE',CAST(:seed AS text),:marker,now(),:seed,
                    now() - interval '1 minute',sha256(convert_to(:k,'UTF8')))
        """), dict(p=old.principal_id, w=old.customer_tenant_id, name=old.username,
                   seed=seed, marker=auth.password_hash, k=auth.change_key))
        conn.execute(text("INSERT INTO bootstrap_password_nonce (nonce) VALUES (:nonce)"), {"nonce": nonce})
    try:
        # Helper uses the actual owner connection and stores a separate, audited access record.
        renewed = helper.retrieve()
        assert renewed != generated
        assert helper.retrieve() == renewed
        with _client(auth, entra, url, "local") as browser:
            assert _login(browser, old.username, generated).status_code == 401
            assert _login(browser, old.username, renewed).json()["login_state"] == "PASSWORD_SETUP_REQUIRED"
            assert browser.post("/auth/local/login", headers=HEADERS, json=dict(
                username=old.username, password=renewed, new_password=NEW,
            )).status_code == 204
        with pytest.raises(PermissionError):
            helper.retrieve()
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM bootstrap_password_reads "
                                    "WHERE principal_id=:principal"), {"principal": old.principal_id}) == 2
    finally:
        with owner.begin() as conn:
            conn.execute(text("DELETE FROM bootstrap_password_nonce"))
            conn.execute(text("DELETE FROM bootstrap_password_reads WHERE principal_id=:principal"),
                         {"principal": old.principal_id})


def test_mature_login_rejects_stale_credential_and_serializes_with_rotation(cutover):
    from sqlalchemy.exc import OperationalError

    from beacon.bootstrap_credential import bind_mature_login

    owner, app, _, old, _, backup = cutover
    with owner.begin() as writer:
        plan = begin_cutover(writer, old, mode="local", verified_backup_id=backup,
                             current_password=OLD, new_password=NEW)
        auth = replace(old, password_hash=plan.marker, bootstrap_database_credential=True)
        activate_cutover(writer, auth, mode="local", verified_backup_id=backup)
    with app.begin() as reader:
        assert not reader.scalar(text("""
            SELECT has_table_privilege(current_user, 'bootstrap_local_credential', 'UPDATE')
                OR has_function_privilege(
                    current_user, 'public.bootstrap_recovery_scope(uuid,uuid,text,text,text)', 'EXECUTE'
                )
        """))
        stale_hash = bootstrap_password_hash(reader, auth, "local")
        replacement = hash_password("synthetic-concurrent-replacement-password")
        with owner.begin() as writer:
            writer.execute(text("UPDATE bootstrap_local_credential SET password_hash=:hash WHERE singleton"),
                           {"hash": replacement})
        with pytest.raises(BootstrapCredentialUnavailable):
            bind_mature_login(reader, auth, "local", stale_hash)
        bind_mature_login(reader, auth, "local", replacement)
        with pytest.raises(OperationalError, match="lock timeout"):
            with owner.begin() as writer:
                writer.execute(text("SET LOCAL lock_timeout='100ms'"))
                writer.execute(
                    text("UPDATE bootstrap_local_credential SET password_hash=:hash WHERE singleton"),
                    {"hash": stale_hash},
                )
    with owner.begin() as writer:
        writer.execute(text("UPDATE bootstrap_local_credential SET password_hash=:hash WHERE singleton"),
                       {"hash": stale_hash})


@pytest.mark.parametrize("mode", ["local", "hybrid"])
def test_disabled_operator_requires_replacement(cutover, mode):
    from tools.recover_operator import replace_disabled

    owner, app, url, old, entra, backup = cutover
    with owner.begin() as conn:
        plan = begin_cutover(conn, old, mode=mode, verified_backup_id=backup,
                             current_password=OLD, new_password=NEW)
        auth = replace(old, password_hash=plan.marker, bootstrap_database_credential=True)
        activate_cutover(conn, auth, mode=mode, verified_backup_id=backup)
        conn.execute(text("INSERT INTO local_login_attempts(username, failures) VALUES (:name,99) "
                          "ON CONFLICT(username) DO UPDATE SET failures=99,locked_until=NULL"),
                     {"name": auth.username})
    args = (str(auth.principal_id), str(auth.customer_tenant_id), plan.marker)
    replacement = secrets.token_urlsafe(32)
    with _client(auth, entra, url, mode) as browser:
        with pytest.raises(PermissionError), owner.begin() as conn:
            replace_disabled(conn, *args, replacement)
        assert _login(browser, auth.username, "wrong").status_code == 401
        assert _login(browser, auth.username, NEW).status_code == 401
        with pytest.raises(ProgrammingError), app.begin() as conn:
            replace_disabled(conn, *args, replacement)
        with pytest.raises(ValueError), owner.begin() as conn:
            replace_disabled(conn, *args, NEW)
        with owner.begin() as conn:
            replace_disabled(conn, *args, replacement)
        assert _login(browser, auth.username, NEW).status_code == 401
        assert _login(browser, auth.username, replacement).status_code == 204
