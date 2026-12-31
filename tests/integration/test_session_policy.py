"""Synthetic restricted PostgreSQL sessions using the production ASGI entry point."""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from threading import Event
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, text
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.api import ProductionApiSettings
from beacon.db import ManagedLocalAccount, MspGrant
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.session_policy import audit_label, save_policy
from beacon.sessions import COOKIE_NAME, CSRF_COOKIE_NAME, _digest, issue_local_login

pytestmark = pytest.mark.integration
PATH = "/api/settings/session-policy"
ORIGIN = "https://sessions.example.test"
PASSWORD = "synthetic-session-policy-password"


def reset(owner):
    with owner.begin() as conn:
        conn.execute(text("UPDATE session_policy SET idle_minutes=30,maximum_minutes=480"))


def test_local_policy_api_deadlines_multitab_restart_and_bearer(tenant_context):  # noqa: F811
    owner, _, tenant, _, operator, _ = tenant_context
    reset(owner)
    tech, viewer = uuid4(), uuid4()
    tech_name, viewer_name = f"session-tech-{tech.hex[:8]}", f"session-view-{viewer.hex[:8]}"
    auth = LocalAuthSettings(ORIGIN, "synthetic-session-policy-key-32-chars", "operator",
                             hash_password(PASSWORD), operator.id, tenant)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount), [
            {"principal_id": tech, "username": tech_name, "password_hash": auth.password_hash,
             "roles": ["technician"], "api_access": False},
            {"principal_id": viewer, "username": viewer_name, "password_hash": auth.password_hash,
             "roles": ["viewer"], "api_access": True},
        ])
        conn.execute(text("UPDATE api_token_intake SET rate_count=0"))

    def client(config=auth):
        return TestClient(create_production_app(
            ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], config, True)),
            base_url=ORIGIN)

    def login(browser, username="operator", maximum=480):
        result = browser.post("/auth/local/login", headers={"Origin": ORIGIN},
                              json={"username": username, "password": PASSWORD})
        assert result.status_code == 204, result.text
        assert all(f"Max-Age={maximum * 60}" in item for item in result.headers.get_list("set-cookie"))

    def csrf(browser):
        return {"Origin": ORIGIN, "X-CSRF-Token": browser.cookies[CSRF_COOKIE_NAME]}

    def identifier(browser):
        return _digest(auth.session_key, browser.cookies[COOKIE_NAME])

    def deadline(browser):
        with owner.connect() as conn:
            return conn.execute(text("""
                SELECT created_at,expires_at,absolute_expires_at,last_activity_at,idle_timeout_minutes
                FROM auth_sessions WHERE id_hash=:id
            """), {"id": identifier(browser)}).one()

    def age(browser, minutes):
        with owner.begin() as conn:
            conn.execute(text("""
                UPDATE auth_sessions SET created_at=created_at-make_interval(mins=>:minute),
                    absolute_expires_at=absolute_expires_at-make_interval(mins=>:minute),
                    expires_at=expires_at-make_interval(mins=>:minute),
                    last_activity_at=last_activity_at-make_interval(mins=>:minute)
                WHERE id_hash=:id
            """), {"minute": minutes, "id": identifier(browser)})

    try:
        with (client() as admin, client() as technician, client() as readonly,
              client() as tab, client() as bot):
            login(admin)
            login(technician, tech_name)
            login(readonly, viewer_name)
            assert admin.get(PATH).json() == {
                "idle_minutes": 30, "maximum_minutes": 480, "effective_idle_minutes": 30,
                "effective_maximum_minutes": 480, "deployment_maximum_minutes": None,
            }
            for denied in (technician, readonly):
                assert denied.get(PATH).status_code == 403
                assert denied.put(PATH, headers=csrf(denied),
                                  json={"idle_minutes": 5, "maximum_minutes": 15}).status_code == 403
            assert bot.get(PATH).status_code == 403
            assert admin.put(PATH, json={"idle_minutes": 5, "maximum_minutes": 15}).status_code == 403
            for values in ({"idle_minutes": 5, "maximum_minutes": 0},
                           {"idle_minutes": 61, "maximum_minutes": 480},
                           {"idle_minutes": True, "maximum_minutes": 30},
                           {"idle_minutes": 30, "maximum_minutes": 15}):
                assert admin.put(PATH, headers=csrf(admin), json=values).status_code == 422

            token = readonly.post("/api/account/api-tokens", headers=csrf(readonly),
                                  json={"name": "CMDB read", "scopes": ["devices_read"], "days": 30})
            assert token.status_code == 201
            bearer = {"Authorization": "Bearer " + token.json()["token"]}
            assert bot.get("/api/assets", headers=bearer).status_code == 200
            assert bot.get(PATH, headers=bearer).status_code == 403

            # Two tabs share the same opaque cookie. No poll or focus-style read
            # extends the deadline; real activity is throttled across tabs.
            tab.cookies.update(dict(technician.cookies))
            age(technician, 10)
            before = deadline(technician)
            assert tab.get("/auth/session").json()["authenticated"]
            assert tab.get("/api/context").status_code == 200
            assert deadline(technician) == before
            assert tab.post("/auth/local/activity", json={}, headers=csrf(tab)).status_code == 204
            renewed = deadline(technician)
            assert renewed.expires_at > before.expires_at
            assert renewed.absolute_expires_at == before.absolute_expires_at
            assert renewed.last_activity_at > before.last_activity_at
            result = technician.post("/auth/local/activity", json={}, headers=csrf(technician))
            assert result.status_code == 204
            assert deadline(technician) == renewed

            # This viewer's credential is initially still idle/absolute-valid,
            # but a tightened overall/idle budget expires it immediately.
            age(readonly, 20)
            old_viewer = deadline(readonly)
            assert readonly.get("/auth/session").json()["authenticated"]
            assert admin.put(PATH, headers=csrf(admin),
                             json={"idle_minutes": 5, "maximum_minutes": 15}).status_code == 200
            tightened = deadline(technician)
            assert tightened.idle_timeout_minutes == 5
            assert tightened.absolute_expires_at <= renewed.absolute_expires_at
            assert tightened.expires_at <= renewed.expires_at
            assert deadline(readonly).absolute_expires_at < old_viewer.absolute_expires_at
            assert not readonly.get("/auth/session").json()["authenticated"]
            assert readonly.post("/auth/local/activity", json={}, headers=csrf(readonly)).status_code == 401
            assert bot.get("/api/assets", headers=bearer).status_code == 200

            # Relaxation changes only new authentications. Expired browser
            # sessions stay expired, surviving sessions retain both ceilings.
            assert admin.put(PATH, headers=csrf(admin),
                             json={"idle_minutes": 60, "maximum_minutes": 1440}).status_code == 200
            assert deadline(technician) == tightened
            assert not readonly.get("/auth/session").json()["authenticated"]
            login(readonly, viewer_name, maximum=1440)
            fresh = deadline(readonly)
            assert fresh.idle_timeout_minutes == 60
            assert fresh.absolute_expires_at - fresh.created_at == timedelta(minutes=1440)

            # An explicit deployment cap applies at startup before serving
            # traffic and survives its later removal without extending rows.
            with client(replace(auth, session_minutes=60)) as limited:
                limited.cookies.update(dict(admin.cookies))
                capped = limited.get(PATH).json()
                assert capped["maximum_minutes"] == 1440
                assert capped["effective_maximum_minutes"] == 60
                assert capped["deployment_maximum_minutes"] == 60
                assert deadline(readonly).absolute_expires_at - fresh.created_at == timedelta(minutes=60)
                login(limited, viewer_name, maximum=60)
            after_cap = deadline(readonly)
            with client() as restarted:
                restarted.cookies.update(dict(readonly.cookies))
                assert restarted.get("/auth/session").json()["authenticated"]
                assert deadline(readonly) == after_cap
                login(restarted, viewer_name, maximum=1440)

            with owner.begin() as conn:
                events = conn.execute(text("""
                    SELECT actor_id,object_id FROM audit_events WHERE action='SESSION_POLICY_CHANGED'
                    ORDER BY created_at
                """)).all()
            assert [(actor, audit_label(obj)) for actor, obj in events] == [
                (operator.id, "Idle 5 min; maximum 15 min"),
                (operator.id, "Idle 60 min; maximum 1440 min"),
            ]
    finally:
        reset(owner)


def test_fresh_authentication_serializes_with_tightening(tenant_context):  # noqa: F811
    owner, app, tenant, _, operator, _ = tenant_context
    reset(owner)
    acquired = Event()
    try:
        def tighten():
            acquired.set()
            with app.begin() as conn:
                save_policy(conn, 5, 15, None)

        with ThreadPoolExecutor(max_workers=1) as pool:
            with app.begin() as conn:
                issued = issue_local_login(conn, "synthetic-concurrency-session-key-32",
                                           operator.id, tenant, minutes=None)
                future = pool.submit(tighten)
                assert acquired.wait(5)
                assert not future.done()
            future.result(timeout=10)
        with owner.connect() as conn:
            saved = conn.execute(text("""
                SELECT idle_timeout_minutes,absolute_expires_at-created_at AS duration
                FROM auth_sessions WHERE id_hash=:id
            """), {"id": _digest("synthetic-concurrency-session-key-32", issued.cookie)}).one()
        assert saved.idle_timeout_minutes == 5
        assert saved.duration == timedelta(minutes=15)
    finally:
        reset(owner)


def test_upgrade_preserves_existing_session_deadlines_and_data(monkeypatch):
    from pathlib import Path

    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    raw = os.environ.get("BEACON_DATABASE_URL")
    if not raw:
        pytest.skip("isolated PostgreSQL owner unavailable")
    url = make_url(raw)
    name = "session_policy_upgrade_" + uuid4().hex
    target = url.set(database=name)
    admin = create_engine(url, isolation_level="AUTOCOMMIT")
    engine = create_engine(target)
    try:
        with admin.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{name}"'))
        monkeypatch.setenv("BEACON_DATABASE_URL", target.render_as_string(hide_password=False))
        config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
        command.upgrade(config, "0122_public_hardware_catalog")
        workspace, account, directory = uuid4(), uuid4(), uuid4()
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO tenants (id,name) VALUES (:id,'Synthetic migration workspace')"),
                         {"id": workspace})
            conn.execute(text("""
                INSERT INTO auth_sessions
                    (id_hash,csrf_hash,principal_id,entra_tenant_id,selected_customer_tenant_id,
                     created_at,expires_at,absolute_expires_at)
                VALUES ('local','csrf',:account,:zero,:workspace,now()-interval '10 minutes',
                        now()+interval '20 minutes',now()+interval '7 hours')
            """), {"account": account, "zero": "00000000-0000-0000-0000-000000000000",
                   "workspace": workspace})
            conn.execute(text("""
                INSERT INTO auth_sessions
                    (id_hash,csrf_hash,principal_id,entra_tenant_id,selected_customer_tenant_id,
                     created_at,expires_at,absolute_expires_at,entra_app_role,entra_refresh_ciphertext,
                     entra_idle_expires_at,entra_role_expires_at,entra_refresh_after)
                VALUES ('entra','csrf',:account,:directory,:workspace,now()-interval '20 minutes',
                        now()+interval '5 minutes',now()+interval '7 hours','viewer',decode('00','hex'),
                        now()+interval '15 minutes',now()+interval '5 minutes',now())
            """), {"account": account, "directory": directory, "workspace": workspace})
            conn.execute(text("""
                INSERT INTO auth_sessions(id_hash,csrf_hash,expires_at)
                VALUES('pending','csrf',now()+interval '20 minutes')
            """))
            fields = (
                "id_hash,csrf_hash,principal_id,created_at,expires_at,absolute_expires_at,"
                "entra_idle_expires_at,entra_role_expires_at,entra_refresh_after,entra_refresh_ciphertext"
            )
            previous = conn.execute(text(f"SELECT {fields} FROM auth_sessions ORDER BY id_hash")).all()
        command.upgrade(config, "head")
        with engine.begin() as conn:
            current = conn.execute(text(f"SELECT {fields} FROM auth_sessions ORDER BY id_hash")).all()
            assert current == previous
            defaults = conn.execute(text("SELECT idle_minutes,maximum_minutes FROM session_policy")).one()
            assert defaults == (30, 480)
            assert conn.execute(text("""
                SELECT id_hash,idle_timeout_minutes,last_activity_at IS NOT NULL
                FROM auth_sessions ORDER BY id_hash
            """)).all() == [("entra", 30, True), ("local", 30, True), ("pending", None, False)]
            assert conn.scalar(text("SELECT name FROM tenants WHERE id=:id"), {"id": workspace}) == (
                "Synthetic migration workspace"
            )
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))
        admin.dispose()


def test_waiting_expired_operator_and_password_rotation_fail_closed(tenant_context):  # noqa: F811
    """Observe actual PostgreSQL lock waiters before committing policy tightening."""
    import time

    owner, _, tenant, _, operator, _ = tenant_context
    reset(owner)
    member = uuid4()
    username = f"session-wait-{member.hex[:8]}"
    auth = LocalAuthSettings(ORIGIN, "synthetic-waiting-session-key-32-chars", "operator",
                             hash_password(PASSWORD), operator.id, tenant)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username=username, password_hash=auth.password_hash, roles=["viewer"],
        ))

    def client():
        return TestClient(create_production_app(
            ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], auth, True)),
            base_url=ORIGIN)

    def headers(browser):
        return {"Origin": ORIGIN, "X-CSRF-Token": browser.cookies[CSRF_COOKIE_NAME]}

    try:
        with client() as admin, client() as user, ThreadPoolExecutor(max_workers=2) as pool:
            for browser, name in ((admin, "operator"), (user, username)):
                assert browser.post("/auth/local/login", headers={"Origin": ORIGIN},
                                    json={"username": name, "password": PASSWORD}).status_code == 204
            with owner.begin() as conn:
                conn.execute(text("""
                    UPDATE auth_sessions SET created_at=created_at-interval '20 minutes',
                        expires_at=expires_at-interval '20 minutes',
                        absolute_expires_at=absolute_expires_at-interval '20 minutes',
                        last_activity_at=last_activity_at-interval '20 minutes'
                    WHERE principal_id IN (:admin,:member)
                """), {"admin": operator.id, "member": member})
            assert admin.get("/auth/session").json()["authenticated"]
            assert user.get("/auth/session").json()["authenticated"]
            with owner.begin() as conn:
                conn.execute(text("SELECT singleton FROM session_policy WHERE singleton FOR UPDATE"))
                waiter = pool.submit(admin.put, PATH, headers=headers(admin),
                                     json={"idle_minutes": 60, "maximum_minutes": 1440})
                rotation = pool.submit(user.post, "/auth/local/password", headers=headers(user),
                                       json={"password": PASSWORD,
                                             "new_password": "different-synthetic-password-987"})
                # Require proof both HTTP requests have reached the same lock.
                limit = time.monotonic() + 10
                while time.monotonic() < limit:
                    with owner.connect() as observer:
                        blocked = observer.scalar(text("""
                            SELECT count(*) FROM pg_stat_activity
                            WHERE wait_event_type='Lock' AND query LIKE '%session_policy%'
                                AND (query LIKE '%FOR UPDATE%' OR query LIKE '%FOR SHARE%')
                        """))
                    if blocked >= 2:
                        break
                    time.sleep(.025)
                assert blocked >= 2
                assert not waiter.done() and not rotation.done()
                save_policy(conn, 5, 15, None)
            assert waiter.result(timeout=10).status_code == 403
            assert rotation.result(timeout=10).status_code in {401, 403}
            assert not admin.get("/auth/session").json()["authenticated"]
            assert not user.get("/auth/session").json()["authenticated"]
            with owner.connect() as conn:
                configured = conn.execute(text(
                    "SELECT idle_minutes,maximum_minutes FROM session_policy")).one()
                assert configured == (5, 15)
                password_hash = conn.scalar(text(
                    "SELECT password_hash FROM managed_local_accounts WHERE principal_id=:id"),
                    {"id": member})
                assert password_hash == auth.password_hash
                assert conn.scalar(text("""
                    SELECT count(*) FROM audit_events WHERE action='SESSION_POLICY_CHANGED' AND actor_id=:id
                """), {"id": operator.id}) == 0
    finally:
        reset(owner)
