"""Synthetic production entry checks for private installation security events."""

import os
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, text
from test_tenant_isolation import tenant_context  # noqa: F401

from fortiwatch import audit, smtp_settings
from fortiwatch.api import ProductionApiSettings
from fortiwatch.auth_config import OidcSettings
from fortiwatch.db import AuditEvent, ManagedLocalAccount, MspGrant
from fortiwatch.local_auth import LocalAuthSettings, hash_password
from fortiwatch.production import create_production_app
from fortiwatch.sessions import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration
ORIGIN = "https://security-audit.example.test"
PASSWORD = "synthetic-primary-security-password"
SECRET = "synthetic-smtp-token"


@pytest.mark.parametrize("hybrid", [False, True])
def test_security_audit_auth_and_smtp_entry(tenant_context, tmp_path, monkeypatch, hybrid):  # noqa: F811
    owner, _, workspace, other, operator, (_, viewer) = tenant_context
    monkeypatch.setenv("FW_SMTP_SETTINGS_DIR", str(tmp_path))
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        member = uuid4()
        name = f"audit-tech-{member.hex[:8]}"
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username=name, password_hash=hash_password(PASSWORD), roles=["technician"],
        ))
    key = "synthetic-security-audit-key-long-enough"
    auth = LocalAuthSettings(ORIGIN, key, "operator", hash_password(PASSWORD), operator.id, workspace)
    settings = ProductionApiSettings("production", os.environ["FORTIWATCH_APP_DATABASE_URL"],
        OidcSettings(uuid4(), uuid4(), ORIGIN, "synthetic-client-secret-long-enough", key,
                     workspace, auth, viewer.id) if hybrid else auth, True)

    def no_provider(_request):
        raise AssertionError("No external provider calls are permitted")

    def browser():
        return TestClient(create_production_app(settings, lambda: httpx.Client(
            transport=httpx.MockTransport(no_provider))), base_url=ORIGIN)

    def login(client, username, password, **headers):
        return client.post("/auth/local/login", json={"username": username, "password": password},
                           headers={"Origin": ORIGIN, **headers})

    def security_events():
        with owner.connect() as conn:
            return list(conn.execute(select(AuditEvent.tenant_id, AuditEvent.actor_id, AuditEvent.action,
                AuditEvent.object_id).where(AuditEvent.action.in_(audit.SECURITY_ACTIONS))).mappings())

    with browser() as admin:
        wrong = login(admin, "operator", "synthetic-incorrect-password",
                      **{"X-FortiWatch-Tenant": str(other)})
        unknown = login(admin, "synthetic-unknown-user", "synthetic-incorrect-password")
        assert wrong.status_code == unknown.status_code == 401
        assert wrong.json() == unknown.json() == {"error": {"code": "LOGIN_FAILED"}}
        failures = security_events()
        assert len(failures) == 2
        assert all(r["tenant_id"] == workspace and r["actor_id"] == r["object_id"] == UUID(int=0)
                   and r["action"] == "LOGIN_FAILED" for r in failures)
        assert admin.get("/api/audit").status_code == 403
        assert login(admin, "operator", PASSWORD).status_code == 204
        csrf = {"Origin": ORIGIN, "X-CSRF-Token": admin.cookies[CSRF_COOKIE_NAME]}
        failure_list = admin.get("/api/audit", params={"action": "LOGIN_FAILED"})
        assert failure_list.status_code == 200
        assert len(failure_list.json()["items"]) == 2
        for item in failure_list.json()["items"]:
            assert item["actor_label"] == "Not signed in" and item["record_type"] == "Local sign-in"
        assert "synthetic-unknown-user" not in failure_list.text
        assert "synthetic-incorrect-password" not in failure_list.text
        data = {"enabled": True, "host": "relay.example.test", "port": 587, "tls": "starttls",
                "sender": "beacon@example.test", "username": "relay", "password": SECRET}
        path = "/api/settings/smtp"
        assert admin.put(path, json=data).status_code == 403
        assert len(security_events()) == 2
        changed = admin.put(path, headers={**csrf, "X-FortiWatch-Tenant": str(other)}, json=data)
        assert changed.status_code == 200
        assert admin.put(path, headers=csrf, json=data).status_code == 200  # unchanged
        events = [r for r in security_events() if r["action"] in audit.SMTP_AUDIT_ACTIONS]
        assert {r["action"] for r in events} == {"SMTP_SETTINGS_CHANGE_REQUESTED", "SMTP_SETTINGS_CHANGED"}
        assert len(events) == 2 and len({r["object_id"] for r in events}) == 1
        assert all(r["tenant_id"] == workspace and r["actor_id"] == operator.id for r in events)
        result = admin.get("/api/audit", params={
            "actions": ["SMTP_SETTINGS_CHANGED", "SMTP_SETTINGS_CHANGE_REQUESTED"],
        })
        assert result.status_code == 200 and len(result.json()["items"]) == 2
        assert SECRET not in result.text and "relay.example.test" not in result.text
        assert all(row["record_type"] == "SMTP configuration" for row in result.json()["items"])
        if not hybrid:
            assert all(row["actor_label"] == "operator" for row in result.json()["items"])
            remote = admin.get("/api/audit", params={"workspace_id": other, "action": "LOGIN_FAILED"})
            assert remote.status_code == 200 and remote.json()["items"] == []
            with browser() as tech:
                assert login(tech, name, PASSWORD).status_code == 204
                result = tech.get("/api/audit", params={"actions": sorted(audit.SECURITY_ACTIONS)})
                assert result.status_code == 200 and result.json()["items"] == []
                normal = tech.get("/api/audit", params={"action": "LOGIN_SUCCEEDED"})
                assert normal.status_code == 200 and normal.json()["items"]
                tech_csrf = {"Origin": ORIGIN, "X-CSRF-Token": tech.cookies[CSRF_COOKIE_NAME]}
                assert tech.put(path, headers=tech_csrf, json=data).status_code == 403

        def fail_write(*_args):
            raise OSError("synthetic file failure")

        monkeypatch.setattr(smtp_settings, "_write", fail_write)
        assert admin.put(path, headers=csrf, json={**data, "enabled": False}).status_code == 503
        events = [r for r in security_events() if r["action"] == "SMTP_SETTINGS_CHANGE_FAILED"]
        assert len(events) == 1 and events[0]["actor_id"] == operator.id
        assert admin.get(path).json()["enabled"] is True


def test_failed_login_audit_bounded(tenant_context):  # noqa: F811
    owner, app, workspace, _, _, _ = tenant_context
    for _ in range(20):
        audit.record_failed_login(app, workspace)
    with owner.connect() as conn:
        windows = conn.execute(text("""
            SELECT date_trunc('minute', created_at),
              count(*) FILTER (WHERE action='LOGIN_FAILED'),
              count(*) FILTER (WHERE action='LOGIN_FAILURES_SUPPRESSED')
            FROM audit_events WHERE tenant_id=:tenant
              AND action IN ('LOGIN_FAILED','LOGIN_FAILURES_SUPPRESSED') GROUP BY 1
        """), {"tenant": workspace}).all()
    assert windows and any(overflow == 1 for _, _, overflow in windows)
    assert all(fail <= 4 and overflow <= 1 for _, fail, overflow in windows)
