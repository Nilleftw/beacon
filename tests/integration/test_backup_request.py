"""Operator-only backup request audit, using real restricted app DB and sessions."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.api import ProductionApiSettings
from beacon.db import AuditEvent, ManagedLocalAccount, MspGrant
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration


def test_backup_request_operator_audit_and_concurrency(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    owner, _, tenant, _, operator, _ = tenant_context
    password = "synthetic-only-password"
    origin = "https://maintenance.example.test"
    config = LocalAuthSettings(
        origin, "synthetic-maintenance-session-key", "operator", hash_password(password), operator.id, tenant
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], config, True)
    viewer = uuid4()
    name = "viewer-" + viewer.hex[:8]
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=viewer, username=name, password_hash=config.password_hash, roles=["viewer"]
            )
        )
    monkeypatch.setenv("BEACON_RUNTIME_MAINTENANCE_STATUS_DIR", str(tmp_path))
    monkeypatch.setenv("BEACON_RUNTIME_MAINTENANCE_REQUEST_DIR", str(tmp_path))
    path = "/api/settings/maintenance"

    def client():
        return TestClient(create_production_app(settings), base_url=origin)

    def sign_in(browser, username):
        assert (
            browser.post(
                "/auth/local/login",
                headers={"Origin": origin},
                json={"username": username, "password": password},
            ).status_code
            == 204
        )

    def csrf(browser):
        return {"Origin": origin, "X-CSRF-Token": browser.cookies[CSRF_COOKIE_NAME]}

    with client() as admin, client() as second, client() as user, client() as anonymous:
        sign_in(admin, config.username)
        sign_in(second, config.username)
        sign_in(user, name)
        assert anonymous.get(path).status_code == 403
        assert user.get(path).status_code == 403
        assert user.post(path + "/request", headers=csrf(user)).status_code == 403
        assert admin.post(path + "/request").status_code == 403
        assert admin.get(path).json()["pending"] is None

        def request(browser):
            return browser.post(path + "/request", headers=csrf(browser))

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(request, [admin, second]))
        assert sorted(r.status_code for r in responses) == [202, 409]
        pending = admin.get(path).json()["pending"]
        assert pending["actor"] == str(operator.id)
        assert not pending["expired"]
        with owner.begin() as conn:
            entries = conn.execute(
                select(AuditEvent.actor_id, AuditEvent.object_id).where(
                    AuditEvent.tenant_id == tenant, AuditEvent.action == "BACKUP_REQUESTED"
                )
            ).all()
        assert [(str(row.actor_id), str(row.object_id)) for row in entries] == [
            (str(operator.id), pending["id"])
        ]
        request_path = tmp_path / "request.json"
        row = json.loads(request_path.read_text())
        row["at"] = (datetime.now(UTC) - timedelta(hours=25)).isoformat()
        request_path.write_text(json.dumps(row))
        assert admin.get(path).json()["pending"]["expired"]
        assert request(admin).status_code == 202
        assert admin.get(path).json()["pending"]["id"] != pending["id"]
