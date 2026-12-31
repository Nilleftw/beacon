"""Production role and CSRF gates around optional update notifications."""

import os
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon import release_notices
from beacon.api import ProductionApiSettings
from beacon.db import ManagedLocalAccount, MspGrant
from beacon.local_auth import LocalAuthSettings, LocalObserver, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration


def test_release_notice_operator_and_csrf(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    owner, _, tenant, _, operator, (_, viewer) = tenant_context
    monkeypatch.setenv("BEACON_RUNTIME_RELEASE_NOTICE_DIR", str(tmp_path))
    monkeypatch.setenv("BEACON_RELEASE_CHECK_ENABLED", "1")
    monkeypatch.setattr(release_notices, "worker", lambda *_: None)  # No external calls in E2E.
    monkeypatch.setattr("beacon.api.running_version", lambda: "0.1.2")
    origin = "https://release-notices.example.test"
    password = "synthetic-release-notice-password"
    reader_password = "synthetic-reader-release-password"
    settings = LocalAuthSettings(
        origin, "synthetic-release-session-key-long-enough", "operator", hash_password(password),
        operator.id, tenant,
        observer=LocalObserver("synthetic-reader", hash_password(reader_password), viewer.id),
    )
    member = uuid4()
    name = "release-" + member.hex[:8]
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username=name, password_hash=settings.password_hash, roles=["operator"],
        ))
    config = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], settings, True)
    def client():
        return TestClient(create_production_app(config), base_url=origin)
    path = "/api/release-notices"

    def login(client, username, credential):
        response = client.post("/auth/local/login", headers={"Origin": origin},
                               json={"username": username, "password": credential})
        assert response.status_code == 204, response.text

    def csrf(client):
        return {"Origin": origin, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}

    with client() as admin, client() as reader, client() as second, client() as guest:
        assert guest.get(path).status_code == 403
        login(admin, "operator", password)
        login(reader, "synthetic-reader", reader_password)
        login(second, name, password)
        assert reader.get(path).status_code == 403
        assert reader.put(path, headers=csrf(reader), json={"enabled": True}).status_code == 403
        assert admin.put(path, json={"enabled": True}).status_code == 403
        assert admin.get(path).json()["enabled"] is False
        assert admin.put(path, headers=csrf(admin), json={"enabled": True}).status_code == 200
        release_notices.check_once(tmp_path, "0.1.2", int(time.time()),
                                   host_enabled=True, fetch=lambda: "0.1.3")
        assert admin.get(path).json()["available_notice"] == "0.1.3"
        dismissal = {"kind": "available", "version": "0.1.3"}
        assert admin.post(path + "/dismiss", json=dismissal).status_code == 403
        assert reader.post(path + "/dismiss", headers=csrf(reader), json=dismissal).status_code == 403
        response = admin.post(path + "/dismiss", headers=csrf(admin), json=dismissal)
        assert response.status_code == 200 and response.json()["available_notice"] is None
        assert admin.get(path).json()["latest_version"] == "0.1.3"
        assert second.get(path).json()["available_notice"] == "0.1.3"
        assert admin.get(path).headers["Cache-Control"] == "no-store"
        monkeypatch.setenv("BEACON_RELEASE_CHECK_ENABLED", "0")
        assert admin.put(path, headers=csrf(admin), json={"enabled": True}).status_code == 409
        assert second.get(path).json()["available_notice"] is None
        monkeypatch.setattr("beacon.api.running_version", lambda: "0.2.0")
        assert admin.get(path).json()["installed_notice"] == "0.2.0"
