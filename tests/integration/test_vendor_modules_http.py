"""Vendor-module configuration uses real authenticated Operator and CSRF boundaries."""

import os
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, text
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.api import ProductionApiSettings
from beacon.db import ManagedLocalAccount, MspGrant
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration
ORIGIN = "https://modules.example.test"
PASSWORD = "synthetic-modules-test-password"
ENDPOINT = "/api/sources/cvelist"


def test_vendor_module_operator_only_and_context(tenant_context, monkeypatch):  # noqa: F811
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1":
        pytest.skip("isolated catalog lab not configured")
    owner, _, tenant, _, operator, _ = tenant_context
    member = uuid4()
    member_name = f"synthetic-view-{member.hex}"
    config = LocalAuthSettings(
        ORIGIN, "synthetic-modules-test-session-key", "operator-modules",
        hash_password(PASSWORD), operator.id, tenant,
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], config, True)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username=member_name,
            password_hash=config.password_hash, roles=["viewer"],
        ))
        conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
    monkeypatch.setenv("BEACON_CVE_LIST_LAB", "1")

    def browser() -> TestClient:
        return TestClient(create_production_app(settings), base_url=ORIGIN)

    def signin(client: TestClient, username: str) -> dict[str, str]:
        result = client.post("/auth/local/login", headers={"Origin": ORIGIN},
                             json={"username": username, "password": PASSWORD})
        assert result.status_code == 204
        return {"Origin": ORIGIN, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}

    def health(client: TestClient):
        result = client.get("/api/context")
        assert result.status_code == 200
        return result.json()["source_health_by_vendor"]["cvelist"]

    with browser() as admin, browser() as viewer, browser() as unsigned:
        admin_csrf = signin(admin, config.username)
        viewer_csrf = signin(viewer, member_name)
        assert unsigned.get(ENDPOINT).status_code == 403
        assert admin.get(ENDPOINT).json()["can_manage"] is True
        assert viewer.get(ENDPOINT).json()["can_manage"] is False
        assert health(admin)["enabled_modules"] == 0
        assert viewer.put(ENDPOINT + "/palo_alto/enabled", headers=viewer_csrf).status_code == 403
        assert admin.put(ENDPOINT + "/palo_alto/enabled").status_code == 403
        assert admin.put(ENDPOINT + "/palo_alto/enabled", headers=admin_csrf).json() == {"enabled": True}
        assert health(admin)["enabled_modules"] == 1
        assert health(admin)["pending_modules"] == 1
        assert admin.put(ENDPOINT + "/palo_alto/disabled", headers=admin_csrf).json() == {"enabled": False}
        assert health(admin)["enabled_modules"] == 0
        assert health(admin)["pending_modules"] == 0
