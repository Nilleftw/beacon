"""FortiOS sync uses the existing real Operator and CSRF boundary."""

import os
import time
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert
from test_tenant_isolation import tenant_context  # noqa: F401

from fortiwatch.api import ProductionApiSettings
from fortiwatch.db import ManagedLocalAccount, MspGrant
from fortiwatch.fortios_sync import edit, read
from fortiwatch.local_auth import LocalAuthSettings, hash_password
from fortiwatch.production import create_production_app
from fortiwatch.sessions import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration
ORIGIN = "https://fortios-sync.example.test"
PASSWORD = "synthetic-fortios-sync-password"
ENDPOINT = "/api/fortios-releases/sync"


def test_catalog_sync_honors_operator_and_csrf(tenant_context, tmp_path: Path, monkeypatch):  # noqa: F811
    owner, _, tenant, _, operator, _ = tenant_context
    member = uuid4()
    member_name = f"synthetic-tech-{member.hex}"
    config = LocalAuthSettings(
        ORIGIN, "synthetic-fortios-sync-session-key", "operator-sync",
        hash_password(PASSWORD), operator.id, tenant,
    )
    settings = ProductionApiSettings("production", os.environ["FORTIWATCH_APP_DATABASE_URL"], config, True)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username=member_name,
            password_hash=config.password_hash, roles=["technician"],
        ))
    monkeypatch.setenv("FW_FORTIOS_SYNC_DIR", str(tmp_path))
    with edit(tmp_path) as state:
        state["heartbeat"] = time.time()

    def browser() -> TestClient:
        return TestClient(create_production_app(settings), base_url=ORIGIN)

    def signin(client: TestClient, username: str) -> dict[str, str]:
        result = client.post("/auth/local/login", headers={"Origin": ORIGIN},
                             json={"username": username, "password": PASSWORD})
        assert result.status_code == 204
        return {"Origin": ORIGIN, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}

    with browser() as admin, browser() as technician, browser() as unsigned:
        admin_csrf = signin(admin, config.username)
        tech_csrf = signin(technician, member_name)
        assert unsigned.get(ENDPOINT).status_code == 403
        assert admin.get(ENDPOINT).json()["can_manage"] is True
        assert technician.get(ENDPOINT).json()["can_manage"] is False
        assert technician.post(ENDPOINT, headers=tech_csrf).status_code == 403
        assert technician.put(ENDPOINT + "/disabled", headers=tech_csrf).status_code == 403
        assert admin.put(ENDPOINT + "/disabled").status_code == 403
        assert admin.post(ENDPOINT).status_code == 403
        assert admin.post(ENDPOINT, headers=admin_csrf).json()["phase"] == "queued"
        assert admin.put(ENDPOINT + "/disabled", headers=admin_csrf).json()["phase"] == "disabled"
        assert read(tmp_path)["requested"] is False
        assert admin.post(ENDPOINT, headers=admin_csrf).json()["phase"] == "disabled"
        assert admin.put(ENDPOINT + "/enabled", headers=admin_csrf).json()["phase"] == "ready"
