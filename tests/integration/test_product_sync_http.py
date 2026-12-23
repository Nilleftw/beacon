"""Product sync settings use the existing real Operator and CSRF boundary."""

import json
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
ORIGIN = "https://product-sync.example.test"
PASSWORD = "synthetic-product-sync-password"
ENDPOINT = "/api/product-releases/fortimanager/sync"
SECOND = "/api/product-releases/cisco-ftd/sync"


def test_products_toggles_require_operator_and_are_independent(tenant_context, tmp_path: Path, monkeypatch):  # noqa: F811
    owner, _, tenant, _, operator, _ = tenant_context
    member = uuid4()
    member_name = f"synthetic-tech-{member.hex}"
    config = LocalAuthSettings(
        ORIGIN, "synthetic-product-sync-session-key", "operator-sync",
        hash_password(PASSWORD), operator.id, tenant,
    )
    settings = ProductionApiSettings("production", os.environ["FORTIWATCH_APP_DATABASE_URL"], config, True)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username=member_name,
            password_hash=config.password_hash, roles=["technician"],
        ))
    monkeypatch.delenv("FW_FORTIOS_SYNC_DIR", raising=False)
    first, second = tmp_path / "fortimanager", tmp_path / "cisco-ftd"
    for directory in (first, second):
        directory.mkdir()
        with edit(directory) as state:
            state.update({"heartbeat": time.time(), "enabled": False})
    (second / "releases.json").write_text(json.dumps({"items": [{
        "product": "Cisco FTD", "version": "7.6.10", "build": "30",
        "source": "https://example.test/ftd", "kind": "standard", "models": ["FPR1010"],
    }]}))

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
        assert admin.get(ENDPOINT).json()["phase"] == "not_configured"
        assert admin.put(ENDPOINT + "/enabled", headers=admin_csrf).status_code == 503
        monkeypatch.setenv("FW_FORTIOS_SYNC_DIR", str(tmp_path))
        assert admin.get(ENDPOINT).json()["can_manage"] is True
        assert technician.get(ENDPOINT).json()["can_manage"] is False
        assert technician.put(ENDPOINT + "/enabled", headers=tech_csrf).status_code == 403
        assert admin.put(ENDPOINT + "/enabled").status_code == 403
        assert admin.put(ENDPOINT + "/enabled", headers=admin_csrf).json()["phase"] == "ready"
        assert read(first)["enabled"] is True
        assert admin.get(SECOND).json()["phase"] == "disabled"
        assert admin.put(SECOND + "/enabled", headers=admin_csrf).json()["phase"] == "ready"
        assert admin.put(SECOND + "/disabled", headers=admin_csrf).json()["phase"] == "disabled"
        assert read(second)["enabled"] is False
        assert read(first)["enabled"] is True
        result = technician.get("/api/product-releases")
        assert result.status_code == 200
        assert result.json()["items"][0]["product"] == "Cisco FTD"
        assert result.json()["items"][0]["build"] == "30"
        assert unsigned.get("/api/product-releases").status_code == 403
