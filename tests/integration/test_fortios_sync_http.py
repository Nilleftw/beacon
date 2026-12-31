"""FortiOS sync uses the existing real Operator and CSRF boundary."""

import os
import time
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, text
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.api import ProductionApiSettings
from beacon.db import ManagedLocalAccount, MspGrant
from beacon.fortios_sync import edit, read
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME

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
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], config, True)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(text("UPDATE native_vendor_modules SET enabled=true"))
        conn.execute(text("UPDATE vendor_product_settings SET generation=0,products=NULL"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username=member_name,
            password_hash=config.password_hash, roles=["technician"],
        ))
    monkeypatch.setenv("BEACON_RUNTIME_FORTIOS_SYNC_DIR", str(tmp_path))
    with edit(tmp_path) as state:
        state.update({"heartbeat": time.time(), "enabled": False, "operator_override": False,
                      "catalog_selected": True, "catalog_generation": 0})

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
        assert admin.get(ENDPOINT).json()["can_request_refresh"] is True
        assert admin.get(ENDPOINT).json()["enabled"] is True
        assert technician.get(ENDPOINT).json()["can_request_refresh"] is False
        assert technician.post(ENDPOINT, headers=tech_csrf).status_code == 403
        assert technician.put(ENDPOINT + "/disabled", headers=tech_csrf).status_code == 403
        assert admin.put(ENDPOINT + "/disabled").status_code == 403
        assert admin.post(ENDPOINT).status_code == 403
        assert admin.post(ENDPOINT, headers=admin_csrf).json()["phase"] == "queued"
        snapshot = read(tmp_path).copy()
        for setting in ("disabled", "enabled"):
            response = admin.put(ENDPOINT + "/" + setting, headers=admin_csrf)
            assert response.status_code == 409
            assert response.json()["detail"]["code"] == "CATALOG_SELECTION_MANAGED"
        assert read(tmp_path) == snapshot  # legacy preferences and bounded slot unchanged
        try:
            assert admin.put("/api/vendor-modules/fortinet/products", headers=admin_csrf,
                             json={"products": ["fortimanager"]}).status_code == 200
            assert admin.post(ENDPOINT, headers=admin_csrf).status_code == 409
            assert admin.get(ENDPOINT).json()["phase"] == "excluded"
            assert admin.put("/api/vendor-modules/fortinet/products", headers=admin_csrf,
                             json={"products": None}).status_code == 200
            assert admin.put("/api/vendor-modules/fortinet/disabled", headers=admin_csrf).status_code == 200
            assert admin.post(ENDPOINT, headers=admin_csrf).status_code == 409
            assert admin.get(ENDPOINT).json()["phase"] == "paused"
            monkeypatch.setenv("BEACON_VENDOR_MODULES_NATIVE_AVAILABLE", "0")
            assert admin.put("/api/vendor-modules/fortinet/enabled", headers=admin_csrf).status_code == 200
            offline_state = read(tmp_path).copy()
            assert admin.post(ENDPOINT, headers=admin_csrf).status_code == 503
            assert read(tmp_path) == offline_state  # Native unavailable: no request is queued.
        finally:
            with owner.begin() as conn:
                conn.execute(text("UPDATE native_vendor_modules SET enabled=true"))
                conn.execute(text("UPDATE vendor_product_settings SET generation=0,products=NULL"))
            monkeypatch.delenv("BEACON_VENDOR_MODULES_NATIVE_AVAILABLE", raising=False)
