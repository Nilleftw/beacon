"""CISA KEV Settings state without external requests or network side effects."""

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
from fortiwatch.fortios_sync import edit
from fortiwatch.kev import KEV_URL
from fortiwatch.kev_db import import_kev
from fortiwatch.local_auth import LocalAuthSettings, hash_password
from fortiwatch.production import create_production_app
from fortiwatch.sessions import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration
ORIGIN = "https://kev-settings.example.test"
PASSWORD = "synthetic-kev-settings-password"
ENDPOINT = "/api/kev/sync"


def test_kev_settings_requires_operator_and_preserves_catalog(tenant_context, tmp_path: Path,  # noqa: F811
                                                             monkeypatch):
    owner, _, tenant, _, operator, _ = tenant_context
    member = uuid4()
    member_name = f"synthetic-tech-{member.hex}"
    config = LocalAuthSettings(
        ORIGIN, "synthetic-kev-settings-session-key", "operator-kev",
        hash_password(PASSWORD), operator.id, tenant,
    )
    settings = ProductionApiSettings("production", os.environ["FORTIWATCH_APP_DATABASE_URL"], config, True)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username=member_name,
            password_hash=config.password_hash, roles=["technician"],
        ))
    monkeypatch.delenv("FW_KEV_SYNC_DIR", raising=False)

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
        monkeypatch.setenv("FW_KEV_SYNC_DIR", str(tmp_path))
        with edit(tmp_path) as state:
            state.update({"heartbeat": time.time(), "enabled": False})
        initial = admin.get(ENDPOINT).json()
        assert initial["phase"] == "disabled"
        assert initial["catalog_released_at"] is None
        assert technician.get(ENDPOINT).json()["can_manage"] is False
        assert technician.put(ENDPOINT + "/enabled", headers=tech_csrf).status_code == 403
        assert admin.put(ENDPOINT + "/enabled").status_code == 403
        assert admin.put(ENDPOINT + "/enabled", headers=admin_csrf).json()["phase"] == "ready"
        payload = {"catalogVersion": "synthetic-1", "dateReleased": "2026-12-20T08:00:00Z", "count": 1,
                   "vulnerabilities": [{
                       "cveID": "CVE-2099-9999", "vendorProject": "Synthetic", "product": "Fixture",
                       "vulnerabilityName": "Synthetic example", "shortDescription": "Fixture only.",
                       "requiredAction": "No action.", "dateAdded": "2026-12-20", "dueDate": "2026-12-21",
                   }]}
        import_kev(owner, json.dumps(payload).encode(), KEV_URL)
        saved = admin.put(ENDPOINT + "/disabled", headers=admin_csrf).json()
        assert saved["phase"] == "disabled"
        assert saved["catalog_released_at"].startswith("2026-12-20T08:00:00")
        assert technician.get(ENDPOINT).json()["catalog_released_at"] == saved["catalog_released_at"]
