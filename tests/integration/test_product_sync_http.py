"""Product sync settings use the existing real Operator and CSRF boundary."""

import json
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
ORIGIN = "https://product-sync.example.test"
PASSWORD = "synthetic-product-sync-password"
ENDPOINT = "/api/product-releases/fortimanager/sync"
SECOND = "/api/product-releases/cisco-ftd/sync"


def test_products_toggles_cannot_override_selection(tenant_context, tmp_path: Path, monkeypatch):  # noqa: F811
    owner, _, tenant, _, operator, _ = tenant_context
    member = uuid4()
    member_name = f"synthetic-tech-{member.hex}"
    config = LocalAuthSettings(
        ORIGIN, "synthetic-product-sync-session-key", "operator-sync",
        hash_password(PASSWORD), operator.id, tenant,
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], config, True)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(text("UPDATE native_vendor_modules SET enabled=true"))
        conn.execute(text("UPDATE vendor_product_settings SET generation=0,products=NULL,"
                                  "excluded_products=NULL"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username=member_name,
            password_hash=config.password_hash, roles=["technician"],
        ))
    monkeypatch.delenv("BEACON_RUNTIME_FORTIOS_SYNC_DIR", raising=False)
    first, second = tmp_path / "fortimanager", tmp_path / "cisco-ftd"
    for directory in (first, second):
        directory.mkdir()
        with edit(directory) as state:
            state.update({"heartbeat": time.time(), "enabled": False, "operator_override": False})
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
        monkeypatch.setenv("BEACON_RUNTIME_FORTIOS_SYNC_DIR", str(tmp_path))
        current = admin.get(ENDPOINT).json()
        assert current["can_manage"] is False and current["selection_managed"] is True
        assert current["phase"] == "queued" and current["enabled"] is True
        assert technician.get(ENDPOINT).json()["can_manage"] is False
        assert technician.put(ENDPOINT + "/enabled", headers=tech_csrf).status_code == 403
        assert admin.put(ENDPOINT + "/enabled").status_code == 403
        for endpoint in (ENDPOINT, SECOND):
            for setting in ("enabled", "disabled"):
                res = admin.put(endpoint + "/" + setting, headers=admin_csrf)
                assert res.status_code == 409 and res.json()["detail"]["code"] == "CATALOG_SELECTION_MANAGED"
        assert read(first)["enabled"] is False and read(second)["enabled"] is False
        assert admin.get(SECOND).json()["phase"] == "queued"
        # Scope the catalog by the same vendor product setting, never its old toggle.
        try:
            from beacon.vendor_products import PRODUCTS, policy

            url = "/api/vendor-modules/cisco/products"
            exceptions = {"products": None, "excluded_products": ["ftd"]}
            assert technician.put(url, headers=tech_csrf, json=exceptions).status_code == 403
            for invalid in ({"products": []}, {"products": ["asa"], "excluded_products": ["ftd"]},
                            {"products": None, "excluded_products": list(PRODUCTS["cisco"])},
                            {"products": None, "excluded_products": ["unknown"]}):
                assert admin.put(url, headers=admin_csrf, json=invalid).status_code == 422
            for _ in range(2):
                assert admin.put(url, headers=admin_csrf, json=exceptions).status_code == 200
            module = next(item for item in admin.get("/api/vendor-modules").json()["items"]
                          if item["vendor"] == "cisco")
            assert module["excluded_products"] == ["ftd"] and module["product_generation"] == 1
            assert module["selected_products"] == sorted(PRODUCTS["cisco"].keys() - {"ftd"})
            assert admin.get(SECOND).json()["phase"] == "excluded"
            with owner.begin() as conn, monkeypatch.context() as patch:
                patch.setitem(PRODUCTS["cisco"], "future", "Future")
                current = policy(conn, "cisco")
                assert current.catalog_includes("cisco", "future")
                assert not current.includes("cisco", ["ftd"])
                assert current.includes("cisco", ["ftd", "asa"])
                assert current.includes("cisco", ["ftd"], complete=False)
                assert current.includes("cisco", ["unmapped"])
            assert admin.put(url, headers=admin_csrf, json={"products": None}).status_code == 200
            assert admin.get(SECOND).json()["enabled"]
            assert admin.put("/api/vendor-modules/cisco/products", headers=admin_csrf,
                             json={"products": ["asa"]}).status_code == 200
            excluded = admin.get(SECOND).json()
            assert excluded["phase"] == "excluded" and not excluded["enabled"]
            assert admin.get(ENDPOINT).json()["enabled"]
            assert admin.put("/api/vendor-modules/fortinet/disabled", headers=admin_csrf).status_code == 200
            paused = admin.get(ENDPOINT).json()
            assert paused["phase"] == "paused" and not paused["enabled"]
            assert admin.put("/api/vendor-modules/fortinet/enabled", headers=admin_csrf).status_code == 200
            assert admin.get(ENDPOINT).json()["enabled"]
            monkeypatch.setenv("BEACON_VENDOR_MODULES_NATIVE_AVAILABLE", "0")
            assert admin.get(ENDPOINT).json()["phase"] == "unavailable"
        finally:
            with owner.begin() as conn:
                conn.execute(text("UPDATE native_vendor_modules SET enabled=true"))
                conn.execute(text("UPDATE vendor_product_settings SET generation=0,products=NULL,"
                                  "excluded_products=NULL"))
            monkeypatch.delenv("BEACON_VENDOR_MODULES_NATIVE_AVAILABLE", raising=False)
        result = technician.get("/api/product-releases")
        assert result.status_code == 200
        assert result.json()["items"][0]["product"] == "Cisco FTD"
        assert result.json()["items"][0]["build"] == "30"
        assert unsigned.get("/api/product-releases").status_code == 403
