"""Authenticated production API, real PostgreSQL and verified HTTPS protocol fixture."""

import os
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, text
from test_tenant_isolation import tenant_context  # noqa:F401

from beacon.api import ProductionApiSettings
from beacon.db import ManagedLocalAccount, MspGrant
from beacon.inventory import create_site, update_asset_version
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME
from tests.test_netbox_client import LEGACY, TOKEN, https_server  # noqa:F401

pytestmark = pytest.mark.integration
BASE = "/api/settings/netbox"


def test_netbox_operator_workflow(tenant_context, https_server, tmp_path, monkeypatch):  # noqa:F811
    owner, app, tenant, _, operator, _ = tenant_context
    source, remote, ca = https_server
    secrets = tmp_path / "secrets"
    secrets.mkdir(mode=0o700)
    for k, v in {
        "BEACON_RUNTIME_NETBOX_SETTINGS_DIR": str(secrets),
        "BEACON_NETBOX_ALLOWED_ORIGIN": remote,
        "BEACON_RUNTIME_NETBOX_CA_FILE": ca,
        "BEACON_NETBOX_AVAILABLE": "1",
    }.items():
        monkeypatch.setenv(k, v)
    origin = "https://beacon.example.test"
    password = "synthetic-netbox-account-password"
    login = LocalAuthSettings(
        origin,
        "synthetic-netbox-session-key-at-least-32",
        "operator",
        hash_password(password),
        operator.id,
        tenant,
    )
    viewer = uuid4()
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE netbox_asset_links, netbox_configuration, netbox_connection_identities"))
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=viewer,
                username=f"view-{viewer.hex[:8]}",
                password_hash=login.password_hash,
                roles=["viewer"],
                api_access=False,
            )
        )
    site = create_site(app, operator, tenant, "Synthetic destination")
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], login, True)

    def browser(name):
        c = TestClient(create_production_app(settings), base_url=origin)
        assert (
            c.post(
                "/auth/local/login", headers={"Origin": origin}, json={"username": name, "password": password}
            ).status_code
            == 204
        )
        return c

    operator_api = browser("operator")
    viewer_api = browser(f"view-{viewer.hex[:8]}")
    headers = {"Origin": origin, "X-CSRF-Token": operator_api.cookies[CSRF_COOKIE_NAME]}

    def call(method, suffix, data=None, status=200):
        response = operator_api.request(method, BASE + suffix, headers=headers, json=data)
        assert response.status_code == status, (suffix, response.status_code, response.text)
        assert TOKEN not in response.text and LEGACY not in response.text
        return response.json()

    assert call("GET", "")["available"]
    assert viewer_api.get(BASE).status_code == 403
    assert operator_api.put(BASE, json={"firmware_field": "firmware", "read_token": TOKEN}).status_code == 403
    assert not source["requests"]
    saved = call("PUT", "", {"firmware_field": "firmware", "read_token": TOKEN, "write_token": LEGACY})
    assert saved["read_token_set"] and saved["write_token_set"] and not saved["enabled"]
    assert not source["requests"]
    tested = call("POST", "/test", {})
    assert tested["tested"] and tested["netbox_version"] == "4.7.8"
    assert call("PUT", "/enabled", {"enabled": True, "writeback_enabled": True})["writeback_enabled"]
    assert len(call("POST", "/devices", {})["items"]) == 3
    data = {"site_id": str(site), "devices": [{"device_id": 1, "vendor": "fortinet", "product": "fortios"}]}
    preview = call("POST", "/import/preview", data)
    assert preview["can_commit"] and preview["rows"][0]["action"] == "create"
    source["rows"][0]["last_updated"] = "2026-12-29T12:00:03+00:00"
    call("POST", "/import/commit", {**data, "approval_hash": preview["approval_hash"]}, 409)
    preview = call("POST", "/import/preview", data)
    result = call("POST", "/import/commit", {**data, "approval_hash": preview["approval_hash"]})
    asset = UUID(result["rows"][0]["asset_id"])
    repeat = call("POST", "/import/preview", data)
    assert repeat["rows"][0]["action"] == "unchanged"
    assert (
        call("POST", "/import/commit", {**data, "approval_hash": repeat["approval_hash"]})["rows"][0][
            "action"
        ]
        == "unchanged"
    )
    assert call("GET", "/links")["items"][0]["asset_id"] == str(asset)
    update_asset_version(app, operator, tenant, asset, "7.4.10", "7.4.13")
    plan = call("POST", "/writeback/preview", {"asset_id": str(asset)})
    assert plan["can_write"] and plan["new_firmware"] == "7.4.13"
    source["rows"][0]["last_updated"] = "2026-12-29T12:00:04+00:00"
    call("POST", "/writeback/commit", {"asset_id": str(asset), "approval_hash": plan["approval_hash"]}, 409)
    assert not [r for r in source["requests"] if r[0] == "PATCH"]
    plan = call("POST", "/writeback/preview", {"asset_id": str(asset)})
    result = call(
        "POST", "/writeback/commit", {"asset_id": str(asset), "approval_hash": plan["approval_hash"]}
    )
    assert result["status"] == "verified" and result["firmware"] == "7.4.13"
    patches = [r for r in source["requests"] if r[0] == "PATCH"]
    assert len(patches) == 1 and patches[0][-1] == {"custom_fields": {"firmware": "7.4.13"}}
    assert source["rows"][0]["custom_fields"]["unrelated"] == "keep"
    assert not call("POST", "/writeback/preview", {"asset_id": str(asset)})["can_write"]
    before = len(source["requests"])
    call("PUT", "/enabled", {"enabled": False, "writeback_enabled": False})
    call("POST", "/devices", {}, 409)
    monkeypatch.setenv("BEACON_NETBOX_AVAILABLE", "0")
    assert not call("GET", "")["available"]
    call("POST", "/test", {}, 409)
    assert len(source["requests"]) == before
    for secret in secrets.iterdir():
        assert TOKEN.encode() not in secret.read_bytes() and LEGACY.encode() not in secret.read_bytes()
