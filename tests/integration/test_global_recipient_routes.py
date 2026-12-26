"""Production entry points, CSRF, and anonymous consent in the integrated app."""

# ruff: noqa: F811
import os
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, text
from test_tenant_isolation import tenant_context  # noqa:F401

from fortiwatch import global_advisory_recipients as recipients
from fortiwatch.api import ProductionApiSettings
from fortiwatch.db import MspGrant
from fortiwatch.local_auth import LocalAuthSettings, hash_password
from fortiwatch.production import create_production_app
from fortiwatch.sessions import CSRF_COOKIE_NAME
from tests.test_smtp_delivery import _settings

pytestmark = pytest.mark.integration
ORIGIN = "https://beacon.example.test"
PASSWORD = "synthetic-operator-recurring-notification-password"


def test_global_recipient_integrated_route_and_public_consent(tenant_context, monkeypatch):
    owner, app, first, second, actor, _ = tenant_context
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE global_advisory_tokens,global_advisory_jobs,global_advisory_contacts,"
                          "global_advisory_invites"))
        conn.execute(insert(MspGrant).values(principal_id=actor.id, role="admin"))
    settings = _settings(1)
    monkeypatch.setattr(recipients, "configured_origin", lambda: ORIGIN)
    monkeypatch.setattr(recipients, "load_smtp_settings", lambda env: settings)
    monkeypatch.setattr(recipients, "diagnostic_worker_ready", lambda: True)
    auth = LocalAuthSettings(ORIGIN, "synthetic-global-route-key-long-enough", "operator",
                             hash_password(PASSWORD), actor.id, first)
    config = ProductionApiSettings("production", os.environ["FORTIWATCH_APP_DATABASE_URL"], auth, True)
    address = f"recurring-route-{first.hex}@example.test"
    payload = {"kind": "external", "email": address, "scope": "customers",
               "customer_ids": [str(first)], "vendors": ["fortinet"],
               "critical": False, "high": True, "kev": False}
    with TestClient(create_production_app(config), base_url=ORIGIN) as client:
        assert client.get(recipients.PATH).status_code == 403
        assert client.post("/auth/local/login", headers={"Origin": ORIGIN},
                           json={"username": "operator", "password": PASSWORD}).status_code == 204
        headers = {"Origin": ORIGIN, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}
        assert client.post(recipients.PATH, json=payload).status_code == 403
        created = client.post(recipients.PATH, json=payload, headers=headers)
        assert created.status_code == 200, created.text
        contact = created.json()["items"][0]
        assert contact["customer_ids"] == [str(first)] and not contact["enabled"]
        assert contact["high"] and not contact["critical"] and not contact["kev"]
        assert address not in created.text
        with app.connect() as conn:
            assert not conn.scalar(text(
                "SELECT has_table_privilege(current_user,'public.global_advisory_contacts','SELECT')"
            ))
        messages = []
        assert recipients.deliver_global_verification_one(
            owner, settings, ORIGIN, lambda _, **kw: messages.append(kw)
        ) == "ACCEPTED"
        token = re.search(r"/advisory-recipients/verify/([A-Za-z0-9_-]{43})", messages[0]["body"]).group(1)
        with TestClient(create_production_app(config), base_url=ORIGIN) as public:
            assert public.get(recipients.PUBLIC + "/verify", params={"token": token}).status_code == 405
            result = public.post(recipients.PUBLIC + "/verify", json={"token": token})
            assert result.status_code == 204, result.text
            assert result.headers["cache-control"] == "no-store"
            assert public.post(recipients.PUBLIC + "/verify", json={"token": token}).status_code == 422
        listing = client.get(recipients.PATH).json()
        assert listing["items"][0]["enabled"]
        assert listing["items"][0]["customer_ids"] == [str(first)]
        assert str(second) not in str(listing["items"][0])
