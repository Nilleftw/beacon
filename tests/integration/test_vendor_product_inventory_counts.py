"""Authorized canonical product counts for prospective vendor exclusions."""
import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, update
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon import api as api_module
from beacon.api import ProductionApiSettings
from beacon.db import Asset, ManagedLocalAccount, MspGrant, Site
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME
from beacon.vendor_products import PRODUCTS

pytestmark = pytest.mark.integration
ORIGIN = "https://product-counts.example.test"
PASSWORD = "synthetic-product-counts-password"


def test_operator_product_counts_are_scoped_canonical_and_complete(tenant_context, monkeypatch):  # noqa: F811
    owner, _, tenant, other_tenant, operator, _ = tenant_context
    viewer, viewer_name = uuid4(), f"synthetic-view-{uuid4().hex}"
    config = LocalAuthSettings(ORIGIN, "synthetic-product-counts-session-key", "count-operator",
                               hash_password(PASSWORD), operator.id, tenant)
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], config, True)
    now = datetime.now(UTC)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=viewer, username=viewer_name, password_hash=config.password_hash, roles=["viewer"],
        ))
        for tenant_id, assets in (
            (tenant, [("cisco", "ios_xe", False), ("Cisco", "Cisco IOS XE", False),
                      ("cisco", "asa", False), ("cisco", "secret future label", False)]),
            (other_tenant, [("cisco", "IOS XE", False), ("cisco", "ios_xe", True),
                            ("fortinet", "FortiOS", False)]),
        ):
            site = uuid4()
            conn.execute(insert(Site).values(tenant_id=tenant_id, id=site, name="Synthetic site"))
            for vendor, product, retired in assets:
                conn.execute(insert(Asset).values(
                    tenant_id=tenant_id, id=uuid4(), site_id=site, hostname=f"synthetic-{uuid4().hex}",
                    vendor=vendor, product=product, version="1.0", last_verified_at=now,
                    retired_at=now if retired else None,
                ))

    def signin(client, username):
        assert client.post("/auth/local/login", headers={"Origin": ORIGIN},
                           json={"username": username, "password": PASSWORD}).status_code == 204
        return {"Origin": ORIGIN, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}

    path = "/api/vendor-modules"

    def row(client, vendor):
        response = client.get(path)
        assert response.status_code == 200
        assert "secret future label" not in response.text
        return next(r for r in response.json()["items"] if r["vendor"] == vendor)

    with (TestClient(create_production_app(settings), base_url=ORIGIN) as admin,
          TestClient(create_production_app(settings), base_url=ORIGIN) as viewer_client,
          TestClient(create_production_app(settings), base_url=ORIGIN) as unsigned):
        headers = signin(admin, config.username)
        signin(viewer_client, viewer_name)
        assert unsigned.get(path).status_code == 403
        cisco = row(admin, "cisco")
        assert cisco["product_inventory_counts"] == {
            product: {"ios_xe": 3, "asa": 1}.get(product, 0) for product in PRODUCTS["cisco"]
        }
        assert cisco["unrecognized_inventory"] == 1
        assert cisco["excluded_inventory"] == 0
        assert row(admin, "fortinet")["product_inventory_counts"]["fortios"] == 1
        hidden = row(viewer_client, "cisco")
        assert "product_inventory_counts" not in hidden
        assert hidden["excluded_inventory"] == hidden["unrecognized_inventory"] == 0
        assert admin.put(path + "/cisco/products", headers=headers,
                         json={"products": ["asa"]}).status_code == 200
        saved = row(admin, "cisco")
        assert saved["excluded_inventory"] == 3 and saved["unrecognized_inventory"] == 1
        assert saved["product_inventory_counts"] == cisco["product_inventory_counts"]
        assert admin.put(path + "/cisco/products", headers=headers,
                         json={"products": None, "excluded_products": ["ios_xe"]}).status_code == 200
        saved = row(admin, "cisco")
        assert saved["excluded_inventory"] == 3 and saved["excluded_products"] == ["ios_xe"]
        assert admin.put(path + "/cisco/products", headers=headers,
                         json={"products": None}).status_code == 200

        # An authorized inventory edit during the request is visible only in
        # the next snapshot, not partly in the current cross-workspace total.
        real_authorize = api_module.authorize
        updated = False

        def concurrent_edit(connection, principal, workspace_id, *args, **kwargs):
            nonlocal updated
            scope = real_authorize(connection, principal, workspace_id, *args, **kwargs)
            if workspace_id == other_tenant and not updated:
                updated = True
                with owner.begin() as change:
                    change.execute(update(Asset).where(
                        Asset.tenant_id == other_tenant, Asset.product == "IOS XE",
                    ).values(product="asa"))
            return scope

        monkeypatch.setattr(api_module, "authorize", concurrent_edit)
        assert row(admin, "cisco")["product_inventory_counts"]["ios_xe"] == 3
        assert row(admin, "cisco")["product_inventory_counts"]["ios_xe"] == 2
        monkeypatch.setattr(api_module, "authorize", real_authorize)

        # A changing page cannot be advertised as complete (or be double-counted).
        real_workspaces = api_module.msp_workspaces

        def repeated(*args, **kwargs):
            result = real_workspaces(args[0], args[1], 100, 0, **kwargs)
            return {**result, "has_more": True}

        monkeypatch.setattr(api_module, "msp_workspaces", repeated)
        incomplete = row(admin, "cisco")
        assert incomplete["product_inventory_counts"] is None
        assert incomplete["excluded_inventory"] is None and incomplete["unrecognized_inventory"] is None
