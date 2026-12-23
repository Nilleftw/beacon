"""Private, disposable PostgreSQL only. No pilot credentials are accessed."""

import os
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, update
from test_tenant_isolation import csv_rows
from test_tenant_isolation import tenant_context as directory_fixture

from fortiwatch.api import ApiSettings, ProductionApiSettings, create_app
from fortiwatch.db import Asset, ManagedLocalAccount, MspGrant, Tenant
from fortiwatch.inventory import create_site
from fortiwatch.local_auth import LocalAuthSettings, LocalObserver, hash_password
from fortiwatch.production import create_production_app
from fortiwatch.sessions import CSRF_COOKIE_NAME

tenant_context = directory_fixture

pytestmark = pytest.mark.integration

cap = "/api/assets/import/capabilities"
single = "/api/assets/import/preview"
directory = "/api/assets/import/directory/preview"
commit = "/api/assets/import/directory/commit"


def test_preflight42_matches_production_csv_gates(tenant_context, monkeypatch):
    owner, app, own, other, operator, (_, observer) = tenant_context
    tech, managed_viewer = uuid4(), uuid4()
    site = create_site(app, operator, own, "Synthetic lab", site_code="LAB1")
    origin = "https://fortiwatch.example"
    pw = "synthetic-42-role-test-xy1234"
    hashed = hash_password(pw)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(update(Tenant).where(Tenant.id == own).values(customer_code="LAB"))
        conn.execute(
            insert(ManagedLocalAccount),
            [
                {
                    "principal_id": tech,
                    "username": "synthetic-42-tech",
                    "password_hash": hashed,
                    "roles": ["technician"],
                },
                {
                    "principal_id": managed_viewer,
                    "username": "synthetic-42-viewer",
                    "password_hash": hashed,
                    "roles": ["viewer"],
                },
            ],
        )
    auth = LocalAuthSettings(
        origin,
        "synthetic-session-key-preflight-42-safe",
        "synthetic-42-operator",
        hashed,
        operator.id,
        own,
        observer=LocalObserver("synthetic-42-observer", hashed, observer.id),
    )
    app_url = os.environ["FORTIWATCH_APP_DATABASE_URL"]
    config = ProductionApiSettings("production", app_url, auth, True)
    source = (
        "customer_code,site_name,hostname,vendor,product,version\n"
        "LAB,LAB1 - Synthetic lab,dir.example.test,fortinet,fortios,7.4.13\n"
    )
    scoped = csv_rows(site, "fw42.example.test")
    monkeypatch.delenv("FORTIWATCH_PILOT_IMPORT_PRINCIPAL_ID", raising=False)
    for username, expected_single, expected_dir, pilot in [
        ("synthetic-42-operator", True, True, None),
        ("synthetic-42-tech", True, True, None),
        ("synthetic-42-tech", True, True, tech),
        ("synthetic-42-observer", False, False, observer.id),
        ("synthetic-42-viewer", False, False, managed_viewer),
    ]:
        if pilot is None:
            monkeypatch.delenv("FORTIWATCH_PILOT_IMPORT_PRINCIPAL_ID", raising=False)
        else:
            monkeypatch.setenv("FORTIWATCH_PILOT_IMPORT_PRINCIPAL_ID", str(pilot))
        with TestClient(create_production_app(config), base_url=origin) as client:
            assert client.get(cap).status_code == 403
            login = client.post(
                "/auth/local/login", headers={"Origin": origin}, json={"username": username, "password": pw}
            )
            assert login.status_code == 204, login.text
            assert client.get(cap).json() == {"single_customer": expected_single, "directory": expected_dir}
            assert client.post(single, content=scoped).status_code == 403  # CSRF still mandatory
            headers = {"Origin": origin, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}
            assert client.post(single, headers=headers, content=scoped).status_code == (
                200 if expected_single else 403
            )
            # Empty or valid existing-only plan, no real device mutation. No
            # pilot exemption can authorize directory access for a read-only account.
            assert client.post(directory, headers=headers, json={"csv": source}).status_code == (
                200 if expected_dir else 403
            )
            if not expected_dir:
                assert (
                    client.post(
                        commit,
                        headers=headers,
                        json={
                            "csv": source,
                            "sha256": "0" * 64,
                            "approved_customers": [],
                            "approved_sites": [],
                        },
                    ).status_code
                    == 403
                )
    with owner.begin() as conn:
        assert conn.scalars(select(Asset.id)).all() == []


def test_preflight42_keeps_tenant_grant_check(tenant_context):
    owner, app, own, other, operator, _ = tenant_context
    site = create_site(app, operator, own, "Synthetic lab")
    csv = csv_rows(site, "isolated.example.test")
    settings = ApiSettings("development", True, os.environ["FORTIWATCH_APP_DATABASE_URL"], own, operator.id)
    with TestClient(create_app(settings)) as client:
        assert client.get(cap).json() == {"single_customer": True, "directory": False}
        assert client.post(single, content=csv).status_code == 200
        assert client.get(cap, params={"workspace_id": other}).json() == {
            "single_customer": False,
            "directory": False,
        }
        assert client.post(single, params={"workspace_id": other}, content=csv).status_code == 403


def test_technician42_creates_customers_and_imports_only_approved_destinations(tenant_context, monkeypatch):
    from sqlalchemy import func, text
    from sqlalchemy.engine import make_url

    from fortiwatch.db import ManagedLocalRole, Site

    owner, app, own, other, operator, _ = tenant_context
    tech, custom = uuid4(), uuid4()
    origin = "https://fortiwatch.example"
    pw = "synthetic-42-directory-test-x1y2z3"
    hashed = hash_password(pw)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
    create_site(app, operator, other, "Existing remote site", site_code="REMOTE")
    app_url = os.environ["FORTIWATCH_APP_DATABASE_URL"]
    app_role = app.dialect.identifier_preparer.quote(make_url(app_url).username)
    with owner.begin() as conn:
        conn.exec_driver_sql(f"GRANT INSERT (id, name, customer_code, cmdb_id) ON tenants TO {app_role}")
        conn.execute(update(Tenant).where(Tenant.id == other).values(customer_code="REMOTE"))
        conn.execute(
            insert(ManagedLocalRole).values(
                id="devices-only", name="Devices only", permissions=["edit_devices"]
            )
        )
        conn.execute(
            insert(ManagedLocalAccount),
            [
                {
                    "principal_id": tech,
                    "username": "synthetic-42-directory-tech",
                    "password_hash": hashed,
                    "roles": ["technician"],
                },
                {
                    "principal_id": custom,
                    "username": "synthetic-42-custom",
                    "password_hash": hashed,
                    "roles": ["devices-only"],
                },
            ],
        )
    monkeypatch.delenv("FORTIWATCH_PILOT_IMPORT_PRINCIPAL_ID", raising=False)
    auth = LocalAuthSettings(
        origin, "synthetic-session-key-directory-42-safe", "synthetic-42-operator", hashed, operator.id, own
    )
    config = ProductionApiSettings("production", app_url, auth, True)
    source = (
        "customer_code,customer_name,site_name,hostname,vendor,product,version\n"
        "REMOTE,,REMOTE - Existing remote site,allowed.example.test,fortinet,fortios,7.4.13\n"
        "CSV42,CSV customer,LAB - New lab,new.example.test,fortinet,fortios,7.4.13\n"
    )

    def count_rows():
        with owner.begin() as conn:
            return tuple(
                conn.scalar(select(func.count()).select_from(table)) for table in (Tenant, Site, Asset)
            )

    with TestClient(create_production_app(config), base_url=origin) as client:
        for actor, permitted in [("synthetic-42-custom", False), ("synthetic-42-directory-tech", True)]:
            login = client.post(
                "/auth/local/login", headers={"Origin": origin}, json={"username": actor, "password": pw}
            )
            assert login.status_code == 204, login.text
            assert client.get("/api/customers/capabilities").json() == {"can_create": permitted}
            assert client.get(cap).json() == {"single_customer": permitted, "directory": permitted}
            assert client.post("/api/customers", json={"name": "No CSRF"}).status_code == 403
            headers = {"Origin": origin, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}
            if not permitted:
                assert (
                    client.post("/api/customers", headers=headers, json={"name": "Denied"}).status_code == 403
                )
                assert client.post(directory, headers=headers, json={"csv": source}).status_code == 403
                assert (
                    client.post(commit, headers=headers, json={"csv": source, "sha256": "0" * 64}).status_code
                    == 403
                )
                assert count_rows() == (2, 1, 0)
                continue
            created = client.post(
                "/api/customers", headers=headers, json={"name": "Manual customer", "customer_code": "MAN42"}
            )
            assert created.status_code == 201, created.text
            assert (
                client.post(
                    "/api/customers", headers=headers, json={"name": "Duplicate", "customer_code": "MAN42"}
                ).status_code
                == 409
            )
            assert count_rows() == (3, 1, 0)
            response = client.post(directory, headers=headers, json={"csv": source})
            assert response.status_code == 200, response.text
            plan = response.json()
            assert len(plan["customer_proposals"]) == len(plan["site_proposals"]) == 1
            assert count_rows() == (3, 1, 0)
            base = {"csv": source, "sha256": plan["sha256"]}
            assert client.post(commit, json=base).status_code == 403
            partial = client.post(commit, json=base, headers=headers)
            assert partial.status_code == 200, partial.text
            assert partial.json() == {"imported_count": 1, "customers_created": 0, "sites_created": 0}
            assert count_rows() == (3, 1, 1)
            assert client.post(commit, headers=headers, json=base).status_code == 409
            plan = client.post(directory, headers=headers, json={"csv": source}).json()
            base.update(sha256=plan["sha256"])
            approved = dict(
                base,
                approved_customers=[plan["customer_proposals"][0]["key"]],
                approved_sites=[plan["site_proposals"][0]["key"]],
            )
            assert (
                client.post(commit, headers=headers, json=dict(approved, approved_sites=[])).status_code
                == 422
            )
            assert (
                client.post(commit, headers=headers, json=dict(approved, approved_customers=[])).status_code
                == 422
            )
            assert count_rows() == (3, 1, 1)
            done = client.post(commit, headers=headers, json=approved)
            assert done.status_code == 200, done.text
            assert done.json() == {"imported_count": 1, "customers_created": 1, "sites_created": 1}
            assert count_rows() == (4, 2, 2)
            assert client.get("/api/system/accounts").status_code == 403
            assert (
                client.patch(
                    f"/api/customers/{created.json()['id']}/lifecycle",
                    params={"workspace_id": created.json()["id"]},
                    headers=headers,
                    json={
                        "action": "delete",
                        "expected_name": "Manual customer",
                        "expected_retired_at": None,
                    },
                ).status_code
                == 403
            )
    with owner.begin() as conn:
        records = conn.execute(
            select(Asset.hostname, Tenant.customer_code)
            .join(Tenant, Tenant.id == Asset.tenant_id)
            .order_by(Asset.hostname)
        ).all()
        assert records == [("allowed.example.test", "REMOTE"), ("new.example.test", "CSV42")]
        assert (
            conn.scalar(select(func.count()).select_from(Tenant).where(Tenant.pilot_imported_by.is_not(None)))
            == 0
        )
        assert (
            conn.scalar(
                text(
                    "SELECT count(*) FROM audit_events WHERE actor_id = :tech AND action = 'CUSTOMER_CREATED'"
                ),
                {"tech": tech},
            )
            == 2
        )
