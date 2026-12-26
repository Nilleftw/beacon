"""Private, disposable PostgreSQL only. No pilot credentials are accessed."""

import os
from datetime import datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, update
from test_tenant_isolation import csv_rows
from test_tenant_isolation import tenant_context as directory_fixture

from beacon.api import ApiSettings, ProductionApiSettings, create_app
from beacon.db import Asset, ManagedLocalAccount, MspGrant, Tenant
from beacon.inventory import create_site
from beacon.local_auth import LocalAuthSettings, LocalObserver, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME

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
    origin = "https://beacon.example"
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
    app_url = os.environ["BEACON_APP_DATABASE_URL"]
    config = ProductionApiSettings("production", app_url, auth, True)
    source = (
        "customer_code,site_name,hostname,vendor,product,version\n"
        "LAB,LAB1 - Synthetic lab,dir.example.test,fortinet,fortios,7.4.13\n"
    )
    scoped = csv_rows(site, "fw42.example.test")
    monkeypatch.delenv("BEACON_PILOT_IMPORT_PRINCIPAL_ID", raising=False)
    for username, expected_single, expected_dir, pilot in [
        ("synthetic-42-operator", True, True, None),
        ("synthetic-42-tech", True, True, None),
        ("synthetic-42-tech", True, True, tech),
        ("synthetic-42-observer", False, False, observer.id),
        ("synthetic-42-viewer", False, False, managed_viewer),
    ]:
        if pilot is None:
            monkeypatch.delenv("BEACON_PILOT_IMPORT_PRINCIPAL_ID", raising=False)
        else:
            monkeypatch.setenv("BEACON_PILOT_IMPORT_PRINCIPAL_ID", str(pilot))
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
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"], own, operator.id)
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

    from beacon.db import ManagedLocalRole, Site

    owner, app, own, other, operator, _ = tenant_context
    tech, custom = uuid4(), uuid4()
    origin = "https://beacon.example"
    pw = "synthetic-42-directory-test-x1y2z3"
    hashed = hash_password(pw)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
    create_site(app, operator, other, "Existing remote site", site_code="REMOTE")
    app_url = os.environ["BEACON_APP_DATABASE_URL"]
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
    monkeypatch.delenv("BEACON_PILOT_IMPORT_PRINCIPAL_ID", raising=False)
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


def test_portable_inventory_csv_preserves_refs_and_raw_device_fields(tenant_context):
    from sqlalchemy import func

    from beacon.db import Site

    owner, app, own, other, operator, (_, viewer) = tenant_context
    source_id = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
    csv = (
        "customer_code,customer_cmdb_id,source_customer_id,customer_name,site_name,hostname,"
        "vendor,product,version,platform,edition,model,external_id,site_code,observed_at\n"
        f',,{source_id},"Synthetic Å, Lab","CODE - literal site",lab-fw1.example.test,'
        "fortinet,fortios,v7.4.13-build2933,,,FG-60F,FW01,LAB01,2025-01-02T03:04:05+00:00\n"
        f',,{source_id},"Synthetic Å, Lab",Other site,lab-fw2.example.test,'
        "fortinet,fortios,UNKNOWN,,,,FW02,LAB02,\n"
        'LAB3,CMDB3,,"Another synthetic customer",Lab three,lab-fw3.example.test,'
        "cisco,asa,9.16(4)84,,,ASA 5506-X,FW03,LAB03,\n"
    )
    config = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"], own, operator.id)
    with TestClient(create_app(config)) as client:
        invalid = client.post(single, content='"Device","Customer","Site ID"\nfoo,Lab,S1\n')
        assert invalid.status_code == 422 and invalid.json()["detail"]["code"] == "INVALID_CSV"
        response = client.post(directory, json={"csv": csv})
        assert response.status_code == 200, response.text
        result = response.json()
        assert [row["issue"] for row in result["rows"]] == [None] * 3
        assert len(result["customer_proposals"]) == 2
        assert len(result["site_proposals"]) == 3
        with owner.begin() as conn:
            assert conn.scalar(select(func.count()).select_from(Asset)) == 0
        committed = client.post(commit, json={
            "csv": csv, "sha256": result["sha256"],
            "approved_customers": [row["key"] for row in result["customer_proposals"]],
            "approved_sites": [row["key"] for row in result["site_proposals"]],
        })
        assert committed.status_code == 200, committed.text
        assert committed.json() == {"imported_count": 3, "customers_created": 2, "sites_created": 3}
        with owner.begin() as conn:
            stored = conn.execute(select(
                Asset.hostname, Tenant.id, Tenant.name, Tenant.customer_code, Tenant.cmdb_id,
                Site.name.label("site"), Site.site_code, Asset.vendor, Asset.product,
                Asset.version, Asset.model, Asset.external_id, Asset.last_verified_at,
            ).join(Tenant, Asset.tenant_id == Tenant.id).join(
                Site, Asset.site_id == Site.id,
            ).order_by(Asset.hostname)).mappings().all()
        first, second, third = stored
        assert first["id"] == second["id"] != source_id
        assert first["name"] == second["name"] == "Synthetic Å, Lab"
        assert first["customer_code"] is None and first["cmdb_id"] is None
        assert first["site"] == "CODE - literal site" and first["site_code"] == "LAB01"
        fields = ("vendor", "product", "version", "model", "external_id")
        assert tuple(first[field] for field in fields) == (
            "fortinet", "fortios", "v7.4.13-build2933", "FG-60F", "FW01",
        )
        assert first["last_verified_at"] == datetime.fromisoformat("2025-01-02T03:04:05+00:00")
        assert second["version"] == "UNKNOWN" and second["model"] is None
        assert (third["customer_code"], third["cmdb_id"], third["version"]) == ("LAB3", "CMDB3", "9.16(4)84")
        # Foreign source IDs with a same-name customer need explicit mapping, not duplicate creation.
        repeat = client.post(directory, json={"csv": csv}).json()
        assert repeat["customer_proposals"] == []
        assert repeat["rows"][0]["issue"] == "CUSTOMER_REFERENCE_NEEDS_REVIEW"
        key = repeat["rows"][0]["destination_reference"]
        mapped = client.post(directory, json={"csv": csv, "customer_links": {key: str(first["id"])}}).json()
        assert [row["issue"] for row in mapped["rows"]] == ["DEVICE_ALREADY_EXISTS"] * 3
        malformed = csv.replace(str(source_id), "not-a-uuid")
        rejected = client.post(directory, json={"csv": malformed}).json()
        assert rejected["rows"][0]["issue"] == "INVALID_SOURCE_CUSTOMER_ID"
        invalid_time = csv.replace("2025-01-02T03:04:05+00:00", "2025-01-02T03:04:05")
        # New destination: timestamp validation must not mark ambiguous local time verified.
        invalid_time = invalid_time.replace(str(source_id), str(uuid4()))
        invalid_time = invalid_time.replace("Synthetic Å, Lab", "New lab")
        rejected_time = client.post(directory, json={"csv": invalid_time}).json()
        assert rejected_time["rows"][0]["issue"] == "INVALID_OBSERVATION_TIME"
    denied = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"], own, viewer.id)
    with TestClient(create_app(denied)) as client:
        assert client.post(directory, json={"csv": csv}).status_code == 403
