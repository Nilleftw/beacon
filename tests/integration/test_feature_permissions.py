"""Explicit feature grants do not elevate a managed local user to Operator."""

import os
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select
from sqlalchemy.engine import make_url
from test_tenant_isolation import CSAF_RAW, CSAF_URL, tenant_context  # noqa: F401

from beacon.api import ProductionApiSettings
from beacon.db import AuditEvent, ManagedLocalAccount, MspGrant
from beacon.findings import evaluate_asset
from beacon.importer import import_csaf
from beacon.inventory import AssetInput, create_asset, create_site
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration


def test_feature_permission_matrix_and_revocation(tenant_context, monkeypatch, tmp_path):  # noqa: F811
    owner, db_app, tenant, other_tenant, operator, _ = tenant_context
    password = "synthetic-only-feature-password"
    origin = "https://feature-roles.example.test"
    local = LocalAuthSettings(
        origin,
        "synthetic-feature-session-key-long-enough",
        "operator",
        hash_password(password),
        operator.id,
        tenant,
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], local, True)
    member = uuid4()
    name = "role-" + member.hex[:8]
    app_role = db_app.dialect.identifier_preparer.quote(
        make_url(os.environ["BEACON_APP_DATABASE_URL"]).username
    )
    with owner.begin() as connection:
        connection.exec_driver_sql(
            f"GRANT INSERT (id, name, customer_code, cmdb_id) ON tenants TO {app_role}"
        )
        connection.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        connection.execute(
            insert(ManagedLocalAccount).values(
                principal_id=member, username=name, password_hash=local.password_hash, roles=["viewer"]
            )
        )
    site = create_site(db_app, operator, other_tenant, "Synthetic cross-customer site")

    def client():
        return TestClient(create_production_app(settings), base_url=origin)

    def login(browser, username):
        assert (
            browser.post(
                "/auth/local/login",
                headers={"Origin": origin},
                json={"username": username, "password": password},
            ).status_code
            == 204
        )

    def csrf(browser):
        return {"Origin": origin, "X-CSRF-Token": browser.cookies[CSRF_COOKIE_NAME]}

    role_path = f"/api/system/accounts/{member}/roles"
    with client() as admin, client() as user, client() as anonymous:
        login(admin, local.username)
        login(user, name)

        def role(label, values):
            response = admin.post(
                "/api/system/roles",
                headers=csrf(admin),
                json={"name": label + " " + member.hex[:8], "permissions": values},
            )
            assert response.status_code == 201, response.text
            return response.json()["id"]

        def assign(*roles):
            response = admin.put(role_path, headers=csrf(admin), json={"roles": roles})
            assert response.status_code == 204, response.text

        reader = role("Advisories reader", ["advisories_read"])
        editor = role("Inventory editor", ["devices_write"])
        directory = role("Customer editor", ["customers_write"])
        settings_reader = role("Settings and audit reader", ["settings_read", "audit_read"])
        model_writer = role("Model writer", ["models_write"])
        remediation = role("Remediation editor", ["advisories_write"])
        reports = role("Report reader", ["reports_export"])
        from beacon import build_info

        manifest = tmp_path / "pyproject.toml"
        revision = tmp_path / "_build_revision"
        manifest.write_text('[project]\nname = "beacon"\nversion = "9.8.7"\n')
        revision.write_text("a" * 40 + "\n")
        monkeypatch.setattr(build_info, "PROJECT_MANIFEST", manifest)
        monkeypatch.setattr(build_info, "BUILD_REVISION", revision)
        expected_about = {
            "running_version": "9.8.7",
            "running_build_revision": "a" * 40,
            "interactive_demo": False,
        }
        assert anonymous.get("/api/about").status_code == 403
        assert admin.get("/api/about").json() == expected_about
        assert user.get("/api/about").json() == expected_about
        assign(reader)
        assert user.get("/api/about").json() == expected_about
        assert user.get("/api/about").headers["Cache-Control"] == "no-store"
        session = user.get("/auth/session").json()
        assert session["authenticated"] and session["restricted_features"]
        assert session["feature_permissions"] == ["advisories_read"]
        assert user.get("/api/advisories").status_code == 200
        assert user.get("/api/assets").status_code == 403
        assert user.get("/api/msp/overview").status_code == 403
        assert (
            user.get(
                "/api/msp/overview", params={"directory": "true", "include_finding_impact": "false"}
            ).status_code
            == 200
        )
        assert user.get("/api/settings/smtp").status_code == 403
        assert user.get("/api/advisories", params={"area": "servers"}).status_code == 200
        assert user.get("/api/assets", params={"area": "servers"}).status_code == 403
        assert user.get("/api/sources/msrc").status_code == 403
        assert user.get("/api/sources/sync-history").status_code == 403
        assert user.get("/api/settings/maintenance").status_code == 403
        assert user.get("/api/system/accounts").status_code == 403
        assert user.get("/api/findings/export.csv").status_code == 403
        assert user.put(role_path, headers=csrf(user), json={"roles": ["operator"]}).status_code == 403
        api_path = f"/api/system/accounts/{member}/api-access"
        assert user.put(api_path, headers=csrf(user), json={"enabled": True}).status_code == 403
        assert admin.put(api_path, headers=csrf(admin), json={"enabled": True}).status_code == 204
        assert user.get("/api/assets").status_code == 403
        assert (
            anonymous.get(
                "/api/advisories", headers={"Authorization": "Bearer synthetic-invalid"}
            ).status_code
            == 401
        )
        assign(editor)
        assert set(user.get("/auth/session").json()["feature_permissions"]) == {
            "devices_read",
            "devices_write",
        }
        assert user.get("/api/advisories").status_code == 403
        assert user.get("/api/assets").status_code == 200
        scope = {"workspace_id": str(other_tenant)}
        body = {
            "site_id": str(site),
            "hostname": "role-test.example",
            "vendor": "fortinet",
            "product": "fortios",
            "version": "7.4.10",
        }
        assert user.post("/api/assets", params=scope, json=body).status_code == 403
        created = user.post("/api/assets", params=scope, headers=csrf(user), json=body)
        assert created.status_code == 201, created.text
        asset = "/api/assets/" + created.json()["id"]
        network_id = created.json()["id"]
        windows = user.post(
            "/api/assets",
            params={**scope, "area": "servers"},
            headers=csrf(user),
            json={
                **body,
                "hostname": "role-server.example",
                "vendor": "microsoft",
                "product": "11923",
                "version": "20348.3207",
                "platform": "x64 LTSC",
                "edition": "Standard",
            },
        )
        assert windows.status_code == 201, windows.text
        server_id = windows.json()["id"]
        server_scope = {**scope, "area": "servers"}
        network_ids = {row["id"] for row in user.get("/api/assets", params=scope).json()["items"]}
        server_ids = {row["id"] for row in user.get("/api/assets", params=server_scope).json()["items"]}
        assert network_id in network_ids and server_id not in network_ids
        assert server_id in server_ids and network_id not in server_ids
        assert user.get("/api/advisories", params=server_scope).status_code == 403
        assert user.get("/api/sources/msrc", params=server_scope).status_code == 403
        assert (
            user.patch(
                f"/api/assets/{server_id}/version",
                params=server_scope,
                headers=csrf(user),
                json={"expected_version": "20348.3207", "new_version": "20348.3328"},
            ).status_code
            == 200
        )
        assert (
            user.patch(
                asset + "/version",
                params=scope,
                headers=csrf(user),
                json={"expected_version": "7.4.10", "new_version": "7.4.11"},
            ).status_code
            == 200
        )
        assert (
            user.patch(
                asset + "/retirement", params=scope, headers=csrf(user), json={"action": "retire"}
            ).status_code
            == 403
        )
        assert (
            user.post("/api/sites", params=scope, headers=csrf(user), json={"name": "Denied"}).status_code
            == 403
        )
        assert user.get("/api/settings/teams").status_code == 403
        assert user.get("/api/system/accounts").status_code == 403
        workspace = user.get("/api/msp/workspaces").json()["items"][0]
        assert (
            workspace["can_write_devices"]
            and not workspace["can_record"]
            and not workspace["can_decommission_devices"]
        )
        assert user.get("/api/assets/import/capabilities").json() == {
            "single_customer": True,
            "directory": False,
        }
        assign(directory)
        assert (
            user.get(
                "/api/msp/overview", params={"directory": "true", "include_finding_impact": "false"}
            ).status_code
            == 200
        )
        assert user.get("/api/customers/capabilities").json()["can_create"]
        assert (
            user.post(
                "/api/customers", headers=csrf(user), json={"name": "Synthetic role-created customer"}
            ).status_code
            == 201
        )
        assert (
            user.post(
                "/api/sites", params=scope, headers=csrf(user), json={"name": "Synthetic delegated site"}
            ).status_code
            == 201
        )
        assert user.post("/api/assets", params=scope, headers=csrf(user), json=body).status_code == 403
        assign(settings_reader)
        assert user.get("/api/settings/smtp").status_code == 200
        assert user.get("/api/sources/sync-history?limit=1").status_code == 200
        assert user.get("/api/sources/sync-history?vendor=invalid").status_code == 422
        assert user.get("/api/settings/vulnerability-notifications").status_code == 403
        assert user.put("/api/settings/vulnerability-notifications", headers=csrf(user), json={
            "enabled": False, "critical": True, "kev": True, "recipient": None,
        }).status_code == 403
        assert user.get("/api/audit").status_code == 200
        assert user.get("/api/assets").status_code == 403
        assert user.get("/api/msp/workspaces").status_code == 403
        assert user.get("/api/system/accounts").status_code == 403
        assert user.put("/api/kev/sync/disabled", headers=csrf(user)).status_code == 403
        status = user.get("/api/sources/msrc")
        assert status.status_code == 200 and not status.json()["can_manage"]
        assert (
            user.post("/api/sources/msrc", params={"month": "2025-03"}, headers=csrf(user)).status_code == 403
        )
        assert user.put("/api/sources/msrc/automatic/enabled", headers=csrf(user)).status_code == 403
        assert admin.put("/api/sources/msrc/automatic/enabled").status_code == 403
        assert admin.put("/api/sources/msrc/automatic/enabled", headers=csrf(admin)).status_code == 200
        assert user.get("/api/sources/msrc").json()["automatic_enabled"]
        assert admin.put("/api/sources/msrc/automatic/disabled", headers=csrf(admin)).status_code == 200
        assert user.get("/api/assets", params=server_scope).status_code == 403
        assert (
            user.patch(
                f"/api/assets/{server_id}/version",
                params=server_scope,
                headers=csrf(user),
                json={"expected_version": "20348.3328", "new_version": "20348.3333"},
            ).status_code
            == 403
        )
        assign(model_writer)
        assert user.get("/api/model-catalogue").status_code == 200
        model = user.post(
            "/api/device-models",
            headers=csrf(user),
            json={
                "vendor": "fortinet",
                "family": "fortios",
                "name": "Synthetic delegated model " + member.hex[:8],
            },
        )
        assert model.status_code == 200, model.text
        assert (
            user.request(
                "DELETE",
                "/api/model-catalogue/" + model.json()["id"],
                headers=csrf(user),
                json={"expected_name": model.json()["name"], "expected_devices": 0, "replacement_id": None},
            ).status_code
            == 403
        )
        finding_asset = create_asset(
            db_app,
            operator,
            other_tenant,
            AssetInput(site, "synthetic-assignment.example", "fortinet", "fortimanager", "7.4.9"),
        )
        import_csaf(owner, CSAF_RAW, CSAF_URL)
        evaluate_asset(db_app, operator, other_tenant, finding_asset, "fortinet", "FG-IR-26-247")
        finding_path = f"/api/findings/{finding_asset}/fortinet/FG-IR-26-247"
        assign("technician")
        assert user.get("/api/assets", params=server_scope).status_code == 200
        assert user.get("/api/assets", params=scope).status_code == 200
        assert user.put("/api/sources/msrc/automatic/enabled", headers=csrf(user)).status_code == 403
        assign(remediation)
        initial = user.get(finding_path + "/assignment", params=scope)
        assert initial.status_code == 200, initial.text
        assert initial.json()["can_assign"] and str(member) in {
            item["id"] for item in initial.json()["eligible"]
        }
        assigned = user.put(
            finding_path + "/assignment",
            params=scope,
            headers=csrf(user),
            json={"assignee_id": str(member), "expected_assignee_id": None, "expected_revision": 0},
        )
        assert assigned.status_code == 200, assigned.text
        assert assigned.json()["assignee"]["is_me"]
        listing = user.get("/api/findings", params=scope)
        assert listing.status_code == 200, listing.text
        finding = next(f for f in listing.json()["items"] if f["asset_id"] == str(finding_asset))
        workflow = {
            "state": "INVESTIGATING",
            "reason": "Synthetic review",
            "expected_event_id": None,
            "expected_revision_sha256": finding["latest_revision_sha256"],
            "expected_asset_fingerprint": finding["latest_asset_fingerprint"],
        }
        changed = user.post(finding_path + "/workflow", params=scope, headers=csrf(user), json=workflow)
        assert changed.status_code == 200, changed.text
        assert (
            user.patch(
                asset + "/version",
                params=scope,
                headers=csrf(user),
                json={"expected_version": "7.4.11", "new_version": "7.4.12"},
            ).status_code
            == 403
        )
        assign(reports)
        assert user.get("/api/findings/export.csv", params=scope).status_code == 200
        report = user.get(
            "/api/internal-advisory-report", params={"vendor": "fortinet", "advisory_id": "FG-IR-26-247"}
        )
        assert report.status_code == 200, report.text
        assert assigned.json()["assignee"]["label"] in {row["owner"] for row in report.json()["rows"]}
        customer_report = user.get(
            f"/api/customers/{other_tenant}/advisory-response",
            params={"vendor": "fortinet", "advisory_id": "FG-IR-26-247"},
        )
        assert customer_report.status_code == 200 and "rows" not in customer_report.json()
        assert (
            user.post(finding_path + "/workflow", params=scope, headers=csrf(user), json=workflow).status_code
            == 403
        )
        assign(reader)
        assert (
            user.patch(
                asset + "/version",
                params=scope,
                headers=csrf(user),
                json={"expected_version": "7.4.11", "new_version": "7.4.12"},
            ).status_code
            == 403
        )
        assert admin.put(api_path, headers=csrf(admin), json={"enabled": False}).status_code == 204
        assert user.get("/api/advisories").status_code == 200
        with owner.begin() as connection:
            assert (
                connection.scalar(
                    select(ManagedLocalAccount.api_access).where(ManagedLocalAccount.principal_id == member)
                )
                is False
            )
            events = (
                connection.execute(
                    select(AuditEvent.action).where(
                        AuditEvent.tenant_id == tenant, AuditEvent.object_id == member
                    )
                )
                .scalars()
                .all()
            )
        assert events.count("ACCOUNT_API_ACCESS_CHANGED") == 2
