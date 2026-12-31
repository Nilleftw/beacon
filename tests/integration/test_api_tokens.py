"""Real production entry point, synthetic local accounts and PostgreSQL grants."""

import hashlib
import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, text, update
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.api import ProductionApiSettings
from beacon.db import AuditEvent, ManagedLocalAccount, ManagedLocalRole, MspGrant
from beacon.inventory import AssetInput, create_asset, create_site
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration


def test_token_lifecycle_through_production(tenant_context, monkeypatch):  # noqa: F811
    owner, db_app, tenant, other_tenant, operator, _ = tenant_context
    password = "synthetic-token-account-password"
    origin = "https://tokens.example.test"
    local = LocalAuthSettings(
        origin,
        "synthetic-token-session-key-at-least-32",
        "operator",
        hash_password(password),
        operator.id,
        tenant,
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], local, True)
    member, observer, editor_role = uuid4(), uuid4(), str(uuid4())
    name, other_name = f"api-{member.hex[:8]}", f"api-{observer.hex[:8]}"
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(
            insert(ManagedLocalRole).values(
                id=editor_role,
                name=f"Synthetic API editor {member.hex[:8]}",
                permissions=["devices_read", "devices_write"],
            )
        )
        conn.execute(
            insert(ManagedLocalAccount),
            [
                {
                    "principal_id": member,
                    "username": name,
                    "password_hash": local.password_hash,
                    "roles": ["viewer"],
                    "api_access": False,
                },
                {
                    "principal_id": observer,
                    "username": other_name,
                    "password_hash": local.password_hash,
                    "roles": ["viewer"],
                    "api_access": True,
                },
            ],
        )
        conn.execute(text("UPDATE api_token_intake SET rate_count=0"))
    first_site = create_site(db_app, operator, tenant, "Synthetic Site A")
    second_site = create_site(db_app, operator, other_tenant, "Synthetic Site B")
    first = create_asset(
        db_app,
        operator,
        tenant,
        AssetInput(
            first_site,
            "synthetic-a.example.test",
            "fortinet",
            "fortios",
            "7.4.9",
            external_id="abc",
        ),
    )
    second = create_asset(
        db_app,
        operator,
        other_tenant,
        AssetInput(
            second_site,
            "synthetic-b.example.test",
            "fortinet",
            "fortios",
            "7.4.9",
        ),
    )

    def client():
        return TestClient(create_production_app(settings), base_url=origin)

    def login(browser, username):
        response = browser.post(
            "/auth/local/login", headers={"Origin": origin}, json={"username": username, "password": password}
        )
        assert response.status_code == 204, response.text

    def csrf(browser):
        return {"Origin": origin, "X-CSRF-Token": browser.cookies[CSRF_COOKIE_NAME]}

    path = "/api/account/api-tokens"
    gate = f"/api/system/accounts/{member}/api-access"
    roles = f"/api/system/accounts/{member}/roles"
    admin_path = f"/api/system/accounts/{member}/api-tokens"

    def issue(user, scopes, token_name="CMDB read"):
        resp = user.post(path, headers=csrf(user), json={"name": token_name, "scopes": scopes, "days": 30})
        assert resp.status_code == 201, resp.text
        assert resp.headers["Cache-Control"] == "no-store"
        obj = resp.json()
        assert obj["token"].startswith("bcn_") and len(obj["token"]) == 80
        return obj["token"], obj["item"]["id"]

    def bearer(token):
        return {"Authorization": f"Bearer {token}"}

    with client() as admin, client() as user, client() as other, client() as bot:
        login(admin, local.username)
        login(user, name)
        login(other, other_name)
        assert user.get("/auth/session").json()["api_tokens_available"]
        assert not admin.get("/auth/session").json().get("api_tokens_available")
        assert admin.get(path).status_code == 403
        assert user.get("/api/assets").status_code == 200
        assert not user.get(path).json()["enabled"]
        assert (
            user.post(
                path,
                headers=csrf(user),
                json={
                    "name": "Denied",
                    "scopes": ["devices_read"],
                },
            ).status_code
            == 403
        )
        assert user.put(gate, headers=csrf(user), json={"enabled": True}).status_code == 403
        assert admin.put(gate, headers=csrf(admin), json={"enabled": True}).status_code == 204
        assert user.post(path, json={"name": "CSRF denied", "scopes": ["devices_read"]}).status_code == 403
        assert (
            user.post(
                path, headers=csrf(user), json={"name": "No write", "scopes": ["devices_write"]}
            ).status_code
            == 403
        )
        token, token_id = issue(user, ["devices_read", "customers_read"])
        headers = bearer(token)
        assert token not in user.get(path).text and token not in admin.get(admin_path).text
        assert "digest" not in user.get(path).json()["items"][0]
        assert other.get(admin_path).status_code == 403
        assert other.delete(path + "/" + token_id, headers=csrf(other)).status_code == 204
        assert bot.get("/api/assets", headers=headers).status_code == 200
        assert bot.get("/api/msp/workspaces", headers=headers).status_code == 200
        assert bot.get("/api/assets/" + str(first), headers=headers).status_code == 200
        assert bot.get("/api/assets/" + str(second), headers=headers).status_code == 404
        assert (
            bot.get(
                "/api/assets/" + str(second), headers=headers, params={"workspace_id": str(other_tenant)}
            ).status_code
            == 200
        )
        assert (
            bot.get(
                "/api/assets",
                headers={**headers, "X-Beacon-Tenant": str(other_tenant)},
                params={"workspace_id": str(tenant)},
            ).status_code
            == 403
        )
        assert (
            bot.get("/api/assets", headers=headers, params={"workspace_id": str(uuid4())}).status_code == 403
        )
        assert user.get("/api/assets", headers=headers).status_code == 403  # no mixed credentials
        assert (
            bot.get(
                "/api/assets", headers=bearer(token[:-1] + ("A" if token[-1] != "A" else "B"))
            ).status_code
            == 401
        )
        assert bot.get("/api/assets", headers=bearer("invalid-token")).status_code == 401
        assert bot.get("/api/assets", params={"token": token}).status_code == 403
        assert bot.get("/api/advisories", headers=headers).status_code == 403
        payload = {
            "site_id": str(first_site),
            "hostname": "cmdb-created.example.test",
            "vendor": "fortinet",
            "product": "fortios",
            "version": "7.4.9",
            "external_id": "cmdb-123",
        }
        assert bot.post("/api/assets", headers=headers, json=payload).status_code == 403
        for denied in (
            "/auth/session",
            "/api/account/api-tokens",
            "/api/system/accounts",
            "/api/settings/security",
            "/api/audit",
            "/api/findings/export.csv",
        ):
            assert bot.get(denied, headers=headers).status_code == 403
        assert (
            bot.post(
                path, headers=headers, json={"name": "Escalation", "scopes": ["devices_read"]}
            ).status_code
            == 403
        )
        assert admin.put(roles, headers=csrf(admin), json={"roles": [editor_role]}).status_code == 204
        writer, writer_id = issue(user, ["devices_write", "devices_read"], "CMDB writer")
        write_headers = bearer(writer)
        result = bot.post("/api/assets", headers=write_headers, json=payload)
        assert result.status_code == 201, result.text
        new_id = result.json()["id"]
        assert bot.get(f"/api/assets/{new_id}", headers=write_headers).status_code == 200
        version_path = f"/api/assets/{new_id}/version"
        edit = bot.patch(
            version_path, headers=write_headers, json={"expected_version": "7.4.9", "new_version": "7.4.10"}
        )
        assert edit.status_code == 200, edit.text
        assert (
            bot.patch(
                version_path,
                headers=write_headers,
                json={"expected_version": "7.4.9", "new_version": "7.4.11"},
            ).status_code
            == 409
        )
        identity_path = f"/api/assets/{new_id}/identity"
        edit = bot.patch(
            identity_path,
            headers=write_headers,
            json={
                "expected_hostname": payload["hostname"],
                "expected_site_id": str(first_site),
                "hostname": "cmdb-renamed.example.test",
                "site_id": str(first_site),
            },
        )
        assert edit.status_code == 204, edit.text
        result = bot.get(f"/api/assets/{new_id}", headers=write_headers).json()
        assert result["hostname"] == "cmdb-renamed.example.test" and result["version"] == "7.4.10"
        # Revocation between API preflight and the real data transaction must
        # fail at authorize() inside the existing inventory mutation.
        from beacon import api as data_api
        from beacon.db import Asset

        original_create = data_api.create_asset
        race_token, race_id = issue(user, ["devices_write"], "Test in-flight revoke")

        def revoke_before_mutation(*args, **kwargs):
            with owner.begin() as conn:
                conn.execute(
                    text("UPDATE api_tokens SET revoked_at=clock_timestamp() WHERE id=:id"), {"id": race_id}
                )
            return original_create(*args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(data_api, "create_asset", revoke_before_mutation)
            request = bot.post(
                "/api/assets",
                headers=bearer(race_token),
                json={
                    **payload,
                    "hostname": "denied-race.example.test",
                    "external_id": "denied-race",
                },
            )
            assert request.status_code == 403
        with owner.connect() as conn:
            assert conn.scalar(select(Asset.id).where(Asset.external_id == "denied-race")) is None
        assert bot.post("/api/assets", headers=write_headers, json=payload).status_code == 409
        assert (
            bot.post(
                "/api/assets",
                headers=write_headers,
                json={**payload, "site_id": str(second_site), "external_id": "wrong-site"},
            ).status_code
            == 409
        )
        assert (
            bot.patch(
                f"/api/assets/{new_id}/retirement", headers=write_headers, json={"action": "retire"}
            ).status_code
            == 403
        )
        assert bot.post(f"/api/assets/{new_id}/permanent-removal", headers=write_headers).status_code == 403
        assert bot.get("/api/msp/workspaces", headers=write_headers).status_code == 403
        assert bot.get("/api/assets", headers=headers).status_code == 200
        assert bot.get("/api/msp/workspaces", headers=headers).status_code == 403
        assert admin.put(roles, headers=csrf(admin), json={"roles": ["viewer"]}).status_code == 204
        assert bot.post("/api/assets", headers=write_headers, json=payload).status_code == 403
        assert bot.get("/api/assets", headers=write_headers).status_code == 200

        with owner.begin() as conn:
            digest, last_used = conn.execute(
                text("SELECT digest,last_used_at FROM api_tokens WHERE id=:id"), {"id": token_id}
            ).one()
            assert digest == hashlib.sha256(token.encode()).hexdigest() and last_used is not None
            # Deterministic rate check at the boundary, not a flood of requests.
            conn.execute(
                text("""
                UPDATE api_tokens SET rate_minute=date_trunc('minute',clock_timestamp()),rate_count=120
                WHERE id=:id
            """),
                {"id": token_id},
            )
        limited = bot.get("/api/assets", headers=headers)
        assert limited.status_code == 429 and limited.headers["Retry-After"] == "60"
        with owner.begin() as conn:
            conn.execute(text("UPDATE api_tokens SET rate_count=0 WHERE id=:id"), {"id": token_id})
            conn.execute(
                text("""
                UPDATE api_token_intake SET rate_minute=date_trunc('minute',clock_timestamp()),rate_count=1200
            """)
            )
        assert bot.get("/api/assets", headers=headers).status_code == 429
        with owner.begin() as conn:
            conn.execute(text("UPDATE api_token_intake SET rate_count=0"))
        assert admin.delete(f"{admin_path}/{writer_id}", headers=csrf(admin)).status_code == 204
        assert bot.get("/api/assets", headers=write_headers).status_code == 401
        assert admin.put(gate, headers=csrf(admin), json={"enabled": False}).status_code == 204
        assert bot.get("/api/assets", headers=headers).status_code == 401
        assert admin.put(gate, headers=csrf(admin), json={"enabled": True}).status_code == 204
        assert bot.get("/api/assets", headers=headers).status_code == 401
        assert user.get("/api/assets").status_code == 200  # browser role unchanged
        new_token, new_id = issue(user, ["devices_read"], "Replace")
        with owner.begin() as conn:
            now = datetime.now(UTC)
            conn.execute(
                text("UPDATE api_tokens SET created_at=:then,expires_at=:now WHERE id=:id"),
                {"then": now - timedelta(days=31), "now": now - timedelta(seconds=1), "id": new_id},
            )
        assert bot.get("/api/assets", headers=bearer(new_token)).status_code == 401
        # A managed Operator's token is still a narrow resource credential.
        assert admin.put(roles, headers=csrf(admin), json={"roles": ["operator"]}).status_code == 204
        elevated, _ = issue(user, ["devices_read", "devices_write"], "Managed operator token")
        assert bot.get("/api/system/accounts", headers=bearer(elevated)).status_code == 403
        assert bot.put(gate, headers=bearer(elevated), json={"enabled": True}).status_code == 403
        assert admin.put(roles, headers=csrf(admin), json={"roles": ["viewer"]}).status_code == 204
        account_path = f"/api/system/accounts/{member}"
        assert admin.post(account_path + "/block", headers=csrf(admin)).status_code == 204
        assert bot.get("/api/assets", headers=bearer(elevated)).status_code == 401
        assert admin.get(admin_path).json()["account_name"] == name
        assert admin.post(account_path + "/unblock", headers=csrf(admin)).status_code == 204
        assert bot.get("/api/assets", headers=bearer(elevated)).status_code == 401
        login(user, name)
        final_token, final_id = issue(user, ["devices_read"], "Password rotation")
        with owner.begin() as conn:
            conn.execute(
                update(ManagedLocalAccount)
                .where(
                    ManagedLocalAccount.principal_id == member,
                )
                .values(password_hash=hash_password("new-synthetic-account-password"))
            )
            assert conn.scalar(text("SELECT revoked_at FROM api_tokens WHERE id=:id"), {"id": final_id})
            events = list(
                conn.execute(
                    select(AuditEvent.action, AuditEvent.actor_id, AuditEvent.object_id).where(
                        AuditEvent.action.in_(
                            ("API_TOKEN_CREATED", "API_TOKEN_REVOKED", "API_TOKEN_WRITE_REQUESTED")
                        ),
                    )
                )
            )
            assert any(row.action == "API_TOKEN_CREATED" and row.actor_id == member for row in events)
            assert any(row.action == "API_TOKEN_REVOKED" and row.actor_id == operator.id for row in events)
            assert any(row.action == "API_TOKEN_WRITE_REQUESTED" and row.actor_id == member for row in events)
        assert bot.get("/api/assets", headers=bearer(final_token)).status_code == 401
