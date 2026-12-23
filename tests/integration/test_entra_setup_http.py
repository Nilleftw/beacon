"""Exercise both login paths and staged Entra setup on disposable PostgreSQL."""

import base64
import os
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from joserfc import jwt
from joserfc.jwk import RSAKey
from sqlalchemy import insert, select
from test_tenant_isolation import tenant_context  # noqa: F401

from fortiwatch.api import ProductionApiSettings
from fortiwatch.db import EntraAssignmentProfile, ManagedLocalAccount, MspGrant, PrincipalGrant
from fortiwatch.entra_assignment_profiles import profile_scope
from fortiwatch.local_auth import LocalAuthSettings, hash_password
from fortiwatch.production import create_production_app
from fortiwatch.sessions import COOKIE_NAME, CSRF_COOKIE_NAME

pytestmark = pytest.mark.integration
ORIGIN = "https://beacon-entra.example.test"
PASSWORD = "synthetic-operator-password"
SECRET = "synthetic-app-secret-never-returned-01"
PATH = "/api/settings/entra"


def test_staged_setup_and_local_fallback(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    owner, _, workspace, other_workspace, operator, (_, manual_viewer) = tenant_context
    member = uuid4()
    local = LocalAuthSettings(ORIGIN, "synthetic-entra-session-key-at-least-32", "operator",
                              hash_password(PASSWORD), operator.id, workspace)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username="local-technician", password_hash=local.password_hash,
            roles=["technician"],
        ))
    tmp_path.chmod(0o700)
    monkeypatch.setenv("FW_ENTRA_SETTINGS_DIR", str(tmp_path))
    settings = ProductionApiSettings("production", os.environ["FORTIWATCH_APP_DATABASE_URL"], local, True)
    tenant_id, client_id = uuid4(), uuid4()
    provider_up = True
    principal_id = uuid4()
    app_roles = []
    current_nonce = ""
    test_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = test_key.public_key().public_numbers()
    private_pem = test_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    )
    signing_key = RSAKey.import_key(private_pem)

    def number(value):
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    def ms_transport(request):
        if not provider_up:
            raise httpx.ConnectError("simulated outage", request=request)
        base = f"https://login.microsoftonline.com/{tenant_id}"
        if request.url.path.endswith("openid-configuration"):
            return httpx.Response(200, json={
                "issuer": base + "/v2.0", "authorization_endpoint": base + "/oauth2/v2.0/authorize",
                "token_endpoint": base + "/oauth2/v2.0/token", "jwks_uri": base + "/discovery/v2.0/keys",
            })
        if request.url.path.endswith("/token"):
            fields = parse_qs(request.content.decode())
            if fields["client_secret"] != [SECRET] or fields["code"] != ["synthetic-code"]:
                return httpx.Response(400, json={"error": "invalid_client"})
            assert len(fields["code_verifier"][0]) >= 43
            assert fields["redirect_uri"] == [ORIGIN + "/auth/callback"]
            now = int(datetime.now(UTC).timestamp())
            token = jwt.encode({"alg": "RS256", "kid": "synthetic"}, {
                "iss": base + "/v2.0", "aud": str(client_id), "tid": str(tenant_id),
                "oid": str(principal_id), "sub": "synthetic-subject", "ver": "2.0",
                "roles": app_roles, "nonce": current_nonce, "iat": now, "nbf": now, "exp": now + 600,
                "preferred_username": "viewer@example.test", "given_name": "Test", "family_name": "Viewer",
            }, signing_key, algorithms=["RS256"])
            return httpx.Response(200, json={"id_token": token})
        return httpx.Response(200, json={"keys": [{
            "kty": "RSA", "kid": "synthetic", "use": "sig", "n": number(public.n), "e": number(public.e),
        }]})

    def browser() -> TestClient:
        app = create_production_app(
            settings, lambda: httpx.Client(transport=httpx.MockTransport(ms_transport)),
        )
        return TestClient(app, base_url=ORIGIN)

    def signin(browser: TestClient, username: str) -> dict[str, str]:
        result = browser.post("/auth/local/login", headers={"Origin": ORIGIN},
                              json={"username": username, "password": PASSWORD})
        assert result.status_code == 204
        return {"Origin": ORIGIN, "X-CSRF-Token": browser.cookies[CSRF_COOKIE_NAME]}

    def callback(browser, url):
        nonlocal current_nonce
        query = parse_qs(urlsplit(url).query)
        assert query["redirect_uri"] == [ORIGIN + "/auth/callback"]
        current_nonce = query["nonce"][0]
        return browser.get("/auth/callback", params={"state": query["state"][0], "code": "synthetic-code"},
                           follow_redirects=False)

    with browser() as admin, browser() as local_member, browser() as external:
        assert external.get("/auth/session").json() == {"authenticated": False, "auth_mode": "local"}
        assert external.get(PATH).status_code == 403
        assert external.get("/auth/login", follow_redirects=False).headers["Location"].startswith("/")
        op_csrf = signin(admin, "operator")
        member_csrf = signin(local_member, "local-technician")
        body = {"tenant_id": str(tenant_id), "client_id": str(client_id),
                "client_secret": SECRET, "expected_revision": None}
        assert local_member.put(PATH, headers=member_csrf, json=body).status_code == 403
        assert admin.put(PATH, json=body).status_code == 403
        initial = admin.put(PATH, headers=op_csrf, json=body)
        assert initial.status_code == 200 and SECRET not in initial.text
        rev = {"revision": initial.json()["draft"]["revision"]}
        assert admin.put(PATH, headers=op_csrf, json=body).status_code == 409
        assert admin.post(PATH + "/enable", headers=op_csrf, json=rev).status_code == 409
        begin = admin.post(PATH + "/test", headers=op_csrf, json=rev)
        assert begin.status_code == 200
        assert callback(external, begin.json()["url"]).headers["Location"].startswith("/?entra-test=failed")
        principal_id = uuid4()
        result = callback(admin, begin.json()["url"])
        assert result.headers["Location"] == "/?entra-test=missing-role#/settings/sso"
        assert not admin.get(PATH).json()["draft"]["tested"]
        app_roles = ["Beacon.Viewer"]
        # No PrincipalGrant or MspGrant has ever been created for this user.
        old_cookie = admin.cookies[COOKIE_NAME]
        begin = admin.post(PATH + "/test", headers=op_csrf, json=rev)
        assert callback(admin, begin.json()["url"]).headers["Location"].startswith("/?entra-test=passed")
        assert admin.cookies[COOKIE_NAME] == old_cookie
        assert admin.get("/auth/session").json()["auth_mode"] == "local"
        assert admin.post(PATH + "/enable", headers=op_csrf, json=rev).json()["active"]
        assert external.get("/auth/session").json()["local_available"]
        begin = external.get("/auth/login", follow_redirects=False)
        assert callback(external, begin.headers["Location"]).headers["Location"] == "/"
        assert external.get("/auth/session").json()["auth_mode"] == "entra"
        assert external.get("/api/context").status_code == 200
        assert external.get(f"/api/context?workspace_id={other_workspace}").status_code == 200
        assert len(external.get("/api/msp/workspaces").json()["items"]) == 2
        assert external.get("/api/context").json()["can_create_site"] is False
        assert not external.get("/auth/session").json().get("can_manage_accounts")
        viewer_headers = {"Origin": ORIGIN, "X-CSRF-Token": external.cookies[CSRF_COOKIE_NAME]}
        assert external.post("/api/sites", headers=viewer_headers, json={"name": "Denied"}).status_code == 403
        for path in (PATH, "/api/system/accounts", "/api/system/roles"):
            assert external.get(path).status_code == 403
        assert external.post("/api/system/accounts", headers=viewer_headers,
                             json={"username": "unauthorized"}).status_code == 403
        login_principal = principal_id
        with owner.connect() as conn:
            assert conn.scalar(select(PrincipalGrant.role).where(
                PrincipalGrant.principal_id == principal_id,
            )) is None
            assert conn.scalar(select(MspGrant.role).where(MspGrant.principal_id == principal_id)) is None
        with browser() as denied:
            principal_id = manual_viewer.id  # A legacy manual grant must not bypass the missing app role.
            app_roles = ["OtherApplication.Operator"]
            attempt = denied.get("/auth/login", follow_redirects=False)
            result = callback(denied, attempt.headers["Location"])
            assert result.headers["Location"] == "/?microsoft=unavailable"
            assert denied.get("/api/context").status_code == 403
        principal_id = login_principal
        app_roles = ["Beacon.Technician"]
        with browser() as tech:
            attempt = tech.get("/auth/login", follow_redirects=False)
            assert callback(tech, attempt.headers["Location"]).headers["Location"] == "/"
            assert tech.get("/api/context").json()["can_create_site"] is True
            tech_headers = {"Origin": ORIGIN, "X-CSRF-Token": tech.cookies[CSRF_COOKIE_NAME]}
            assert tech.post(f"/api/sites?workspace_id={other_workspace}", headers=tech_headers,
                             json={"name": "Synthetic Entra Site"}).status_code == 201
            assert external.get("/api/context").json()["can_create_site"] is False
        app_roles = ["Beacon.Operator"]
        with browser() as entra_operator:
            attempt = entra_operator.get("/auth/login", follow_redirects=False)
            assert callback(entra_operator, attempt.headers["Location"]).headers["Location"] == "/"
            assert all(row["can_manage"] for row in entra_operator.get("/api/msp/workspaces").json()["items"])
            assert entra_operator.get("/api/settings/teams").status_code == 200
            admin_session = entra_operator.get("/auth/session").json()
            assert admin_session["can_manage_accounts"] and admin_session["can_manage_sso"]
            assert not admin_session.get("can_change_password")
            assert entra_operator.get(PATH).status_code == 200
            assert entra_operator.get("/api/system/accounts").status_code == 200
            assert entra_operator.get("/api/system/roles").status_code == 200
            csrf = {"Origin": ORIGIN, "X-CSRF-Token": entra_operator.cookies[CSRF_COOKIE_NAME]}
            assert entra_operator.post("/api/system/accounts",
                                       json={"username": "no-csrf"}).status_code == 403
            created = entra_operator.post("/api/system/accounts", headers=csrf,
                                          json={"username": "entra-created"})
            assert created.status_code == 201
            account = next(x for x in entra_operator.get("/api/system/accounts").json()["items"]
                           if x["username"] == "entra-created")
            assert entra_operator.put(f"/api/system/accounts/{account['id']}/roles", headers=csrf,
                                     json={"roles": ["technician"]}).status_code == 204
            assert entra_operator.post(f"/api/system/accounts/{account['id']}/block",
                                       headers=csrf).status_code == 204
            assert entra_operator.post(f"/api/system/accounts/{account['id']}/unblock",
                                       headers=csrf).status_code == 204
            assert entra_operator.post(f"/api/system/accounts/{account['id']}/remove", headers=csrf,
                                       json={"username": "entra-created"}).status_code == 204
            assert entra_operator.post(f"/api/system/accounts/{operator.id}/block",
                                       headers=csrf).status_code == 409
            assert entra_operator.put(PATH,
                                      json={**body, "expected_revision": rev["revision"]}).status_code == 403
            assert entra_operator.put(PATH, headers=csrf, json={**body,
                                      "expected_revision": rev["revision"]}).status_code == 200
            # Rotate draft only, keep the active registration and current session valid.
            edited_revision = entra_operator.get(PATH).json()["draft"]["revision"]
            test_draft = entra_operator.post(PATH + "/test", headers=csrf, json={"revision": edited_revision})
            result = callback(entra_operator, test_draft.json()["url"])
            assert result.headers["Location"].startswith("/?entra-test=passed")
            assert entra_operator.get(PATH).json()["active_config"]["revision"] == rev["revision"]
            # The verified profile belongs to the pinned directory, not the live session.
            with owner.begin() as conn:
                other_directory = uuid4()
                profile_scope(conn, other_directory)
                conn.execute(insert(EntraAssignmentProfile).values(
                    entra_tenant_id=other_directory, principal_id=principal_id,
                    display_name="Wrong directory", account_handle="wrong@example.test"))
            assert entra_operator.post("/auth/logout", headers=csrf).status_code == 204
            events = admin.get("/api/audit").json()["items"]
            actor_events = [e for e in events if e["actor_id"] == str(principal_id)]
            assert {e["action"] for e in actor_events} >= {
                "LOGIN_SUCCEEDED", "LOGOUT_SUCCEEDED", "ACCOUNT_CREATED",
            }
            assert all(e["actor_label"] == "Test Viewer" for e in actor_events)
            assert any(e["actor_label"] == "operator" for e in events)
        draft_revision = admin.get(PATH).json()["draft"]["revision"]
        app_roles = ["Beacon.Viewer"]
        bad_draft = {**body, "expected_revision": draft_revision,
                     "client_secret": "invalid-new-secret-for-rotation-xyz"}
        saved = admin.put(PATH, headers=op_csrf, json=bad_draft).json()
        begin = admin.post(PATH + "/test", headers=op_csrf, json={"revision": saved["draft"]["revision"]})
        assert callback(admin, begin.json()["url"]).headers["Location"].startswith("/?entra-test=failed")
        assert admin.get(PATH).json()["active_config"]["revision"] == rev["revision"]
        assert external.get("/api/context").status_code == 200
        rotated = admin.put(PATH, headers=op_csrf, json={
            **body, "expected_revision": saved["draft"]["revision"],
        }).json()
        new_rev = {"revision": rotated["draft"]["revision"]}
        begin = admin.post(PATH + "/test", headers=op_csrf, json=new_rev)
        assert callback(admin, begin.json()["url"]).headers["Location"].startswith("/?entra-test=passed")
        assert admin.post(PATH + "/enable", headers=op_csrf, json=new_rev).json()["active"]
        assert not external.get("/auth/session").json()["authenticated"]
        assert external.get("/api/context").status_code == 403
        begin = external.get("/auth/login", follow_redirects=False)
        assert callback(external, begin.headers["Location"]).headers["Location"] == "/"
        assert external.get("/auth/session").json()["auth_mode"] == "entra"
        provider_up = False
        with browser() as fresh:
            assert fresh.get("/auth/login", follow_redirects=False).headers["Location"].startswith("/")
            signin(fresh, "local-technician")
            assert fresh.get("/api/context").status_code == 200
        assert admin.post(PATH + "/disable", headers=op_csrf, json=new_rev).json()["active"] is False
        assert external.get("/api/context").status_code == 403
        events = admin.get("/api/audit").json()["items"]
        assert any(e["actor_id"] == str(principal_id) and e["actor_label"] == "Test Viewer" for e in events)
        assert not external.get("/auth/session").json()["authenticated"]
        assert local_member.get("/api/context").status_code == 200
