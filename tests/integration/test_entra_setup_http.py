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
from sqlalchemy import insert, select, text
from test_personal_advisories import personal_context, publish  # noqa: F401
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.api import ProductionApiSettings
from beacon.db import EntraAssignmentProfile, ManagedLocalAccount, MspGrant, PrincipalGrant
from beacon.entra_assignment_profiles import profile_scope
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import COOKIE_NAME, CSRF_COOKIE_NAME
from tests.test_smtp_delivery import tls_config  # noqa: F401

pytestmark = pytest.mark.integration
ORIGIN = "https://beacon-entra.example.test"
PASSWORD = "synthetic-operator-password"
SECRET = "synthetic-app-secret-never-returned-01"
PATH = "/api/settings/entra"


def check_subscription(context, external, headers, directory, person, monkeypatch, tls_config,  # noqa: F811
                       admin, op_csrf, callback):
    import re
    import ssl
    from email import policy
    from email.parser import BytesParser

    from sqlalchemy import create_engine, event, text

    from beacon import personal_advisories
    from beacon.findings import evaluate_asset
    from beacon.inventory import AssetInput, create_asset, create_site
    from beacon.personal_advisories import (
        deliver_entra_code_one,
        deliver_personal_advisory_one,
        stage_personal_advisories,
    )
    from tests.test_smtp_delivery import _relay, _settings
    from tools.compose_service import ENTRA_SYNC_GRANTS, SMTP_GRANTS

    owner, app, workspace, other, operator, _ = context
    path = "/api/account/advisory-subscription"
    mailbox = path + "/mailbox"
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", ORIGIN)
    permission = f"/api/system/microsoft-accounts/{person}/advisory-mail"

    status = external.get(path).json()
    assert status["reason"] == "ENTRA_SYNC_REQUIRED" and not status["available"] and not status["enabled"]
    assert external.post(mailbox, headers=headers, json={"email": "no@example.test"}).status_code == 422
    assert external.put(path, headers=headers, json={"enabled": True,"vendors": ["cisco"]}).status_code == 422
    rows = admin.get("/api/system/team-memberships").json()["items"]
    assert next(row["advisory_mail"] for row in rows if row["id"] == str(person)) is None
    with owner.connect() as conn:
        row = conn.execute(text("SELECT recipient,revision FROM entra_advisory_accounts WHERE object_id=:id"),
                           {"id": person}).one()
    grant = {"approved": True, "revision": str(row.revision)}
    assert external.put(permission, headers=headers, json=grant).status_code == 403
    assert admin.put(permission, json=grant).status_code == 403
    assert admin.put(permission, headers=op_csrf, json=grant).status_code == 409
    role = "entra_worker_" + uuid4().hex[:12]
    sync_role = "entra_graph_" + uuid4().hex[:12]
    with owner.begin() as conn:
        conn.execute(text(f"CREATE ROLE {role} NOLOGIN"))
        conn.execute(text(f"CREATE ROLE {sync_role} NOLOGIN"))
        for privilege in ENTRA_SYNC_GRANTS:
            conn.execute(text(f"GRANT {privilege} TO {sync_role}"))
        for privilege in SMTP_GRANTS:
            conn.execute(text(f"GRANT {privilege} TO {role}"))
        # Even if an old/manual grant, mailbox proof, and pending code were
        # somehow present, database recipient/claim/dispatch checks must refuse.
        conn.execute(text("""UPDATE entra_advisory_accounts SET approved=true,eligible=true,
            mailbox='proof@example.test',verified_at=now(),pending='pending@example.test',requested_at=now()
            WHERE recipient=:recipient"""), {"recipient": row.recipient})
        conn.execute(text("""INSERT INTO personal_advisory_subscriptions
            (principal_id,generation,verified_at,enabled,vendors)
            SELECT recipient,gen_random_uuid(),verified_at,true,ARRAY['cisco']
            FROM entra_advisory_accounts WHERE recipient=:recipient"""), {"recipient": row.recipient})
        assert not conn.scalar(text("SELECT EXISTS(SELECT 1 FROM personal_advisory_recipient(:recipient))"),
                               {"recipient": row.recipient})
    worker = create_engine(owner.url)
    graph = create_engine(owner.url)

    @event.listens_for(worker, "connect")
    def restrict(dbapi, _):
        dbapi.execute(f"SET ROLE {role}")
        dbapi.commit()

    @event.listens_for(graph, "connect")
    def graph_restrict(dbapi, _):
        dbapi.execute(f"SET ROLE {sync_role}")
        dbapi.commit()

    graph_path = PATH + "/advisory-sync"
    payload = {"client_id":str(uuid4()),"client_secret":"synthetic-graph-secret-do-not-return-"+uuid4().hex,
               "revision":None}
    assert external.put(graph_path,headers=headers,json=payload).status_code == 403
    assert admin.put(graph_path,json=payload).status_code == 403
    saved = admin.put(graph_path,headers=op_csrf,json=payload)
    assert saved.status_code == 200 and payload["client_secret"] not in saved.text
    revision = saved.json()["draft"]["revision"]
    assert saved.json()["enabled"] is False
    assert admin.post(graph_path+"/enable",headers=op_csrf,json={"revision":revision}).status_code == 409
    args = {"revision":revision,"person":str(person)}
    assert admin.post(graph_path+"/test",headers=op_csrf,json=args).status_code == 200
    with graph.begin() as conn:
        target = conn.execute(text("SELECT * FROM claim_entra_graph_test(:revision)"), args).one()
        assert conn.scalar(text("SELECT finish_entra_graph_test(:revision,:activation,:lease,'UNAVAILABLE')"),
                           {"revision":revision,"activation":target.activation,"lease":target.lease})
    assert admin.post(graph_path+"/enable",headers=op_csrf,json={"revision":revision}).status_code == 409
    assert admin.post(graph_path+"/test",headers=op_csrf,json=args).status_code == 200
    with graph.begin() as conn:
        target = conn.execute(text("SELECT * FROM claim_entra_graph_test(:revision)"), args).one()
        assert not conn.scalar(text("SELECT finish_entra_graph_test(:revision,:activation,:lease,'ALLOWED')"),
                               {"revision":uuid4(),"activation":target.activation,"lease":target.lease})
        assert conn.scalar(text("SELECT finish_entra_graph_test(:revision,:activation,:lease,'ALLOWED')"),
                           {"revision":revision,"activation":target.activation,"lease":target.lease})
    enabled = admin.post(graph_path+"/enable",headers=op_csrf,json={"revision":revision})
    assert enabled.status_code == 200 and enabled.json()["enabled"] is True

    def prove(outcome, dispatch=False):
        with graph.begin() as conn:
            conn.execute(text("SELECT entra_graph_heartbeat(:revision)"),{"revision":revision})
            target = conn.execute(text("SELECT * FROM claim_entra_graph_target(:revision)"),
                                  {"revision":revision}).one()
            assert target.person == person and target.directory == directory
            assert bool(target.request) == dispatch
            assert conn.scalar(text("SELECT finish_entra_graph_target("
                                    ":revision,:id,:lease,:request,:outcome)"),
                               {"revision":revision,"id": target.recipient,"lease": target.lease,
                                "request": target.request,"outcome": outcome})

    server, client = tls_config
    try:
        with monkeypatch.context() as patch, _relay("starttls", server) as relay:
            patch.setattr(ssl, "create_default_context", lambda: client)
            settings = _settings(relay.server_address[1])
            assert deliver_entra_code_one(worker, settings, ORIGIN) is None
            assert deliver_personal_advisory_one(worker,settings,ORIGIN) is None
            assert not relay.messages
            # A user opts in; only the narrow sync role can establish fresh proof.
            with owner.begin() as conn:
                conn.execute(text("SELECT stop_entra_mail(:id,false)"), {"id": row.recipient})
            pending = external.post(path + "/sync", headers=headers, json={}).json()
            assert pending["reason"] == "ENTRA_SYNC_PENDING"
            for db in (app,worker):
                with db.connect() as conn:
                    assert not conn.scalar(text("SELECT has_function_privilege(current_user,"
                                                "'claim_entra_sync_target()','EXECUTE')"))
            with graph.connect() as conn:
                assert not conn.scalar(text("SELECT has_table_privilege(current_user,"
                                            "'entra_advisory_accounts','SELECT,UPDATE')"))
            prove("ALLOWED")
            assert external.get(path).json()["reason"] == "ENTRA_VERIFY"
            with owner.begin() as conn:
                conn.execute(text("UPDATE entra_advisory_accounts SET requested_at=NULL WHERE object_id=:id"),
                             {"id": person})
            mail = external.post(mailbox, headers=headers, json={"email": "proof@example.test"}).json()
            assert mail["pending"]
            assert deliver_entra_code_one(worker, settings, ORIGIN) == "ACCEPTED"
            plain = BytesParser(policy=policy.default).parsebytes(relay.messages[-1]).get_body(
                preferencelist=("plain",)).get_content()
            code = re.search(r"\b[a-f0-9]{32}\b", plain)[0]
            result = external.post(mailbox, headers=headers, json={"code": code}).json()
            assert result["available"]
            prefs = {"enabled": True,"vendors": ["fortinet"],"verification": result["verification"]}
            assert external.put(path, headers=headers, json=prefs).json()["enabled"]
            site = create_site(app, operator, workspace, "Private synthetic")
            asset = create_asset(app, operator, workspace, AssetInput(
                site, "hidden.example.test", "fortinet", "fortimanager", "7.4.9"))
            assert external.post("/auth/logout", headers=headers).status_code == 204
            # First actual batch gets its own fresh proof even though the user is signed out.
            for suffix,outcome in ((915,"ALLOWED"),(916,"DENIED")):
                with owner.begin() as conn:
                    conn.execute(text("UPDATE personal_advisory_subscriptions SET next_digest_at=now()"))
                advisory = publish(owner, suffix)
                evaluate_asset(app, operator, workspace, asset, "fortinet", advisory)
                assert stage_personal_advisories(app, operator, [workspace,other]) == 1
                old_sleep = personal_advisories.time.sleep
                def recheck(seconds, outcome=outcome):
                    if seconds == 0.25:
                        prove(outcome, dispatch=True)
                    else:
                        old_sleep(seconds)
                with patch.context() as inner:
                    inner.setattr(personal_advisories.time,"sleep",recheck)
                    assert deliver_personal_advisory_one(worker,settings,ORIGIN) == (
                        "ACCEPTED" if outcome == "ALLOWED" else None)
                assert len(relay.messages) == 2
            with owner.connect() as conn:
                assert not conn.scalar(text("SELECT eligible OR approved OR mailbox IS NOT NULL "
                                            "FROM entra_advisory_accounts WHERE object_id=:id"),
                                       {"id": person})
                assert conn.scalar(text("SELECT status FROM personal_advisory_jobs "
                                        "WHERE vendor_advisory_id=:id"),
                                   {"id": advisory}) == "CANCELLED"
            begin=external.get("/auth/login",follow_redirects=False)
            assert callback(external,begin.headers["Location"]).headers["Location"] == "/"
            headers["X-CSRF-Token"]=external.cookies[CSRF_COOKIE_NAME]
            pending = external.post(path+"/sync",headers=headers,json={}).json()
            assert pending["reason"] == "ENTRA_SYNC_PENDING"
            with graph.begin() as conn:
                inflight = conn.execute(text("SELECT * FROM claim_entra_graph_target(:revision)"),
                                        {"revision":revision}).one()
            # A credential rotation invalidates prior leases and enrollment in the same DB gate.
            rotated = admin.put(graph_path,headers=op_csrf,json={**payload,
                "revision":revision,"client_secret":"synthetic-replacement-graph-secret-1234"}).json()
            assert rotated["draft"]["revision"] != revision and not rotated["enabled"]
            with graph.begin() as conn:
                assert not conn.scalar(text("SELECT finish_entra_graph_target("
                    ":revision,:id,:lease,:request,'ALLOWED')"),{"revision":revision,
                    "id":inflight.recipient,"lease":inflight.lease,"request":inflight.request})
                assert conn.execute(text("SELECT * FROM claim_entra_graph_target(:revision)"),
                                    {"revision":revision}).one_or_none() is None
            assert admin.post(graph_path+"/enable",headers=op_csrf,
                              json={"revision":rotated["draft"]["revision"]}).status_code == 409
            with owner.begin() as conn:
                conn.execute(text("SELECT invalidate_entra_mail(NULL)"))
            restored = admin.get(graph_path).json()
            assert not restored["matching"] and not restored["enabled"]

    finally:
        worker.dispose()
        graph.dispose()
        with owner.begin() as conn:
            conn.execute(text("SELECT invalidate_entra_mail(NULL)"))
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))
            conn.execute(text(f"DROP OWNED BY {sync_role}"))
            conn.execute(text(f"DROP ROLE {sync_role}"))


def test_staged_setup_and_local_fallback(personal_context, tmp_path, monkeypatch, tls_config):  # noqa: F811
    owner, _, workspace, other_workspace, operator, (_, manual_viewer) = personal_context
    member = uuid4()
    local = LocalAuthSettings(ORIGIN, "synthetic-entra-session-key-at-least-32", "operator",
                              hash_password(PASSWORD), operator.id, workspace)
    with owner.begin() as conn:
        # This flow also exercises the installation-wide local account directory.
        conn.execute(text("TRUNCATE managed_local_accounts CASCADE"))
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username="local-technician", password_hash=local.password_hash,
            roles=["technician"],
        ))
    tmp_path.chmod(0o700)
    monkeypatch.setenv("BEACON_RUNTIME_ENTRA_SETTINGS_DIR", str(tmp_path))
    graph_dir = tmp_path / "graph"
    graph_dir.mkdir(mode=0o700)
    monkeypatch.setenv("BEACON_RUNTIME_ENTRA_GRAPH_SETTINGS_DIR", str(graph_dir))
    monkeypatch.setenv("BEACON_ENTRA_SYNC_AVAILABLE", "1")
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], local, True)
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
        assert query["prompt"] == ["select_account"]
        current_nonce = query["nonce"][0]
        return browser.get("/auth/callback", params={"state": query["state"][0], "code": "synthetic-code"},
                           follow_redirects=False)

    with browser() as admin, browser() as local_member, browser() as external:
        assert external.get("/auth/session").json() == {"authenticated": False, "auth_mode": "local"}
        assert external.get(PATH).status_code == 403
        assert external.get("/auth/login", follow_redirects=False).headers["Location"].startswith("/")
        op_csrf = signin(admin, "operator")
        member_csrf = signin(local_member, "local-technician")
        backup = "/api/settings/maintenance/online"
        package = {"mode":"full", "password":"synthetic-only-password"}
        monkeypatch.setattr("beacon.backup_api.exchange",
                            lambda message: b'Beacon-1\x00test' if message["action"] == "download"
                            else b'{"status":"running"}')

        def denied_backup(client, headers):
            assert client.get(backup).status_code == 403
            assert client.post(backup, headers=headers, json=package).status_code == 403
            assert client.post(f"{backup}/{uuid4()}/download", headers=headers).status_code == 403

        denied_backup(local_member, member_csrf)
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
        denied_backup(external, viewer_headers)
        check_subscription(personal_context, external, viewer_headers, tenant_id, principal_id,
                           monkeypatch, tls_config, admin, op_csrf, callback)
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
        with browser() as removed:
            attempt = removed.get("/auth/login", follow_redirects=False)
            denied_result = callback(removed, attempt.headers["Location"])
            assert denied_result.headers["Location"] == "/?microsoft=unavailable"
            assert external.get("/api/account/advisory-subscription").json()["reason"] == "ENTRA_SIGN_IN"
            items = admin.get("/api/system/team-memberships").json()["items"]
            assert next(r for r in items if r["id"] == str(principal_id))["advisory_mail"] is None
        app_roles = ["Beacon.Technician"]
        with browser() as tech:
            attempt = tech.get("/auth/login", follow_redirects=False)
            assert callback(tech, attempt.headers["Location"]).headers["Location"] == "/"
            assert tech.get("/api/context").json()["can_create_site"] is True
            tech_headers = {"Origin": ORIGIN, "X-CSRF-Token": tech.cookies[CSRF_COOKIE_NAME]}
            denied_backup(tech, tech_headers)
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
            for client, headers in ((admin, op_csrf), (entra_operator, csrf)):
                assert client.get(backup).status_code == 200
                assert client.post(backup, json=package).status_code == 403
                assert client.post(backup, json=package, headers=headers).status_code == 202
                endpoint = f"{backup}/{uuid4()}/download"
                assert client.post(endpoint).status_code == 403
                assert client.post(endpoint, headers=headers).content == b"Beacon-1\x00test"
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
        # A registration rotation cannot carry approval into the next registration.
        items = admin.get("/api/system/team-memberships").json()["items"]
        permission = next(row["advisory_mail"] for row in items if row["id"] == str(principal_id))
        assert permission is None
        endpoint = f"/api/system/microsoft-accounts/{principal_id}/advisory-mail"
        assert admin.put(endpoint, headers=op_csrf,
                         json={"revision": str(uuid4()), "approved": True}).status_code == 409
        assert admin.post(PATH + "/enable", headers=op_csrf, json=new_rev).json()["active"]
        with owner.connect() as conn:
            assert not conn.scalar(text("SELECT count(*) FROM entra_advisory_accounts WHERE approved"))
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
