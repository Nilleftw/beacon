"""Synthetic signed Microsoft refresh flow against disposable PostgreSQL only."""

import base64
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from joserfc import jwt
from joserfc.jwk import RSAKey
from sqlalchemy import insert, select, text, update
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.api import ProductionApiSettings
from beacon.db import AuthSession, MspGrant
from beacon.entra_settings import EntraStore
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import COOKIE_NAME, CSRF_COOKIE_NAME, _digest

pytestmark = pytest.mark.integration
ORIGIN = "https://beacon-entra-refresh.example.test"
PASSWORD = "synthetic-operator-password"
SECRET = "synthetic-application-secret-32-characters"
ACTIVITY = "/auth/entra/activity"


def num(value):
    return base64.urlsafe_b64encode(value.to_bytes((value.bit_length() + 7) // 8, "big")).decode().rstrip("=")


class Provider:
    def __init__(self):
        self.directory, self.application, self.person = uuid4(), uuid4(), uuid4()
        self.roles = ["Beacon.Operator"]
        self.nonce = ""
        self.count = 0
        self.tokens = []
        self.outage = False
        self.deny = False
        self.without_refresh = False
        self.without_id = False
        self.wrong_subject = False
        self.wrong_nonce = False
        self.replay_iat = False
        self.refresh_backdate = 0
        self.started = None
        self.release = None
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = self.key.public_key().public_numbers()
        self.jwks = {"keys": [{"kty": "RSA", "kid": "test", "n": num(public.n), "e": num(public.e)}]}
        self.signing_key = RSAKey.import_key(self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.issued = int(datetime.now(UTC).timestamp()) - 90
        self.auth_time = self.issued - 100

    def reply(self, request):
        base = f"https://login.microsoftonline.com/{self.directory}"
        if request.url.path.endswith("openid-configuration"):
            return httpx.Response(200, json={
                "issuer": base + "/v2.0", "authorization_endpoint": base + "/oauth2/v2.0/authorize",
                "token_endpoint": base + "/oauth2/v2.0/token", "jwks_uri": base + "/discovery/v2.0/keys",
            })
        if not request.url.path.endswith("/token"):
            return httpx.Response(200, json=self.jwks)
        fields = parse_qs(request.content.decode())
        assert fields["client_secret"] == [SECRET] and fields["client_id"] == [str(self.application)]
        assert "prompt" not in fields
        refresh = fields["grant_type"] == ["refresh_token"]
        if refresh:
            assert fields["scope"] == ["openid profile offline_access"]
            self.tokens.append(fields["refresh_token"][0])
            self.count += 1
            if self.started:
                self.started.set()
                assert self.release.wait(10)
            if self.outage:
                return httpx.Response(503, json={"error": "temporarily_unavailable"})
            if self.deny:
                return httpx.Response(400, json={"error": "invalid_grant"})
            if not self.replay_iat:
                self.issued = max(self.issued + 1, int(datetime.now(UTC).timestamp()) - self.refresh_backdate)
        else:
            assert fields["grant_type"] == ["authorization_code"]
            assert fields["code"] == ["synthetic-code"]
            assert fields["redirect_uri"] == [ORIGIN + "/auth/callback"]
            assert len(fields["code_verifier"][0]) >= 43
        payload = {
            "iss": base + "/v2.0", "aud": str(self.application), "tid": str(self.directory),
            "oid": str(self.person), "sub": "wrong" if self.wrong_subject else "synthetic-subject",
            "ver": "2.0", "roles": self.roles, "iat": self.issued, "nbf": self.issued,
            "exp": self.issued + 3600, "auth_time": self.auth_time, "preferred_username": "demo@example.test",
            "given_name": "Test", "family_name": "User",
        }
        if not refresh:
            payload["nonce"] = self.nonce
        elif self.wrong_nonce:
            payload["nonce"] = "wrong-nonce"
        token = jwt.encode({"alg": "RS256", "kid": "test"}, payload, self.signing_key, algorithms=["RS256"])
        result = {} if self.without_id and refresh else {"id_token": token}
        if not self.without_refresh and "offline_access" in fields["scope"][0].split():
            result["refresh_token"] = f"synthetic-rotating-credential-{self.count:04d}"
        return httpx.Response(200, json=result)


@pytest.fixture
def scenario(tenant_context, tmp_path, monkeypatch, request):  # noqa: F811
    owner, _, workspace, _, operator, _ = tenant_context
    local = LocalAuthSettings(ORIGIN, "synthetic-local-session-secret-thirty-two-characters", "operator",
                              hash_password(PASSWORD), operator.id, workspace,
                              session_minutes=getattr(request, "param", 480))
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
    tmp_path.chmod(0o700)
    monkeypatch.setenv("BEACON_RUNTIME_ENTRA_SETTINGS_DIR", str(tmp_path))
    provider = Provider()
    store = EntraStore(Path(tmp_path), installation_managed=False)
    draft = store.save_draft(tenant_id=provider.directory, client_id=provider.application,
                             client_secret=SECRET, expected_revision=None)
    store.mark_tested(draft.draft.revision)
    store.enable(draft.draft.revision)
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], local, True)
    app = create_production_app(settings, lambda: httpx.Client(transport=httpx.MockTransport(provider.reply)))

    def signin(browser, *, fixed=False):
        start = browser.get("/auth/login" + ("?renewal=off" if fixed else ""), follow_redirects=False)
        query = parse_qs(urlsplit(start.headers["Location"]).query)
        assert query["scope"] == ["openid profile" if fixed else "openid profile offline_access"]
        assert query["prompt"] == ["select_account"]
        provider.nonce = query["nonce"][0]
        response = browser.get("/auth/callback",
                               params={"state": query["state"][0], "code": "synthetic-code"},
                               follow_redirects=False)
        assert response.headers["Location"] == "/", response.headers["Location"]
        return response

    def record(browser):
        identity = _digest(local.session_key, browser.cookies[COOKIE_NAME])
        with owner.connect() as conn:
            return conn.execute(select(AuthSession.__table__).where(
                AuthSession.id_hash == identity,
            )).mappings().one()

    def due(browser, *, stale=False, idle=False, absolute=False):
        identifier = record(browser)["id_hash"]
        now = datetime.now(UTC)
        with owner.begin() as conn:
            row = record(browser)
            role = min(row["entra_role_expires_at"], now + timedelta(minutes=-1 if stale else 5))
            inactivity = min(row["entra_idle_expires_at"], now + timedelta(minutes=-1 if idle else 15))
            hard = now - timedelta(seconds=1) if absolute else row["absolute_expires_at"]
            role, inactivity = min(role, hard), min(inactivity, hard)
            conn.execute(update(AuthSession).where(AuthSession.id_hash == identifier).values(
                entra_refresh_after=now - timedelta(seconds=1), entra_role_expires_at=role,
                entra_idle_expires_at=inactivity, absolute_expires_at=hard, expires_at=min(role, inactivity),
            ))

    return owner, app, local, provider, store, signin, record, due


def headers(browser):
    return {"Origin": ORIGIN, "X-CSRF-Token": browser.cookies[CSRF_COOKIE_NAME]}


def touch(browser):
    return browser.post(ACTIVITY, json={}, headers=headers(browser))


def test_renewal_rechecks_signed_roles_and_preserves_deadlines(scenario):
    owner, app, local, provider, _, signin, record, due = scenario
    with TestClient(app, base_url=ORIGIN) as browser:
        reply = signin(browser)
        assert sum("Max-Age=28800" in c for c in reply.headers.get_list("set-cookie")) == 3
        old = record(browser)
        assert old["absolute_expires_at"] - old["created_at"] == timedelta(hours=8)
        assert isinstance(old["entra_refresh_ciphertext"], bytes)
        assert b"synthetic-rotating" not in old["entra_refresh_ciphertext"]
        assert old["expires_at"] <= old["entra_role_expires_at"] <= old["created_at"] + timedelta(minutes=30)
        assert browser.get("/auth/session").json()["renewable"] is True
        assert browser.get("/api/context").status_code == 200 and provider.count == 0
        assert browser.post(ACTIVITY, json={}).status_code == 403
        assert browser.post(ACTIVITY, json={}, headers={**headers(browser), "Origin": "https://bad.test"}
                            ).status_code == 403
        assert browser.post(ACTIVITY, json={"clock": 123}, headers=headers(browser)).status_code == 422
        assert browser.post(ACTIVITY + "?time=100", json={}, headers=headers(browser)).status_code == 400
        assert touch(browser).status_code == 204 and provider.count == 0
        new = record(browser)
        assert new["absolute_expires_at"] == old["absolute_expires_at"]
        assert new["entra_role_expires_at"] == old["entra_role_expires_at"]
        due(browser)
        before = record(browser)
        cookie = browser.cookies[COOKIE_NAME]
        assert touch(browser).status_code == 204 and provider.count == 1
        after = record(browser)
        assert browser.cookies[COOKIE_NAME] == cookie
        assert after["absolute_expires_at"] == old["absolute_expires_at"]
        assert after["expires_at"] > before["expires_at"]
        assert after["entra_refresh_ciphertext"] != old["entra_refresh_ciphertext"]
        assert provider.tokens == ["synthetic-rotating-credential-0000"]
        assert touch(browser).status_code == 204 and provider.count == 1
        due(browser)
        old_cookies = dict(browser.cookies)
        provider.roles = ["Beacon.Viewer"]
        downgrade = touch(browser)
        assert downgrade.status_code == 200 and downgrade.json()["role_changed"]
        assert browser.cookies[COOKIE_NAME] != cookie
        assert provider.tokens[-1] == "synthetic-rotating-credential-0001"
        assert browser.get("/auth/session").json()["entra_role"] == "viewer"
        assert browser.get("/api/context").json()["can_create_site"] is False
        assert browser.get("/api/system/accounts").status_code == 403
        with TestClient(app, base_url=ORIGIN, cookies=old_cookies) as replay:
            assert replay.get("/api/context").status_code == 403
            assert touch(replay).status_code in {401, 403}
        due(browser)
        provider.roles = []
        assert touch(browser).status_code == 401
        assert not browser.get("/auth/session").json()["authenticated"]
        with owner.connect() as conn:
            assert not conn.scalar(select(AuthSession.id_hash).where(
                AuthSession.principal_id == provider.person,
            ))
            assert not conn.scalar(
                text("SELECT eligible FROM entra_advisory_accounts WHERE object_id=:person"),
                {"person": provider.person},
            )


def test_renewal_fail_closed_and_resume_within_idle(scenario):
    owner, app, _, provider, _, signin, record, due = scenario
    with TestClient(app, base_url=ORIGIN) as browser:
        signin(browser)
        due(browser)
        prior = record(browser)
        provider.outage = True
        assert touch(browser).status_code == 204 and provider.count == 1
        assert browser.get("/api/context").status_code == 200
        assert record(browser)["entra_role_expires_at"] == prior["entra_role_expires_at"]
        assert touch(browser).status_code == 204 and provider.count == 1
        due(browser, stale=True)
        assert browser.get("/api/context").status_code == 403
        status = browser.get("/auth/session").json()
        assert status["authenticated"] is False and status["renewal_required"]
        assert touch(browser).status_code == 409
        provider.outage = False
        due(browser, stale=True)
        assert touch(browser).status_code == 204
        assert browser.get("/api/context").status_code == 200
        due(browser, stale=True)
        # Logout works without existing role authorization, and destroys the refresh token.
        assert browser.post("/auth/logout", headers=headers(browser)).status_code == 204
        assert browser.get("/auth/session").json()["authenticated"] is False
        signin(browser)
        due(browser, idle=True)
        assert touch(browser).status_code == 401
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT public.prune_expired_auth_sessions()")) >= 1
            assert not conn.scalar(select(AuthSession.id_hash).where(
                AuthSession.principal_id == provider.person,
            ))


def test_renewal_single_flight_and_logout_cas(scenario):
    owner, app, _, provider, _, signin, record, due = scenario
    with TestClient(app, base_url=ORIGIN) as browser:
        signin(browser)
        due(browser)
        other = TestClient(app, base_url=ORIGIN, cookies=dict(browser.cookies))
        provider.started, provider.release = threading.Event(), threading.Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(touch, browser)
            assert provider.started.wait(10)
            try:
                # Other tab does not exchange the refresh credential a second time.
                assert touch(other).status_code == 204 and provider.count == 1
                assert other.post("/auth/logout", headers=headers(other)).status_code == 204
            finally:
                provider.release.set()
            response = pending.result(10)
            assert response.status_code in {401, 403} and "set-cookie" not in response.headers
        with owner.connect() as conn:
            assert not conn.scalar(select(AuthSession.id_hash).where(
                AuthSession.principal_id == provider.person,
            ))
        other.close()


@pytest.mark.parametrize("fault", ["wrong_subject", "wrong_nonce", "replay_iat", "deny", "without_id"])
def test_renewal_never_extends_unverified_claims(scenario, fault):
    _, app, _, provider, _, signin, record, due = scenario
    with TestClient(app, base_url=ORIGIN) as browser:
        signin(browser)
        due(browser, stale=True)
        setattr(provider, fault, True)
        response = touch(browser)
        assert response.status_code in {401, 409}
        assert browser.get("/api/context").status_code == 403
        assert not browser.get("/auth/session").json()["authenticated"]


@pytest.mark.parametrize("backdate,accepted", [(300, True), (350, True), (420, False)])
def test_microsoft_refresh_clock_skew_does_not_extend_signed_role_lifetime(scenario, backdate, accepted):
    _, app, _, provider, _, signin, record, due = scenario
    provider.issued = int(datetime.now(UTC).timestamp()) - 1200
    provider.auth_time = provider.issued - 100
    with TestClient(app, base_url=ORIGIN) as browser:
        signin(browser)
        due(browser)
        old = record(browser)
        provider.refresh_backdate = backdate
        result = touch(browser)
        assert provider.count == 1
        if accepted:
            assert result.status_code == 204
            renewed = record(browser)
            signed_deadline = datetime.fromtimestamp(provider.issued, UTC) + timedelta(minutes=30)
            assert renewed["entra_role_expires_at"] == signed_deadline
            assert renewed["entra_role_expires_at"] > old["entra_role_expires_at"]
            assert renewed["absolute_expires_at"] == old["absolute_expires_at"]
            assert browser.get("/auth/session").json()["authenticated"]
        else:
            assert result.status_code == 401
            assert not browser.get("/auth/session").json()["authenticated"]


def test_fixed_fallback_and_replacement_sign_in_revoke_old_credential(scenario):
    owner, app, _, provider, _, signin, record, due = scenario
    with TestClient(app, base_url=ORIGIN) as browser:
        signin(browser, fixed=True)
        assert record(browser)["entra_refresh_ciphertext"] is None
        assert not browser.get("/auth/session").json().get("renewable")
        assert browser.post("/auth/logout", headers=headers(browser)).status_code == 204
        signin(browser)
        old = record(browser)["id_hash"]
        due(browser, stale=True)
        signin(browser)
        with owner.connect() as conn:
            assert conn.scalar(select(AuthSession.id_hash).where(AuthSession.id_hash == old)) is None
        second = record(browser)["id_hash"]
        due(browser, stale=True)
        result = browser.post("/auth/local/login", json={"username": "operator", "password": PASSWORD},
                              headers={"Origin": ORIGIN})
        assert result.status_code == 204
        with owner.connect() as conn:
            assert conn.scalar(select(AuthSession.id_hash).where(AuthSession.id_hash == second)) is None
        assert browser.get("/auth/session").json()["auth_mode"] == "local"

def test_renewal_activation_disable_cas(scenario):
    owner, app, _, provider, store, signin, _, due = scenario
    with TestClient(app, base_url=ORIGIN) as browser, TestClient(app, base_url=ORIGIN) as admin:
        signin(browser)
        due(browser)
        assert admin.post("/auth/local/login", json={"username": "operator", "password": PASSWORD},
                          headers={"Origin": ORIGIN}).status_code == 204
        provider.started, provider.release = threading.Event(), threading.Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(touch, browser)
            assert provider.started.wait(10)
            try:
                response = admin.post("/api/settings/entra/disable",
                                      json={"revision": str(store.read().active.revision)},
                                      headers=headers(admin))
                assert response.status_code == 200
            finally:
                provider.release.set()
            result = pending.result(10)
            assert result.status_code in {401, 403} and "set-cookie" not in result.headers
        assert browser.get("/auth/session").json()["authenticated"] is False
        assert admin.get("/auth/session").json()["auth_mode"] == "local"
        with owner.connect() as conn:
            assert not conn.scalar(select(AuthSession.id_hash).where(
                AuthSession.principal_id == provider.person,
            ))


def test_renewal_absolute_cap_and_missing_consent_credential(scenario):
    owner, app, _, provider, _, signin, record, due = scenario
    with TestClient(app, base_url=ORIGIN) as browser:
        provider.without_refresh = True
        signin(browser)
        assert record(browser)["entra_refresh_ciphertext"] is None
        assert not browser.get("/auth/session").json().get("renewable")
        assert browser.post("/auth/logout", headers=headers(browser)).status_code == 204
        provider.without_refresh = False
        signin(browser)
        now = datetime.now(UTC)
        hard = now + timedelta(minutes=2)
        with owner.begin() as conn:
            conn.execute(update(AuthSession).where(AuthSession.id_hash == record(browser)["id_hash"]).values(
                entra_refresh_after=now - timedelta(seconds=1), entra_role_expires_at=hard,
                entra_idle_expires_at=hard, absolute_expires_at=hard, expires_at=hard,
            ))
        assert touch(browser).status_code == 204 and provider.count == 1
        after = record(browser)
        assert after["expires_at"] == after["absolute_expires_at"] == hard
        due(browser, absolute=True)
        assert touch(browser).status_code == 401 and provider.count == 1
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT public.prune_expired_auth_sessions()")) >= 1
            assert not conn.scalar(select(AuthSession.id_hash).where(
                AuthSession.principal_id == provider.person,
            ))


def test_renewal_records_explicit_activity_and_coalesces_tabs(scenario):
    owner, app, _, provider, _, signin, record, due = scenario
    with TestClient(app, base_url=ORIGIN) as browser:
        signin(browser)
        initial = record(browser)
        assert initial["idle_timeout_minutes"] == 30
        assert initial["last_activity_at"] == initial["created_at"]
        # Routine reads and rapid user events do not prolong the idle deadline.
        assert browser.get("/auth/session").json()["authenticated"]
        assert touch(browser).status_code == 204
        assert record(browser)["last_activity_at"] == initial["last_activity_at"]
        with owner.begin() as conn:
            conn.execute(update(AuthSession).where(AuthSession.id_hash == initial["id_hash"]).values(
                last_activity_at=initial["created_at"] - timedelta(minutes=1),
            ))
        due(browser)
        provider.started, provider.release = threading.Event(), threading.Event()
        with TestClient(app, base_url=ORIGIN, cookies=dict(browser.cookies)) as other:
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(touch, browser)
                assert provider.started.wait(10)
                try:
                    claimed = record(browser)
                    assert claimed["last_activity_at"] > initial["last_activity_at"]
                    assert touch(other).status_code == 204
                    assert record(browser)["last_activity_at"] == claimed["last_activity_at"]
                finally:
                    provider.release.set()
                assert pending.result(10).status_code == 204
        # The provider response itself did not postpone the idle deadline.
        final = record(browser)
        assert final["last_activity_at"] == claimed["last_activity_at"]
        assert final["entra_idle_expires_at"] == claimed["entra_idle_expires_at"]
        assert final["absolute_expires_at"] == initial["absolute_expires_at"]
        assert provider.count == 1


def test_fixed_entra_captures_finite_nonrenewable_bound(scenario):
    _, app, _, provider, _, signin, record, _ = scenario
    with TestClient(app, base_url=ORIGIN) as browser:
        reply = signin(browser, fixed=True)
        row = record(browser)
        assert row["idle_timeout_minutes"] == 30
        assert row["last_activity_at"] == row["created_at"]
        assert row["expires_at"] == row["absolute_expires_at"]
        assert row["expires_at"] <= datetime.fromtimestamp(provider.issued, UTC) + timedelta(minutes=30)
        age = int((row["absolute_expires_at"] - row["created_at"]).total_seconds())
        assert sum(f"Max-Age={age}" in cookie for cookie in reply.headers.get_list("set-cookie")) == 3
        assert touch(browser).status_code == 401
        assert record(browser)["expires_at"] == row["expires_at"]


def update_policy(admin, idle, maximum):
    response = admin.put("/api/settings/session-policy", json={
        "idle_minutes": idle, "maximum_minutes": maximum,
    }, headers=headers(admin))
    assert response.status_code == 200, response.text
    assert response.json()["effective_idle_minutes"] == idle
    assert response.json()["effective_maximum_minutes"] == maximum


def login_admin(admin):
    response = admin.post("/auth/local/login", json={"username": "operator", "password": PASSWORD},
                          headers={"Origin": ORIGIN})
    assert response.status_code == 204, response.text


def test_configured_enforced_idle_absolute_and_role_freshness(scenario):
    from beacon.session_policy import save_policy

    owner, app, _, provider, _, signin, record, due = scenario
    try:
        with TestClient(app, base_url=ORIGIN) as browser, TestClient(app, base_url=ORIGIN) as admin:
            login_admin(admin)
            update_policy(admin, 12, 720)
            reply = signin(browser)
            assert sum("Max-Age=43200" in cookie for cookie in reply.headers.get_list("set-cookie")) == 3
            row = record(browser)
            assert row["idle_timeout_minutes"] == 12
            assert row["absolute_expires_at"] - row["created_at"] == timedelta(hours=12)
            assert row["entra_idle_expires_at"] - row["last_activity_at"] == timedelta(minutes=12)
            role_bound = datetime.fromtimestamp(provider.issued, UTC) + timedelta(minutes=30)
            assert row["entra_role_expires_at"] <= role_bound
            due(browser)
            provider.roles = ["Beacon.Viewer"]
            assert touch(browser).status_code == 200
            renewed = record(browser)
            assert renewed["idle_timeout_minutes"] == 12
            assert renewed["absolute_expires_at"] == row["absolute_expires_at"]
            assert renewed["entra_idle_expires_at"] <= renewed["last_activity_at"] + timedelta(minutes=12)
            assert browser.get("/auth/session").json()["entra_role"] == "viewer"
            assert browser.post("/auth/logout", headers=headers(browser)).status_code == 204
            signin(browser, fixed=True)
            fixed = record(browser)
            assert fixed["expires_at"] == fixed["absolute_expires_at"]
            assert fixed["expires_at"] - fixed["created_at"] == timedelta(minutes=12)
            assert touch(browser).status_code == 401
    finally:
        with owner.begin() as conn:
            save_policy(conn, 30, 480, None)


def test_tightening_during_provider_call_preserves_bounds_and_no_resurrection(scenario):
    from beacon.session_policy import save_policy

    owner, app, _, provider, _, signin, record, due = scenario
    try:
        with TestClient(app, base_url=ORIGIN) as browser, TestClient(app, base_url=ORIGIN) as admin:
            login_admin(admin)
            update_policy(admin, 30, 480)
            signin(browser)
            due(browser)
            provider.started, provider.release = threading.Event(), threading.Event()
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(touch, browser)
                assert provider.started.wait(10)
                try:
                    update_policy(admin, 5, 15)
                    clamped = record(browser)
                    assert clamped["idle_timeout_minutes"] == 5
                    assert clamped["absolute_expires_at"] == clamped["created_at"] + timedelta(minutes=15)
                    idle_bound = clamped["last_activity_at"] + timedelta(minutes=5)
                    assert clamped["entra_idle_expires_at"] <= idle_bound
                    # A later relaxation affects only new sessions.
                    update_policy(admin, 60, 1440)
                finally:
                    provider.release.set()
                assert pending.result(10).status_code == 204
            final = record(browser)
            assert final["last_activity_at"] == clamped["last_activity_at"]
            assert final["idle_timeout_minutes"] == 5
            assert final["absolute_expires_at"] == clamped["absolute_expires_at"]
            assert final["entra_idle_expires_at"] == clamped["entra_idle_expires_at"]
            # A fresh user session can expire while provider renewal is pending.
            provider.started, provider.release = threading.Event(), threading.Event()
            assert browser.post("/auth/logout", headers=headers(browser)).status_code == 204
            signin(browser)
            current = record(browser)
            with owner.begin() as conn:
                conn.execute(update(AuthSession).where(AuthSession.id_hash == current["id_hash"]).values(
                    created_at=current["created_at"] - timedelta(minutes=20),
                ))
            due(browser)
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(touch, browser)
                assert provider.started.wait(10)
                try:
                    update_policy(admin, 5, 15)
                    expired = record(browser)
                    assert expired["absolute_expires_at"] <= datetime.now(UTC)
                finally:
                    provider.release.set()
                response = pending.result(10)
                assert response.status_code == 401 and "set-cookie" not in response.headers
            assert browser.get("/auth/session").json()["authenticated"] is False
    finally:
        with owner.begin() as conn:
            save_policy(conn, 30, 480, None)


@pytest.mark.parametrize("scenario", [90], indirect=True)
def test_entra_explicit_deployment_cap_applies_to_cookie_and_deadlines(scenario):
    from beacon.session_policy import save_policy

    owner, app, _, provider, _, signin, record, due = scenario
    try:
        with TestClient(app, base_url=ORIGIN) as browser, TestClient(app, base_url=ORIGIN) as admin:
            login_admin(admin)
            response = admin.put("/api/settings/session-policy", json={
                "idle_minutes": 60, "maximum_minutes": 720,
            }, headers=headers(admin))
            assert response.status_code == 200, response.text
            assert response.json()["effective_idle_minutes"] == 60
            assert response.json()["effective_maximum_minutes"] == 90
            reply = signin(browser)
            assert sum("Max-Age=5400" in cookie for cookie in reply.headers.get_list("set-cookie")) == 3
            row = record(browser)
            assert row["absolute_expires_at"] - row["created_at"] == timedelta(minutes=90)
            assert row["entra_idle_expires_at"] - row["last_activity_at"] == timedelta(minutes=60)
            due(browser)
            assert touch(browser).status_code == 204 and provider.count == 1
            assert record(browser)["absolute_expires_at"] == row["absolute_expires_at"]
    finally:
        with owner.begin() as conn:
            save_policy(conn, 30, 480, None)
