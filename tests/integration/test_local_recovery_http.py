"""Private recovery HTTP integration with disposable accounts and loopback TLS."""

import os
import secrets
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from test_local_recovery_boundary import ADDRESS, NEW, OLD, ORIGIN
from test_local_recovery_boundary import accounts as recovery_accounts  # noqa: F401
from test_local_recovery_mail import _message_token, _settings, relay_module, worker  # noqa: F401

from fortiwatch.local_auth import LocalAuthSettings, hash_password
from fortiwatch.local_auth_api import LocalAuthApiSettings, create_local_auth_app
from fortiwatch.local_recovery_http import _limit
from fortiwatch.local_recovery_mail import deliver_managed_enrollment_one, deliver_managed_reset_one
from fortiwatch.sessions import COOKIE_NAME, complete_local_login

pytestmark = pytest.mark.integration
PATH = "/auth/local/recovery"
ORIGIN_HEADER = {"Origin": ORIGIN}


@pytest.fixture
def http_setup(recovery_accounts):  # noqa: F811
    owner, tenant, principal, other, _, username = recovery_accounts
    app_url = os.environ.get("FORTIWATCH_DISPOSABLE_RECOVERY_APP_DATABASE_URL")
    if not app_url:
        pytest.skip("disposable recovery HTTP role not configured")
    app_engine = create_engine(app_url, hide_parameters=True)
    auth = LocalAuthSettings(
        ORIGIN,
        secrets.token_urlsafe(32),
        "protected",
        hash_password(OLD),
        uuid4(),
        tenant,
    )
    with owner.begin() as conn:
        conn.execute(
            text("TRUNCATE local_reset_intake, local_recovery_rate_windows, local_recovery_worker_signal")
        )
        conn.execute(
            text("UPDATE managed_local_accounts SET blocked_at=clock_timestamp() WHERE principal_id=:id"),
            {"id": other},
        )
        conn.execute(
            text(
                "INSERT INTO principal_grants (tenant_id, principal_id, role) "
                "VALUES (:tenant, :principal, 'admin')"
            ),
            {"tenant": tenant, "principal": auth.principal_id},
        )
    app = create_local_auth_app(LocalAuthApiSettings(app_url, auth, ORIGIN))
    try:
        yield owner, app_engine, app, auth, tenant, principal, other, username
    finally:
        app_engine.dispose()


def _signal(restricted_worker, origin=ORIGIN):
    with restricted_worker.begin() as conn:
        conn.execute(text("SELECT public.signal_local_recovery_worker(:origin)"), {"origin": origin})


def test_ready_requires_matching_verified_worker_and_explicit_origin(http_setup, worker):  # noqa: F811
    owner, app_engine, app, auth, _, _, _, username = http_setup
    detached = create_local_auth_app(
        LocalAuthApiSettings(str(app_engine.url), auth, "https://other.example.test")
    )
    assert TestClient(detached).get(PATH).status_code == 404
    with TestClient(app, base_url=ORIGIN, client=("192.0.2.1", 5001)) as browser:
        assert browser.get(PATH).json() == {"available": False}
        _signal(worker, "https://other.example.test")
        assert (
            browser.post(PATH + "/request", json={"username": username}, headers=ORIGIN_HEADER).status_code
            == 404
        )
        _signal(worker)
        assert browser.get(PATH).json() == {"available": True}
        with owner.begin() as conn:
            conn.execute(
                text("UPDATE local_recovery_worker_signal SET seen_at=clock_timestamp()-interval '2m'")
            )
        assert browser.get(PATH).json() == {"available": False}


def test_async_intake_uniform_and_peer_limits_cannot_be_spoofed(http_setup, worker):  # noqa: F811
    owner, _, app, _, _, _, blocked, username = http_setup
    _signal(worker)
    with TestClient(app, base_url=ORIGIN, client=("192.0.2.44", 5001)) as browser:
        names = [username, "fixture-" + blocked.hex, *[f"unknown-{i}" for i in range(20)]]
        for i, name in enumerate(names):
            response = browser.post(
                PATH + "/request",
                json={"username": name},
                headers={
                    **ORIGIN_HEADER,
                    "X-Forwarded-For": f"203.0.113.{i + 1}",
                    "X-Real-IP": f"192.0.2.{i + 1}",
                },
            )
            assert response.status_code == 202
            assert response.json() == {"accepted": True}
    with owner.begin() as conn:
        count = conn.scalar(text("SELECT count(*) FROM local_reset_intake"))
        assert 10 <= count <= 15
        assert conn.scalar(text("SELECT count(*) FROM local_reset_mail_jobs WHERE status='PENDING'")) == 0
    with worker.begin() as conn:
        for _ in range(count):
            conn.execute(text("SELECT public.resolve_local_reset_intake()"))
    with owner.begin() as conn:
        assert not conn.scalar(text("SELECT count(*) FROM local_reset_intake"))


def test_http_enroll_verify_and_reset_with_tls(http_setup, worker, relay_module, monkeypatch, tmp_path):  # noqa: F811
    owner, app_engine, app, auth, tenant, principal, _, username = http_setup
    from fortiwatch.smtp_settings import _write, load_gui_smtp_settings

    monkeypatch.setenv("FW_LOCAL_RECOVERY_ENABLED", "auto")
    monkeypatch.setenv("FW_SMTP_SETTINGS_DIR", str(tmp_path))
    _signal(worker)
    config = {
        "enabled": True,
        "host": "127.0.0.1",
        "port": 587,
        "tls": "starttls",
        "sender": "sender@example.test",
        "username": "",
        "password": "",
    }
    with TestClient(app, base_url=ORIGIN) as browser:
        assert browser.get(PATH).json() == {"available": False}
    _write(tmp_path / "settings.json", config)
    local_tokens = complete_local_login(owner, auth.session_key, principal, tenant)
    protected = complete_local_login(owner, auth.session_key, auth.principal_id, tenant)
    body = {"email": ADDRESS, "current_password": OLD}
    with TestClient(app, base_url=ORIGIN, client=("192.0.2.2", 5002)) as local:
        local.cookies.set(COOKIE_NAME, protected.cookie)
        assert local.get(PATH).json() == {"available": True}
        assert (
            local.post(
                PATH + "/enroll",
                json=body,
                headers={
                    **ORIGIN_HEADER,
                    "X-CSRF-Token": protected.csrf,
                },
            ).status_code
            == 403
        )
        local.cookies.set(COOKIE_NAME, local_tokens.cookie)
        capability = local.get(PATH)
        assert capability.json() == {"available": True, "can_enroll": True}
        assert capability.headers["Cache-Control"] == "no-store"
        assert local.post(PATH + "/enroll", json=body, headers=ORIGIN_HEADER).status_code == 403
        headers = {**ORIGIN_HEADER, "X-CSRF-Token": local_tokens.csrf}
        accepted = local.post(PATH + "/enroll", json=body, headers=headers)
        assert accepted.status_code == 202
        assert accepted.json() == {"accepted": True}
        support, tls = relay_module
        with support._relay("starttls", tls) as relay:
            _write(tmp_path / "settings.json", {**config, "port": relay.server_address[1]})
            opts = load_gui_smtp_settings(os.environ)
            assert opts == _settings(relay.server_address[1])
            assert (
                deliver_managed_enrollment_one(worker, settings=opts, configured_origin=ORIGIN) == "ACCEPTED"
            )
            token = _message_token(relay.messages[0], ADDRESS)
            assert local.get(PATH + "/confirm", params={"token": token}).status_code == 405
            with TestClient(app, base_url=ORIGIN, client=("192.0.2.3", 5003)) as signed_out:
                assert (
                    signed_out.post(
                        PATH + "/confirm",
                        json={"token": token},
                        headers={"Origin": "https://other.example.test"},
                    ).status_code
                    == 403
                )
                assert (
                    signed_out.post(
                        PATH + "/confirm", json={"token": token}, headers=ORIGIN_HEADER
                    ).status_code
                    == 204
                )
                assert (
                    signed_out.post(
                        PATH + "/confirm", json={"token": token}, headers=ORIGIN_HEADER
                    ).status_code
                    == 400
                )
                assert (
                    signed_out.post(
                        PATH + "/request",
                        json={"username": username},
                        headers={
                            "Origin": "https://other.example.test",
                            "X-Forwarded-Host": "fortiwatch.example.test",
                        },
                    ).status_code
                    == 403
                )
                assert (
                    signed_out.post(
                        PATH + "/request", json={"username": username}, headers=ORIGIN_HEADER
                    ).status_code
                    == 202
                )
                with worker.begin() as conn:
                    conn.execute(text("SELECT public.resolve_local_reset_intake()"))
                assert (
                    deliver_managed_reset_one(worker, settings=opts, configured_origin=ORIGIN) == "ACCEPTED"
                )
                reset_token = _message_token(relay.messages[1], ADDRESS)
                invalid = signed_out.post(PATH + "/redeem", headers=ORIGIN_HEADER,
                                          json={"token": "A" * 43, "new_password": OLD})
                assert invalid.status_code == 400
                reused = signed_out.post(PATH + "/redeem", headers=ORIGIN_HEADER,
                                         json={"token": reset_token, "new_password": OLD})
                assert reused.status_code == 422 and reused.json() == {"error": {"code": "PASSWORD_REUSE"}}
                weak = "1234567890123456"
                blocked = signed_out.post(PATH + "/redeem", headers=ORIGIN_HEADER,
                                          json={"token": reset_token, "new_password": weak})
                assert blocked.status_code == 422
                assert blocked.json() == {"error": {"code": "PASSWORD_BLOCKED"}}
                assert weak not in blocked.text
                invalid_weak = signed_out.post(PATH + "/redeem", headers=ORIGIN_HEADER,
                                              json={"token": "B" * 43, "new_password": weak})
                assert invalid_weak.status_code == 400
                reply = signed_out.post(
                    PATH + "/redeem", json={"token": reset_token, "new_password": NEW}, headers=ORIGIN_HEADER
                )
                assert reply.status_code == 204
                assert "Set-Cookie" not in reply.headers
                assert reply.headers["Referrer-Policy"] == "no-referrer"
                assert (
                    signed_out.post(
                        PATH + "/redeem",
                        json={"token": reset_token, "new_password": NEW},
                        headers=ORIGIN_HEADER,
                    ).status_code
                    == 400
                )
            assert local.get("/auth/session").json()["authenticated"] is False
    # The normal app role, not database owner, authorizes the audit and password rotation.
    with app_engine.connect() as conn:
        assert not conn.scalar(
            text("SELECT has_function_privilege('public.resolve_local_reset_intake()', 'EXECUTE')")
        )


def test_limits_shared_across_connections_and_cap_account_network_global(http_setup):
    _, engine, _, auth, _, _, _, _ = http_setup
    with engine.begin() as conn:
        for _ in range(3):
            assert _limit(conn, auth.session_key, "request", "192.0.2.8", "one-account")
    with engine.begin() as conn:
        assert not _limit(conn, auth.session_key, "request", "192.0.2.9", "one-account")
    with engine.begin() as conn:
        count = sum(
            _limit(conn, auth.session_key, "request", f"2001:db8::{i}", f"ip-account{i}") for i in range(30)
        )
        assert count <= 15
    with engine.begin() as conn:
        total = sum(
            _limit(conn, auth.session_key, "request", f"2001:db8:{i}::1", f"global-account{i}")
            for i in range(230)
        )
        assert 130 <= total <= 160


def test_operator_recovery_fallback_and_verified_link_only(http_setup, worker, relay_module):  # noqa: F811
    owner, _, app, auth, tenant, principal, blocked, username = http_setup
    from fortiwatch.local_auth import verify_password
    from fortiwatch.local_recovery import start_enrollment, verify_enrollment
    with owner.begin() as conn:
        conn.execute(text("INSERT INTO msp_grants (principal_id, role) VALUES (:id, 'admin')"),
                     {"id": auth.principal_id})
    operator = complete_local_login(owner, auth.session_key, auth.principal_id, tenant)
    member = complete_local_login(owner, auth.session_key, principal, tenant)
    path = f"/api/system/accounts/{principal}"
    with TestClient(app, base_url=ORIGIN) as admin, TestClient(app, base_url=ORIGIN) as user:
        admin.cookies.set(COOKIE_NAME, operator.cookie)
        user.cookies.set(COOKIE_NAME, member.cookie)
        headers = {**ORIGIN_HEADER, "X-CSRF-Token": operator.csrf}
        assert admin.post(path + "/reset", headers=ORIGIN_HEADER).status_code == 403
        assert admin.post(f"/api/system/accounts/{blocked}/reset", headers=headers).status_code == 409
        profile = {"username": username, "expected_username": username, "comment": None,
                   "expected_comment": None, "recovery_email": ADDRESS, "expected_recovery_email": None}
        assert admin.put(path + "/profile", headers=headers, json=profile).status_code == 204
        _signal(worker)
        assert user.get(PATH).json()["email"] == ADDRESS
        assert user.get(PATH).json()["email_verified"] is False
        with owner.begin() as conn:
            conn.execute(text("INSERT INTO local_login_attempts(username, failures) VALUES (:name,100) "
                              "ON CONFLICT(username) DO UPDATE SET failures=100"), {"name": username})
        result = admin.post(path + "/reset", headers=headers)
        assert result.status_code == 200 and result.headers["Cache-Control"] == "no-store"
        otp = result.json()["temporary_password"]
        assert not user.get("/auth/session").json()["authenticated"]
        with owner.begin() as conn:
            row = conn.execute(text("SELECT password_hash, temporary_until FROM managed_local_accounts "
                                    "WHERE principal_id=:id"), {"id": principal}).one()
            assert row.temporary_until is not None and verify_password(otp, row.password_hash)
            assert not conn.scalar(text("SELECT EXISTS(SELECT 1 FROM local_recovery_addresses "
                                        "WHERE principal_id=:id)"), {"id": principal})
        assert user.post("/auth/local/login", headers=ORIGIN_HEADER,
                         json={"username": username, "password": otp}).json()["login_state"] == (
                             "PASSWORD_SETUP_REQUIRED"
                         )
        assert user.post("/auth/local/login", headers=ORIGIN_HEADER, json={
            "username": username, "password": otp, "new_password": NEW,
        }).status_code == 204
        with owner.begin() as conn:
            proof = start_enrollment(conn, principal=principal, current_password=NEW, email=ADDRESS,
                                     configured_origin=ORIGIN)
            assert proof is not None
            assert verify_enrollment(conn, principal=principal, token=proof.link.rsplit("/", 1)[1],
                                     tenant=tenant)
        assert admin.put(path + "/profile", headers=headers, json=profile).status_code == 409
        with owner.begin() as conn:
            conn.execute(text("UPDATE local_login_attempts SET failures=100 WHERE username=:name"),
                         {"name": username})
        reply = admin.post(path + "/reset", headers=headers)
        with owner.connect() as conn:
            assert conn.scalar(text("SELECT failures FROM local_login_attempts WHERE username=:name"),
                               {"name": username}) == 100
        assert reply.status_code == 202 and reply.json() == {"reset_requested": True}
        assert user.get("/auth/session").json()["authenticated"]
        with worker.begin() as conn:
            conn.execute(text("SELECT public.resolve_local_reset_intake()"))
        support, tls = relay_module
        with support._relay("starttls", tls) as relay:
            assert deliver_managed_reset_one(worker, settings=_settings(relay.server_address[1]),
                                             configured_origin=ORIGIN) == "ACCEPTED"
            reset_token = _message_token(relay.messages[0], ADDRESS)
            assert reset_token not in reply.text
        with TestClient(app, base_url=ORIGIN) as fresh:
            assert fresh.post(PATH + "/redeem", headers=ORIGIN_HEADER,
                              json={"token": reset_token, "new_password": OLD}).status_code == 204
        assert not user.get("/auth/session").json()["authenticated"]
        with owner.connect() as conn:
            assert conn.scalar(text("SELECT failures FROM local_login_attempts WHERE username=:name"),
                               {"name": username}) == 0


def test_managed_password_change_rotates_only_own_local_sessions(http_setup, worker):  # noqa: F811
    owner, _, app, auth, tenant, principal, blocked, username = http_setup
    from fortiwatch.local_auth import verify_password
    from fortiwatch.local_recovery import request_reset, start_enrollment, verify_enrollment
    from fortiwatch.sessions import CSRF_COOKIE_NAME

    with owner.begin() as conn:
        proof = start_enrollment(conn, principal=principal, current_password=OLD, email=ADDRESS,
                                 configured_origin=ORIGIN)
        assert proof is not None
        assert verify_enrollment(conn, principal=principal, token=proof.link.rsplit("/", 1)[1], tenant=tenant)
        reset = request_reset(conn, username=username, configured_origin=ORIGIN)
        assert reset is not None
        conn.execute(text("INSERT INTO msp_grants (principal_id, role) VALUES (:id, 'admin')"),
                     {"id": auth.principal_id})
    first = complete_local_login(owner, auth.session_key, principal, tenant)
    second = complete_local_login(owner, auth.session_key, principal, tenant)
    operator = complete_local_login(owner, auth.session_key, auth.principal_id, tenant)
    path = "/auth/local/password"
    _signal(worker)
    with (TestClient(app, base_url=ORIGIN) as user,
          TestClient(app, base_url=ORIGIN) as other,
          TestClient(app, base_url=ORIGIN) as admin):
        user.cookies.set(COOKIE_NAME, first.cookie, domain="fortiwatch.example.test", path="/")
        other.cookies.set(COOKIE_NAME, second.cookie, domain="fortiwatch.example.test", path="/")
        admin.cookies.set(COOKIE_NAME, operator.cookie, domain="fortiwatch.example.test", path="/")
        assert user.get("/auth/session").json()["can_change_password"] is True
        headers = {**ORIGIN_HEADER, "X-CSRF-Token": first.csrf}
        body = {"password": OLD, "new_password": NEW}
        assert user.post(path, headers=ORIGIN_HEADER, json=body).status_code == 403
        assert user.post(path, headers=headers, json={**body, "username": auth.username}).status_code == 400
        assert user.post(path, headers=headers,
                         json={**body, "password": "wrong-password"}).status_code == 401
        assert user.post(path, headers=headers, json={**body, "new_password": OLD}).status_code == 400
        weak = user.post(path, headers=headers, json={**body, "new_password": "1234567890123456"})
        assert weak.status_code == 422 and weak.json() == {"error": {"code": "PASSWORD_BLOCKED"}}
        assert user.get("/auth/session").json()["authenticated"]
        assert other.get("/auth/session").json()["authenticated"]
        result = user.post(path, headers=headers, json=body)
        assert result.status_code == 204
        assert user.cookies[COOKIE_NAME] != first.cookie
        assert user.cookies[CSRF_COOKIE_NAME] != first.csrf
        assert user.get("/auth/session").json()["authenticated"]
        assert not other.get("/auth/session").json()["authenticated"]
        assert admin.get("/auth/session").json()["authenticated"]
        assert other.post(path, headers={**ORIGIN_HEADER, "X-CSRF-Token": second.csrf},
                          json={"password": NEW, "new_password": OLD}).status_code == 403
        assert other.post(PATH + "/redeem", headers=ORIGIN_HEADER, json={
            "token": reset.link.rsplit("/", 1)[1], "new_password": OLD,
        }).status_code == 400
        assert other.post("/auth/local/login", headers=ORIGIN_HEADER,
                          json={"username": username, "password": OLD}).status_code == 401
        assert other.post("/auth/local/login", headers=ORIGIN_HEADER,
                          json={"username": username, "password": NEW}).status_code == 204
    with owner.begin() as conn:
        assert verify_password(NEW, conn.scalar(text(
            "SELECT password_hash FROM managed_local_accounts WHERE principal_id=:id"
        ), {"id": principal}))
        assert conn.scalar(text("SELECT verified_email FROM local_recovery_addresses WHERE principal_id=:id"),
                           {"id": principal}) == ADDRESS
        assert conn.scalar(text("SELECT count(*) FROM audit_events WHERE action='ACCOUNT_PASSWORD_CHANGED' "
                                "AND actor_id=:id AND object_id=:id"), {"id": principal}) == 1
