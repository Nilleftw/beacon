"""Private bootstrap recovery browser boundary against synthetic PostgreSQL and verified TLS."""

import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, text
from test_bootstrap_credential import HEADERS, NEW, OLD, ORIGIN, _login, cutover  # noqa: F401
from test_local_recovery_mail import _recovery_plain, _settings, relay_module, worker  # noqa: F401

from fortiwatch.auth_api import AuthApiSettings, create_auth_app
from fortiwatch.bootstrap_credential import activate_cutover, begin_cutover
from fortiwatch.db import AuthSession
from fortiwatch.local_auth_api import LocalAuthApiSettings, create_local_auth_app
from fortiwatch.local_recovery_mail import deliver_bootstrap_enrollment_one, deliver_bootstrap_reset_one
from fortiwatch.sessions import COOKIE_NAME, _digest, complete_local_login

pytestmark = pytest.mark.integration
PATH = "/auth/local/recovery"
EMAIL = "protected-http-reset@example.test"
RECOVERED = "fixture-bootstrap-http-reset-password"


def _signal(delivery_worker, origin):
    with delivery_worker.begin() as conn:
        conn.execute(text("SELECT public.signal_bootstrap_recovery_worker(:origin)"), {"origin": origin})


@pytest.mark.parametrize("mode", ["local", "hybrid"])
def test_protected_http_requires_active_binding_and_tls(cutover, worker, relay_module, mode):  # noqa: F811
    owner, _, url, before, entra, backup = cutover
    viewer_cookie = secrets.token_urlsafe(32)
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE bootstrap_recovery_worker_signal, local_recovery_worker_signal, "
                          "bootstrap_reset_intake, bootstrap_reset_mail_job, bootstrap_enrollment_mail_job, "
                          "bootstrap_recovery_challenges, bootstrap_recovery_address, "
                          "local_recovery_rate_windows"))
        conn.execute(insert(AuthSession).values(
            id_hash=_digest(before.session_key, viewer_cookie), csrf_hash="fixture",
            principal_id=entra.viewer_id, entra_tenant_id=entra.tenant_id,
            selected_customer_tenant_id=before.customer_tenant_id,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        ))
        cut = begin_cutover(conn, before, mode=mode, verified_backup_id=backup, current_password=OLD,
                            new_password=NEW)
    auth = replace(before, password_hash=cut.marker, bootstrap_database_credential=True)

    def app(origin=ORIGIN):
        if mode == "local":
            return create_local_auth_app(LocalAuthApiSettings(url, auth, origin))
        return create_auth_app(AuthApiSettings("production", url, replace(entra, emergency=auth), origin))

    def test_browser(backend):
        return TestClient(backend, base_url=ORIGIN, client=("198.51.100.40", 4455))

    with test_browser(app("https://unrelated.example.test")) as mismatch:
        assert mismatch.get(PATH).status_code == 404
    with test_browser(app()) as anonymous:
        _signal(worker, ORIGIN)
        assert anonymous.get(PATH).json() == {"available": False}
        pending = complete_local_login(owner, auth.session_key, auth.principal_id, auth.customer_tenant_id)
        with test_browser(app()) as pending_session:
            pending_session.cookies.set(COOKIE_NAME, pending.cookie)
            assert pending_session.get(PATH).json() == {"available": False}
        with owner.begin() as conn:
            activate_cutover(conn, auth, mode=mode, verified_backup_id=backup)
        _signal(worker, "https://unrelated.example.test")
        assert anonymous.get(PATH).json() == {"available": False}
        _signal(worker, ORIGIN)
        assert anonymous.get(PATH).json() == {"available": True}
        assert anonymous.post(PATH + "/request", json={"username": auth.username}).status_code == 403
        assert _login(anonymous, auth.username, OLD).status_code == 401
    first = complete_local_login(owner, auth.session_key, auth.principal_id, auth.customer_tenant_id)
    headers = {**HEADERS, "X-CSRF-Token": first.csrf}
    support, tls = relay_module
    with support._relay("starttls", tls) as relay:
        smtp = _settings(relay.server_address[1])
        with test_browser(app()) as setup:
            setup.cookies.set(COOKIE_NAME, first.cookie)
            capability = setup.get(PATH)
            assert capability.json() == {"available": True, "can_enroll": True}
            assert capability.headers["Cache-Control"] == "no-store"
            assert capability.headers["Referrer-Policy"] == "no-referrer"
            _signal(worker, "https://unrelated.example.test")
            assert setup.get(PATH).json() == {"available": False}
            _signal(worker, ORIGIN)
            body = {"email": EMAIL, "current_password": NEW}
            assert setup.post(PATH + "/enroll", headers=HEADERS, json=body).status_code == 403
            accepted = setup.post(PATH + "/enroll", headers=headers, json=body)
            assert accepted.status_code == 202
            assert accepted.json() == {"accepted": True}
            assert (
                deliver_bootstrap_enrollment_one(worker, settings=smtp, configured_origin=ORIGIN)
                == "ACCEPTED"
            )
            verify = _recovery_plain(BytesParser(policy=policy.default).parsebytes(relay.messages[-1]))
            verify_token = verify.split("/#/local-recovery/verify/", 1)[1].strip()
            with test_browser(app()) as other:
                result = other.post(PATH + "/confirm", headers=HEADERS, json={"token": verify_token})
                assert result.status_code == 204
                assert other.post(PATH + "/confirm", headers=HEADERS,
                                  json={"token": verify_token}).status_code == 400
        with test_browser(app()) as anonymous:
            for name in ("ambiguous-synthetic", auth.username):
                request = anonymous.post(PATH + "/request", headers=HEADERS, json={"username": name})
                assert request.status_code == 202 and request.json() == {"accepted": True}
            outcomes = [deliver_bootstrap_reset_one(worker, settings=smtp, configured_origin=ORIGIN)
                        for _ in range(2)]
            assert outcomes.count("ACCEPTED") == outcomes.count(None) == 1
        assert len(relay.messages) == 2
        reset = _recovery_plain(BytesParser(policy=policy.default).parsebytes(relay.messages[-1]))
        token = reset.split("/#/local-recovery/reset/", 1)[1].strip()
        assert all(secure for secure, verb in relay.transcript if verb in {b"MAIL", b"RCPT", b"DATA"})

    with test_browser(app()) as fresh:
        reused = fresh.post(PATH + "/redeem", headers=HEADERS, json={"token": token, "new_password": NEW})
        assert reused.status_code == 422 and reused.json() == {"error": {"code": "PASSWORD_REUSE"}}
        blocked = fresh.post(PATH + "/redeem", headers=HEADERS,
                             json={"token": token, "new_password": "1234567890123456"})
        assert blocked.status_code == 422 and blocked.json() == {"error": {"code": "PASSWORD_BLOCKED"}}

    def redeem(_):
        with test_browser(app()) as anonymous:
            result = anonymous.post(PATH + "/redeem", headers=HEADERS,
                                    json={"token": token, "new_password": RECOVERED})
            assert not result.cookies
            return result.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(redeem, range(2))) == [204, 400]
    with test_browser(app()) as restarted:
        assert _login(restarted, auth.username, NEW).status_code == 401
        assert _login(restarted, auth.username, RECOVERED).status_code == 204
    with test_browser(app()) as revoked:
        revoked.cookies.set(COOKIE_NAME, first.cookie)
        assert not revoked.get("/auth/session").json()["authenticated"]
    if mode == "hybrid":
        with test_browser(app()) as unaffected:
            unaffected.cookies.set(COOKIE_NAME, viewer_cookie)
            assert unaffected.get("/auth/session").json()["authenticated"]
            assert unaffected.get(PATH).json() == {"available": True}
            assert unaffected.post(PATH + "/enroll", headers=HEADERS,
                                   json={"email": EMAIL, "current_password": RECOVERED}).status_code == 403
