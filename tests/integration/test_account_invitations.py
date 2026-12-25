"""Disposable PostgreSQL, actual HTTP and loopback TLS invitation lifecycle."""

import base64
import os
import secrets
from email import policy
from email.parser import BytesParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from test_local_recovery_boundary import ORIGIN
from test_local_recovery_boundary import accounts as recovery_accounts  # noqa: F401
from test_local_recovery_http import ORIGIN_HEADER, PATH, _signal, http_setup  # noqa: F401
from test_local_recovery_mail import _message_token, _settings, relay_module, worker  # noqa: F401

from fortiwatch.account_invitations import deliver_invitation_one
from fortiwatch.sessions import COOKIE_NAME, complete_local_login
from fortiwatch.smtp_delivery import SMTPDeliveryError

pytestmark = pytest.mark.integration


def test_invitation_http_and_mime_single_use(http_setup, worker, relay_module):  # noqa: F811
    owner, _, app, auth, tenant, principal, _, _ = http_setup
    with owner.begin() as conn:
        conn.execute(
            text("INSERT INTO msp_grants (principal_id,role) VALUES (:id,'admin')"), {"id": auth.principal_id}
        )
    operator = complete_local_login(owner, auth.session_key, auth.principal_id, tenant)
    member = complete_local_login(owner, auth.session_key, principal, tenant)
    headers = {**ORIGIN_HEADER, "X-CSRF-Token": operator.csrf}
    address = "invite-recipient@example.test"
    username = "invite-" + secrets.token_hex(4)
    password = "synthetic-invited-user-password-841"
    form = {"username": username, "recovery_email": address, "role": "technician"}
    with TestClient(app, base_url=ORIGIN) as admin, TestClient(app, base_url=ORIGIN) as user:
        admin.cookies.set(COOKIE_NAME, operator.cookie)
        user.cookies.set(COOKIE_NAME, member.cookie)
        url = "/api/system/accounts/invite"
        assert admin.post(url, json=form, headers=ORIGIN_HEADER).status_code == 403
        response = admin.post(url, json=form, headers=headers)
        assert (
            response.status_code == 409
            and response.json()["detail"]["code"] == "ACCOUNT_RECOVERY_UNAVAILABLE"
        )
        _signal(worker)
        assert (
            user.post(url, json=form, headers={**ORIGIN_HEADER, "X-CSRF-Token": member.csrf}).status_code
            == 403
        )
        response = admin.post(url, json=form, headers=headers)
        assert response.status_code == 201, response.text
        identifier = response.json()["id"]
        assert set(response.json()) == {"invitation_requested", "id"}
        account_url = "/api/system/accounts/" + identifier
        assert admin.post(account_url + "/reset", headers=headers).status_code == 409
        with owner.begin() as conn:
            record = conn.execute(
                text(
                    "SELECT password_hash,temporary_until,roles FROM managed_local_accounts "
                    "WHERE principal_id=:id"
                ),
                {"id": identifier},
            ).one()
            assert record.password_hash == "!" and record.temporary_until is not None
            assert record.roles == ["technician"]
            from uuid import UUID

            from sqlalchemy import select

            from fortiwatch.inventory import global_role, managed_account_access

            assert not conn.scalar(select(managed_account_access(UUID(identifier))))
            assert conn.scalar(select(global_role(UUID(identifier)))) is None
            assert (
                conn.scalar(
                    text("SELECT count(*) FROM local_recovery_addresses WHERE principal_id=:id"),
                    {"id": identifier},
                )
                == 0
            )
        with pytest.raises(ProgrammingError), worker.connect() as conn:
            conn.execute(text("SELECT * FROM account_invitations"))
        support, tls = relay_module
        with support._relay("starttls", tls) as relay:
            assert (
                deliver_invitation_one(
                    worker, settings=_settings(relay.server_address[1]), configured_origin=ORIGIN
                )
                == "ACCEPTED"
            )
            assert (
                deliver_invitation_one(
                    worker, settings=_settings(relay.server_address[1]), configured_origin=ORIGIN
                )
                is None
            )
            assert len(relay.messages) == 1
            first = _message_token(relay.messages[0], address)
            received = BytesParser(policy=policy.default).parsebytes(relay.messages[0])
            assert username in received.get_body(preferencelist=("plain",)).get_content()
            assert username in received.get_body(preferencelist=("html",)).get_content()
            assert first not in response.text
            preview = os.environ.get("BEACON_SYNTHETIC_INVITE_PREVIEW")
            if preview:
                mime = BytesParser(policy=policy.default).parsebytes(relay.messages[0])
                html = (
                    mime.get_body(preferencelist=("html",))
                    .get_content()
                    .replace(first, "synthetic-preview-only")
                    .replace(username, "demo-technician")
                )
                logo = next(part for part in mime.walk() if part["Content-ID"] == "<beacon-wordmark>")
                image = base64.b64encode(logo.get_payload(decode=True)).decode()
                Path(preview).write_text(
                    html.replace("cid:beacon-wordmark", "data:image/png;base64," + image)
                )
        assert admin.post(account_url + "/resend-invitation", headers=headers).status_code == 409
        with owner.begin() as conn:
            conn.execute(
                text(
                    "UPDATE account_invitations SET requested_at=now()-interval '2m' WHERE principal_id=:id"
                ),
                {"id": identifier},
            )
        assert admin.post(account_url + "/resend-invitation", headers=headers).status_code == 202
        with support._relay("starttls", tls) as relay:
            assert (
                deliver_invitation_one(
                    worker, settings=_settings(relay.server_address[1]), configured_origin=ORIGIN
                )
                == "ACCEPTED"
            )
            latest = _message_token(relay.messages[0], address)
        with owner.begin() as conn:
            assert (
                conn.scalar(
                    text(
                        "SELECT expires_at BETWEEN now()+interval '23 hours 59 minutes' AND "
                        "now()+interval '24 hours 1 minute' FROM account_invitations WHERE principal_id=:id"
                    ),
                    {"id": identifier},
                )
                is True
            )
        assert latest != first
        with TestClient(app, base_url=ORIGIN, client=("192.0.2.15", 5001)) as recipient:

            def redeem(token, pw=password, origin=ORIGIN):
                return recipient.post(
                    PATH + "/invite", json={"token": token, "new_password": pw}, headers={"Origin": origin}
                )

            assert (
                recipient.post(
                    "/auth/local/login",
                    json={"username": username, "password": password},
                    headers=ORIGIN_HEADER,
                ).status_code
                == 401
            )
            assert redeem(first).status_code == 400
            assert redeem("A" * 43).status_code == 400
            assert redeem(latest, origin="https://other.example.test").status_code == 403
            bad = redeem(latest, "1234567890123456")
            assert bad.status_code == 422 and bad.json()["error"]["code"] == "PASSWORD_BLOCKED"
            assert redeem(latest).status_code == 204
            assert not recipient.get("/auth/session").json()["authenticated"]
            assert redeem(latest).status_code == 400
            assert (
                recipient.post(
                    "/auth/local/login",
                    json={"username": username, "password": password},
                    headers=ORIGIN_HEADER,
                ).status_code
                == 204
            )
            assert recipient.get(PATH).json()["email_verified"] is True
        assert admin.post(account_url + "/resend-invitation", headers=headers).status_code == 409
        with owner.begin() as conn:
            assert (
                conn.scalar(
                    text("SELECT status FROM account_invitations WHERE principal_id=:id"), {"id": identifier}
                )
                == "REDEEMED"
            )
            assert (
                conn.scalar(
                    text("SELECT digest IS NULL FROM account_invitations WHERE principal_id=:id"),
                    {"id": identifier},
                )
                is True
            )
            assert (
                conn.scalar(
                    text("SELECT verified_email FROM local_recovery_addresses WHERE principal_id=:id"),
                    {"id": identifier},
                )
                == address
            )
            assert (
                conn.scalar(
                    text(
                        "SELECT count(*) FROM audit_events WHERE object_id=:id AND "
                        "action='ACCOUNT_INVITATION_REDEEMED'"
                    ),
                    {"id": identifier},
                )
                == 1
            )
        fallback = admin.post(
            "/api/system/accounts", json={"username": "otp-" + secrets.token_hex(4)}, headers=headers
        )
        assert fallback.status_code == 201 and fallback.json().get("temporary_password")


def test_invite_revoke_expiry_address_change_and_uncertain(http_setup, worker, relay_module):  # noqa: F811
    owner, _, app, auth, tenant, _, _, _ = http_setup
    with owner.begin() as conn:
        conn.execute(
            text("INSERT INTO msp_grants (principal_id,role) VALUES (:id,'admin')"), {"id": auth.principal_id}
        )
    operator = complete_local_login(owner, auth.session_key, auth.principal_id, tenant)
    _signal(worker)
    headers = {**ORIGIN_HEADER, "X-CSRF-Token": operator.csrf}
    address = "pending@example.test"
    support, tls = relay_module
    with TestClient(app, base_url=ORIGIN) as admin, TestClient(app, base_url=ORIGIN) as recipient:
        admin.cookies.set(COOKIE_NAME, operator.cookie)
        for action in ("revoke", "expire", "address", "block", "remove", "uncertain"):
            username = "pending-" + secrets.token_hex(4)
            response = admin.post(
                "/api/system/accounts/invite",
                headers=headers,
                json={"username": username, "role": "viewer", "recovery_email": address},
            )
            assert response.status_code == 201, response.text
            identifier = response.json()["id"]
            path = "/api/system/accounts/" + identifier
            if action == "uncertain":
                captured = []

                def uncertain(*args, **kwargs):
                    captured.append(kwargs["body"].strip().rsplit("/", 1)[-1])
                    raise SMTPDeliveryError("SMTP_TEMPORARY", outcome="uncertain")

                assert (
                    deliver_invitation_one(
                        worker, settings=_settings(587), configured_origin=ORIGIN, sender=uncertain
                    )
                    == "UNCERTAIN"
                )
                assert (
                    deliver_invitation_one(
                        worker, settings=_settings(587), configured_origin=ORIGIN, sender=uncertain
                    )
                    is None
                )
                token = captured[0]
            else:
                with support._relay("starttls", tls) as relay:
                    assert (
                        deliver_invitation_one(
                            worker, settings=_settings(relay.server_address[1]), configured_origin=ORIGIN
                        )
                        == "ACCEPTED"
                    )
                    token = _message_token(relay.messages[0], address)
            if action == "revoke":
                assert admin.post(path + "/cancel-invitation", headers=headers).status_code == 204
            elif action == "expire":
                with owner.begin() as conn:
                    conn.execute(
                        text(
                            "UPDATE account_invitations SET expires_at=now()-interval '1m' "
                            "WHERE principal_id=:id"
                        ),
                        {"id": identifier},
                    )
            elif action == "address":
                assert (
                    admin.put(
                        path + "/profile",
                        headers=headers,
                        json={
                            "username": username,
                            "expected_username": username,
                            "comment": None,
                            "expected_comment": None,
                            "recovery_email": "changed@example.test",
                            "expected_recovery_email": address,
                        },
                    ).status_code
                    == 204
                )
            elif action == "block":
                assert admin.post(path + "/block", headers=headers).status_code == 204
            elif action == "remove":
                assert (
                    admin.post(path + "/remove", headers=headers, json={"username": username}).status_code
                    == 204
                )
            result = recipient.post(
                PATH + "/invite",
                headers=ORIGIN_HEADER,
                json={"token": token, "new_password": "synthetic-redeemed-invite-password"},
            )
            assert result.status_code == (204 if action == "uncertain" else 400), result.text
