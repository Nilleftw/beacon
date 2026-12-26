"""One-time report preview/queue scope and isolated SMTP claim."""

import ssl
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from sqlalchemy import insert, text
from test_tenant_isolation import CSAF_RAW, CSAF_URL, tenant_context  # noqa:F401

from fortiwatch import report_mail
from fortiwatch.db import AuthSession
from fortiwatch.external_contacts import add_contact
from fortiwatch.findings import evaluate_asset
from fortiwatch.importer import import_csaf
from fortiwatch.inventory import AssetInput, authorize, create_asset, create_site
from fortiwatch.smtp_delivery import SMTPDeliveryError, SMTPSettings
from tests.test_smtp_delivery import _relay, _settings, tls_config  # noqa:F401

pytestmark = pytest.mark.integration
SETTINGS = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")


def setup_client(context, monkeypatch):
    owner, app, first, second, actor, (other, viewer) = context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    principals = {str(value.id): value for value in (actor, other, viewer)}
    sessions = {value.id: uuid4().hex * 2 for value in principals.values()}
    with owner.begin() as conn:
        for principal in principals.values():
            conn.execute(
                insert(AuthSession).values(
                    id_hash=sessions[principal.id],
                    principal_id=principal.id,
                    entra_tenant_id=UUID(int=0),
                    csrf_hash="a" * 64,
                    selected_customer_tenant_id=first,
                    expires_at=datetime.now(UTC) + timedelta(minutes=30),
                )
            )
    web = FastAPI()

    def scope(request: Request, *, write=False):
        if write and request.headers.get("X-CSRF-Token") != "valid":
            raise PermissionError
        return principals[request.headers["X-Actor"]], UUID(request.headers["X-Tenant"])

    @web.exception_handler(PermissionError)
    def denied(request, exc):
        return JSONResponse({"error": "denied"}, status_code=403)

    report_mail.install_routes(web, app, scope, lambda request: sessions[UUID(request.headers["X-Actor"])])
    monkeypatch.setattr(report_mail, "_require_smtp", lambda: None)
    # Use actual known affected inventory, with an out-of-scope customer device.
    for principal, tenant, private_name in [(actor, first, "scope-one.example.test"),
                                             (other, second, "scope-two.example.test")]:
        site = create_site(app, principal, tenant, "Private synthetic site")
        asset = create_asset(app, principal, tenant, AssetInput(
            site, private_name, "fortinet", "fortimanager", "7.4.9",
        ))
        evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
    return TestClient(web), sessions


def preview(client, headers, customer, recipient, kind="customer", locale="en", **extra):
    data = {
        "kind": kind,
        "vendor": "fortinet",
        "advisory_id": "FG-IR-26-247",
        "locale": locale,
        "recipient": recipient,
        **extra,
    }
    if customer:
        data["customer_id"] = str(customer)
    return client.post("/api/report-mail/preview?area=network", json=data, headers=headers)


def headers(actor, tenant):
    return {"X-Actor": str(actor.id), "X-Tenant": str(tenant), "X-CSRF-Token": "valid"}


def test_report_mail_preview_scope_idempotency_recipient_and_uncertain(
    tenant_context, monkeypatch, tls_config,  # noqa:F811
):
    owner, app, first, second, actor, (other, viewer) = tenant_context
    client, _ = setup_client(tenant_context, monkeypatch)
    own = headers(actor, first)
    with app.begin() as conn:
        authorize(conn, other, second)
        other_contact = add_contact(
            conn,
            second,
            other.id,
            {"name": "Other", "role": "CISO", "email": "foreign@example.test", "critical": True, "kev": True},
        )
        authorize(conn, actor, first)
        contact = add_contact(
            conn,
            first,
            actor.id,
            {
                "name": "Customer A",
                "role": "CISO",
                "email": "contact@example.test",
                "critical": True,
                "kev": True,
            },
        )
    with owner.begin() as conn:
        conn.execute(
            text(
                "UPDATE external_notification_contacts SET verified_at=clock_timestamp(),"
                "verification_status='VERIFIED' WHERE id IN (:own,:other)"
            ),
            {"own": contact, "other": other_contact},
        )
    listing = client.get("/api/report-mail/recipients", params={"customer_id": str(first)}, headers=own)
    assert listing.status_code == 200, listing.text
    assert listing.json()["items"] == [
        {"kind": "contact", "id": str(contact), "name": "Customer A", "email_masked": "c•••@example.test"}
    ]
    assert preview(client, own, first, {"contact_id": str(other_contact)}).status_code == 409
    assert preview(client, own, second, {"address": "x@example.test"}).status_code == 403
    assert preview(client, headers(viewer, first), first, {"address": "x@example.test"}).status_code == 403
    assert (
        preview(client, own, first, {"address": "x@example.test\r\nBcc: other@example.test"}).status_code
        == 422
    )
    assert preview(client, own, first, {"address": "x@example.test"}, html="injection").status_code == 422
    assert (
        preview(client, own, None, {"address": "x@example.test"}, kind="internal", locale="sv").status_code
        == 422
    )
    no_csrf = {key: value for key, value in own.items() if key != "X-CSRF-Token"}
    assert preview(client, no_csrf, first, {"address": "x@example.test"}).status_code == 403
    result = preview(client, own, first, {"address": "x@example.test"}, locale="sv")
    assert result.status_code == 200, result.text
    draft = result.json()
    assert draft["recipient"] == "x@example.test"
    assert "Sårbarhetsinformation" in draft["plain"] and "1 av 1 registrerad enhet" in draft["plain"]
    assert 'lang="sv"' in draft["html"] and 'src="data:image/png;base64,' in draft["html"]
    assert "FortiManager" in draft["html"] and "7.<wbr>4.<wbr>9" in draft["html"]
    for secret in ("scope-one.example.test", "scope-two.example.test", "Private synthetic site", str(second)):
        assert secret not in draft["html"] + draft["plain"]
    path = f"/api/report-mail/{draft['id']}"
    foreign = headers(other, second)
    assert client.post(path + "/send", json={}, headers=foreign).status_code == 404
    assert (
        client.post(path + "/send", json={"recipient": "foreign@example.test"}, headers=own).status_code
        == 422
    )
    queued = client.post(path + "/send", json={}, headers=own)
    assert queued.status_code == 202, queued.text
    assert client.post(path + "/send", json={}, headers=own).json()["status"] == "PENDING"
    server_context, client_context = tls_config
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_context)
    with _relay("starttls", server_context) as relay:
        assert report_mail.deliver_report_mail_one(owner, _settings(relay.server_address[1])) == "ACCEPTED"
        mime = BytesParser(policy=policy.default).parsebytes(relay.messages[0])
        sent_plain = mime.get_body(preferencelist=("plain",)).get_content().replace("\r\n", "\n").rstrip()
        sent_html = mime.get_body(preferencelist=("html",)).get_content().replace("\r\n", "\n").rstrip()
        assert mime["To"] == draft["recipient"]
        assert mime["Subject"] == draft["subject"]
        assert sent_plain == draft["plain"].rstrip()
        assert report_mail._preview_html(sent_html) == draft["html"].rstrip()
        assert any(part["Content-ID"] == "<beacon-wordmark>" for part in mime.walk())
        assert not mime["List-Unsubscribe"]
        assert report_mail.deliver_report_mail_one(owner, _settings(relay.server_address[1])) is None
    assert client.get(path, headers=own).json()["status"] == "ACCEPTED"
    with owner.begin() as conn:
        assert conn.execute(
            text("SELECT recipient,plain,html,session_hash FROM report_mail_jobs WHERE id=:id"),
            {"id": draft["id"]},
        ).one() == (None, None, None, None)
        assert (
            conn.scalar(
                text("SELECT count(*) FROM audit_events WHERE object_id=:id AND action LIKE 'REPORT_MAIL_%'"),
                {"id": draft["id"]},
            )
            == 2
        )
    selected = preview(client, own, first, {"contact_id": str(contact)}).json()
    with owner.begin() as conn:
        conn.execute(
            text(
                "UPDATE external_notification_contacts SET email='changed@example.test',"
                "address_version=gen_random_uuid() WHERE id=:contact"
            ),
            {"contact": contact},
        )
    assert client.post(f"/api/report-mail/{selected['id']}/send", json={}, headers=own).status_code == 409
    uncertain = preview(client, own, None, {"address": "internal@example.test"}, kind="internal").json()
    assert client.post(f"/api/report-mail/{uncertain['id']}/send", json={}, headers=own).status_code == 202

    def ambiguous(*_a, **_kw):
        raise SMTPDeliveryError("SMTP_TRANSPORT_FAILED", outcome="uncertain")

    assert report_mail.deliver_report_mail_one(owner, SETTINGS, ambiguous) == "UNCERTAIN"
    assert report_mail.deliver_report_mail_one(owner, SETTINGS, ambiguous) is None


def test_report_mail_claim_revocation_and_expiry(tenant_context, monkeypatch):  # noqa:F811
    owner, app, first, _, actor, _ = tenant_context
    client, sessions = setup_client(tenant_context, monkeypatch)
    own = headers(actor, first)
    draft = preview(client, own, first, {"address": "x@example.test"}).json()
    assert client.post(f"/api/report-mail/{draft['id']}/send", json={}, headers=own).status_code == 202
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM auth_sessions WHERE id_hash=:hash"), {"hash": sessions[actor.id]})
    assert (
        report_mail.deliver_report_mail_one(
            owner, SETTINGS, lambda *_a, **_kw: pytest.fail("revoked mail sent")
        )
        is None
    )
    with owner.begin() as conn:
        assert conn.execute(
            text("SELECT status,recipient,plain,html FROM report_mail_jobs WHERE id=:id"), {"id": draft["id"]}
        ).one() == ("CANCELLED", None, None, None)


def test_report_mail_notification_batch_viewer_and_atomic_recipient_validation(tenant_context, monkeypatch):  # noqa:F811
    owner, app, first, second, actor, (_, viewer) = tenant_context
    client, _ = setup_client(tenant_context, monkeypatch)
    own = headers(actor, first)
    with owner.begin() as conn:
        conn.execute(
            text("""
            INSERT INTO managed_local_accounts(principal_id,username,password_hash,roles)
            VALUES(:actor,:username,'synthetic',ARRAY['viewer']::varchar[])
            """),
            {"actor": viewer.id, "username": f"synthetic-{viewer.id.hex[:8]}"},
        )
        conn.execute(
            text("""
            INSERT INTO local_recovery_addresses(principal_id,verified_email,verified_at)
            VALUES(:actor,'reader@example.test',clock_timestamp())
            """),
            {"actor": viewer.id},
        )
    accounts = client.get("/api/report-mail/recipients", headers=own).json()["items"]
    assert str(viewer.id) not in {item["id"] for item in accounts}
    accounts = client.get(
        "/api/report-mail/recipients",
        headers=own,
        params={"purpose": "notification", "customer_id": str(first)},
    ).json()["items"]
    assert str(viewer.id) in {item["id"] for item in accounts}

    def batch(addresses, customer=first):
        payload = {
            "kind": "notification",
            "locale": "en",
            "vendor": "fortinet",
            "advisory_id": "FG-IR-26-247",
            "recipients": addresses,
        }
        if customer:
            payload["customer_id"] = str(customer)
        return client.post("/api/report-mail/preview?area=network", headers=own, json=payload)

    assert batch([{"address": "X@example.test"}, {"address": "x@example.test"}]).status_code == 422
    assert batch([{"address": f"x{i}@example.test"} for i in range(11)]).status_code == 422
    assert batch([{"address": "x@example.test"}], customer=second).status_code == 403
    result = batch([{"address": "x@example.test"}, {"account_id": str(viewer.id)}])
    assert result.status_code == 200, result.text
    value = result.json()
    assert {item["recipient"] for item in value["items"]} == {"x@example.test", "reader@example.test"}
    assert "Devices currently running affected software: 1" in value["plain"]
    assert "FortiManager" in value["html"] and "7.4.9" in value["html"]
    assert "Unsubscribe" not in value["plain"] + value["html"]
    assert "scope-two.example.test" not in value["plain"] + value["html"]
    assert "Work remaining" not in value["plain"] + value["html"]
    assert (
        client.post(f"/api/report-mail/{value['items'][0]['id']}/send", headers=own, json={}).status_code
        == 422
    )
    # Revoke the verified account after preview; the batch must not partially queue.
    with owner.begin() as conn:
        conn.execute(
            text(
                "UPDATE local_recovery_addresses SET verified_at=NULL,verified_email=NULL "
                "WHERE principal_id=:id"
            ),
            {"id": viewer.id},
        )
    response = client.post("/api/report-mail/batch-send", headers=own, json={"batch_id": value["batch_id"]})
    assert response.status_code == 409, response.text
    with owner.connect() as conn:
        assert (
            conn.scalar(
                text("SELECT count(*) FROM report_mail_jobs WHERE batch_id=:batch AND status='PENDING'"),
                {"batch": value["batch_id"]},
            )
            == 0
        )
    ready = batch([{"address": "x@example.test"}, {"address": "y@example.test"}], customer=None).json()
    response = client.post("/api/report-mail/batch-send", headers=own, json={"batch_id": ready["batch_id"]})
    assert response.status_code == 202, response.text
    assert all(row["status"] == "PENDING" for row in response.json()["items"])
    assert (
        client.post(
            "/api/report-mail/batch-send", headers=own, json={"batch_id": ready["batch_id"]}
        ).status_code
        == 202
    )
    messages = []
    for _ in range(2):
        assert (
            report_mail.deliver_report_mail_one(owner, SETTINGS, lambda _, **kw: messages.append(kw))
            == "ACCEPTED"
        )
    assert report_mail.deliver_report_mail_one(owner, SETTINGS, lambda _, **kw: messages.append(kw)) is None
    assert {m["recipients"][0] for m in messages} == {"x@example.test", "y@example.test"}
    assert len({m["message_id"] for m in messages}) == 2
    assert all(m["body"] == ready["plain"] and report_mail._preview_html(m["html_body"]) == ready["html"]
               for m in messages)
    assert all(client.get(f"/api/report-mail/{row['id']}", headers=own).json()["status"] == "ACCEPTED"
               for row in ready["items"])
