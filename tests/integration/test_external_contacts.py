"""External notification consent and tenant privacy against disposable PostgreSQL."""
# ruff: noqa: F811

import json
import os
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, insert, text
from sqlalchemy.exc import DBAPIError
from test_tenant_isolation import CSAF_RAW, CSAF_URL, ROOT, tenant_context  # noqa: F401

from fortiwatch.api import ApiSettings, create_app
from fortiwatch.db import MspGrant
from fortiwatch.external_contacts import (
    add_contact,
    deliver_external_alert_one,
    deliver_verification_one,
    list_contacts,
    redeem_token,
    request_verification,
    update_contact,
)
from fortiwatch.finding_alerts import deliver_finding_alert_one, stage_digest
from fortiwatch.findings import evaluate_asset
from fortiwatch.importer import import_csaf
from fortiwatch.inventory import AssetInput, authorize, create_asset, create_site
from fortiwatch.kev import KEV_URL
from fortiwatch.kev_db import import_kev
from fortiwatch.smtp_delivery import SMTPDeliveryError, SMTPSettings
from tests.test_smtp_delivery import tls_config  # noqa: F401

pytestmark = pytest.mark.integration
ORIGIN = "https://beacon.example.test"
SETTINGS = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")


def message_token(message):
    return message["body"].strip().rsplit("/", 1)[1]


def add(conn, tenant, actor, address):
    return add_contact(
        conn,
        tenant,
        actor,
        {"name": "Synthetic contact", "role": "CISO", "email": address, "critical": True, "kev": True},
    )


def change(conn, tenant, actor, identifier, **values):
    return update_contact(
        conn,
        tenant,
        actor,
        identifier,
        {
            "name": "Synthetic contact",
            "role": "CISO",
            "critical": True,
            "kev": True,
            "enabled": True,
            **values,
        },
    )


def test_external_contact_consent_scope_and_digest(tenant_context):  # noqa: F811
    owner, app, tenant, other, principal, (other_principal, _) = tenant_context
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        one = add(conn, tenant, principal.id, "one@example.test")
        two = add(conn, tenant, principal.id, "two@example.test")
        unconfirmed = add(conn, tenant, principal.id, "unconfirmed@example.test")
        request_verification(conn, tenant, principal.id, one)
        request_verification(conn, tenant, principal.id, two)
        masked = list_contacts(conn, tenant)["items"]
        assert len(masked) == 3 and all(not row["verified"] and not row["enabled"] for row in masked)
        assert all("one@example.test" not in str(row) for row in masked)
        with pytest.raises(ValueError):
            change(conn, tenant, principal.id, unconfirmed)
    with app.begin() as conn:
        authorize(conn, other_principal, other)
        foreign = add(conn, other, other_principal.id, "foreign@example.test")
        assert [row["id"] for row in list_contacts(conn, other)["items"]] == [foreign]
        with pytest.raises(LookupError):
            request_verification(conn, other, other_principal.id, one)
    messages = []

    def relay(*_a, **kw):
        messages.append(kw)

    assert deliver_verification_one(owner, None, ORIGIN, relay) is None
    assert deliver_verification_one(owner, SETTINGS, ORIGIN, relay) == "ACCEPTED"
    assert deliver_verification_one(owner, SETTINGS, ORIGIN, relay) == "ACCEPTED"
    assert deliver_verification_one(owner, SETTINGS, ORIGIN, relay) is None
    assert {m["recipients"][0] for m in messages} == {"one@example.test", "two@example.test"}
    for m in messages:
        assert "Synthetic Customer" not in m["body"] and "CISO" not in m["body"]
        assert "#/contact-notifications/verify/" in m["body"]
        assert "cid:beacon-wordmark" in m["html_body"]
        token = message_token(m)
        with owner.connect() as conn:
            assert (
                conn.scalar(
                    text("SELECT count(*) FROM external_notification_tokens WHERE digest=:token"),
                    {"token": token},
                )
                == 0
            )
        with app.begin() as conn:
            assert redeem_token(conn, token, "verify")
            assert not redeem_token(conn, token, "verify")
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = "CVE-2026-126232"
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal, tenant, "Synthetic private site")
    foreign_site = create_site(app, other_principal, other, "Synthetic other site")

    def assess(customer, actor, site_id, name):
        asset = create_asset(
            app, actor, customer, AssetInput(site_id, name, "fortinet", "fortimanager", "7.4.9")
        )
        evaluate_asset(app, actor, customer, asset, "fortinet", "FG-IR-26-247")
        return asset

    assess(tenant, principal, site, "before-opt-in.example.test")
    assert stage_digest(app, principal, tenant) == 0
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        change(conn, tenant, principal.id, one)
        change(conn, tenant, principal.id, two)
    assess(tenant, principal, site, "private-host.example.test")
    assess(other, other_principal, foreign_site, "foreign-host.example.test")
    assert stage_digest(app, principal, tenant) == 2
    assert stage_digest(app, other_principal, other) == 0
    assert deliver_finding_alert_one(owner, SETTINGS, relay) is None
    messages.clear()
    assert deliver_external_alert_one(owner, SETTINGS, ORIGIN, relay) == "ACCEPTED"
    assert deliver_external_alert_one(owner, SETTINGS, ORIGIN, relay) == "ACCEPTED"
    assert deliver_external_alert_one(owner, SETTINGS, ORIGIN, relay) is None
    assert {m["recipients"][0] for m in messages} == {"one@example.test", "two@example.test"}
    for m in messages:
        assert "Synthetic Customer A" in m["body"] and "Synthetic Customer B" not in m["body"]
        assert "CVE-2026-126232" in m["body"]
        assert "FortiManager 7.4.9" in m["body"]
        assert "Synthetic RADIUS certificate validation example" in m["body"]
        assert "FortiManager 7.4.9" in m["html_body"]
        assert "private-host" not in m["body"] and "foreign-host" not in m["body"]
        assert "private site" not in m["body"]
        assert "#/contact-notifications/unsubscribe/" in m["body"]
        assert m["html_body"].count("#/contact-notifications/unsubscribe/") == 1
        assert ">Unsubscribe</a> from vulnerability notifications." in m["html_body"]
    token = message_token(next(m for m in messages if m["recipients"] == ["one@example.test"]))
    with app.begin() as conn:
        assert redeem_token(conn, token, "unsubscribe")
        assert not redeem_token(conn, token, "unsubscribe")
        authorize(conn, principal, tenant)
        with pytest.raises(ValueError):
            change(conn, tenant, principal.id, one)
    with owner.begin() as conn:
        conn.execute(text("UPDATE external_notification_contacts SET next_digest_at=clock_timestamp()"))
    assess(tenant, principal, site, "second-private-host.example.test")
    assert stage_digest(app, principal, tenant) == 1
    # Address change cancels pending old-address digest and requires new confirmation.
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        change(conn, tenant, principal.id, two, email="replacement@example.test", enabled=False)
    assert deliver_external_alert_one(owner, SETTINGS, ORIGIN, relay) is None
    with owner.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM finding_alert_jobs WHERE status='CANCELLED'")) == 1


def test_http_permissions_expiry_resend_and_isolated_worker(tenant_context, monkeypatch):  # noqa: F811
    owner, app, tenant, other, principal, (other_principal, viewer) = tenant_context
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=principal.id, role="admin"))
    url = os.environ["FORTIWATCH_APP_DATABASE_URL"]
    path = "/api/settings/notification-contacts"
    query = "?workspace_id=" + str(tenant)
    body = {
        "name": "Synthetic CISO",
        "role": "CISO",
        "email": "recipient@example.test",
        "critical": True,
        "kev": False,
    }
    monkeypatch.setenv("FW_LOCAL_RECOVERY_ORIGIN", ORIGIN)
    monkeypatch.setattr("fortiwatch.external_contacts.diagnostic_worker_ready", lambda: True)
    monkeypatch.setattr("fortiwatch.external_contacts.load_smtp_settings", lambda _: SETTINGS)
    with TestClient(create_app(ApiSettings("development", True, url, tenant, principal.id))) as client:
        response = client.post(path + query, json=body)
        assert response.status_code == 200
        item = response.json()["items"][0]
        contact = item["id"]
        assert item["email_masked"] == "r•••@example.test" and not item["enabled"]
        assert client.post(path + query, json=body).status_code == 409
        assert (
            client.post(
                path + query, json={**body, "email": "attacker@example.test\r\nBcc: other@example.test"}
            ).status_code
            == 422
        )
        assert item["verification_status"] == "PENDING"
        assert client.post(path + "/" + contact + "/verify" + query).status_code == 422
        assert (
            client.put(
                path + "/" + contact + query,
                json={"name": "CISO", "role": "", "critical": True, "kev": False, "enabled": True},
            ).status_code
            == 422
        )
    with TestClient(create_app(ApiSettings("development", True, url, other, other_principal.id))) as client:
        assert client.get(path + query).status_code == 403
        assert client.post(path + "/" + contact + "/verify" + query).status_code == 403
    with TestClient(create_app(ApiSettings("development", True, url, tenant, viewer.id))) as client:
        assert client.get(path + query).status_code == 403
        assert client.put(path + "/" + contact + query, json=body).status_code == 403

    role = "external_worker_" + uuid4().hex[:12]
    with owner.begin() as conn:
        conn.execute(text(f"CREATE ROLE {role} NOLOGIN"))
        conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
        for signature in (
            "claim_external_verification(text)",
            "claim_external_verification_priorities(text)",
            "finish_external_verification(uuid,uuid,uuid,text)",
            "claim_external_finding_alert(text)",
            "finish_finding_alert(uuid,uuid,text)",
        ):
            conn.execute(text(f"GRANT EXECUTE ON FUNCTION {signature} TO {role}"))
    worker = create_engine(owner.url)

    @event.listens_for(worker, "connect")
    def set_role(dbapi_conn, _):
        dbapi_conn.execute(f"SET ROLE {role}")
        dbapi_conn.commit()

    try:
        for table in ("external_notification_contacts", "external_notification_tokens", "finding_alert_jobs"):
            with pytest.raises(DBAPIError), worker.connect() as conn:
                conn.execute(text(f"SELECT * FROM {table}"))
        messages = []

        def unclear(*args, **kwargs):
            messages.append(kwargs)
            raise SMTPDeliveryError("UNCERTAIN", outcome="uncertain")

        assert deliver_verification_one(worker, SETTINGS, ORIGIN, unclear) == "UNCERTAIN"
        assert deliver_verification_one(worker, SETTINGS, ORIGIN, unclear) is None
        old_token = message_token(messages[0])
        with owner.begin() as conn:
            conn.execute(
                text(
                    "UPDATE external_notification_contacts SET "
                    "verification_requested_at=clock_timestamp()-interval '16 minutes'"
                )
            )
        with TestClient(create_app(ApiSettings("development", True, url, tenant, principal.id))) as client:
            assert client.post(path + "/" + contact + "/verify" + query).status_code == 200
        assert (
            deliver_verification_one(worker, SETTINGS, ORIGIN, lambda *_a, **kw: messages.append(kw))
            == "ACCEPTED"
        )
        new_token = message_token(messages[-1])
        with TestClient(create_app(ApiSettings("development", True, url, tenant, viewer.id))) as anonymous:
            assert (
                anonymous.post(
                    "/api/public/notification-contacts/verify", json={"token": old_token}
                ).status_code
                == 422
            )
            assert (
                anonymous.get("/api/public/notification-contacts/verify?token=" + new_token).status_code
                == 405
            )
            assert (
                anonymous.post(
                    "/api/public/notification-contacts/verify", json={"token": new_token}
                ).status_code
                == 204
            )
            assert (
                anonymous.post(
                    "/api/public/notification-contacts/verify", json={"token": new_token}
                ).status_code
                == 422
            )
        # Same-address edit does not invalidate consent.
        with app.begin() as conn:
            authorize(conn, principal, tenant)
            change(conn, tenant, principal.id, contact, name="New name", kev=False)
            assert list_contacts(conn, tenant)["items"][0]["verified"]
    finally:
        worker.dispose()
        with owner.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))


def test_external_real_tls_roundtrip_retry_and_restore_guard(
    tenant_context, tls_config, monkeypatch, tmp_path
):  # noqa: F811
    import ssl
    from email import policy
    from email.parser import BytesParser

    from fortiwatch.smtp_delivery import send_text
    from tests.test_smtp_delivery import _relay, _settings

    owner, app, tenant, _, principal, _ = tenant_context
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        contact = add(conn, tenant, principal.id, "recipient@example.test")
        request_verification(conn, tenant, principal.id, contact)
    server_context, client_context = tls_config
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_context)
    with _relay("starttls", server_context) as relay:
        assert deliver_verification_one(owner, _settings(relay.server_address[1]), ORIGIN) == "ACCEPTED"
        mime = BytesParser(policy=policy.default).parsebytes(relay.messages[0])
        plain = mime.get_body(preferencelist=("plain",)).get_content()
        assert "Synthetic Customer" not in plain
        assert mime.get_content_type() == "multipart/alternative"
        assert any(part["Content-ID"] == "<beacon-wordmark>" for part in mime.walk())
        token = plain.strip().rsplit("/", 1)[1]
        html = mime.get_body(preferencelist=("html",)).get_content()
        assert "cid:beacon-wordmark" in html
        (tmp_path / "external-verification.html").write_text(html)
        (tmp_path / "external-verification.txt").write_text(plain)
    with app.begin() as conn:
        assert redeem_token(conn, token, "verify")
        authorize(conn, principal, tenant)
        change(conn, tenant, principal.id, contact)
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = "CVE-2026-126232"
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal, tenant, "Synthetic private site")
    asset = create_asset(
        app,
        principal,
        tenant,
        AssetInput(site, "do-not-disclose.example.test", "fortinet", "fortimanager", "7.4.9"),
    )
    evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
    assert stage_digest(app, principal, tenant) == 1
    sent = []

    def capture(settings, **message):
        sent.append(message)
        send_text(settings, **message)

    with _relay("temporary-data", server_context) as relay:
        assert (
            deliver_external_alert_one(owner, _settings(relay.server_address[1]), ORIGIN, capture)
            == "TEMPORARY"
        )
    with owner.begin() as conn:
        conn.execute(text("UPDATE finding_alert_jobs SET next_attempt_at=clock_timestamp()"))
    with _relay("lost-final-reply", server_context) as relay:
        assert (
            deliver_external_alert_one(owner, _settings(relay.server_address[1]), ORIGIN, capture)
            == "UNCERTAIN"
        )
    assert sent[0]["message_id"] == sent[1]["message_id"]
    assert "do-not-disclose" not in sent[1]["body"]
    (tmp_path / "external-digest.html").write_text(sent[1]["html_body"])
    (tmp_path / "external-digest.txt").write_text(sent[1]["body"])
    assert deliver_external_alert_one(owner, SETTINGS, ORIGIN, capture) is None
    # A pending local invitation coexists with external notification tokens. Neither
    # can survive the restored-copy guard, while an activated account is unaffected.
    invite, redeemed = uuid4(), uuid4()
    invite_digest = "f" * 64
    with owner.begin() as conn:
        conn.execute(
            text("""
          INSERT INTO managed_local_accounts(principal_id,username,password_hash,temporary_until)
          VALUES(:invite,'restore-pending','!',clock_timestamp()),
                (:redeemed,'restore-active','synthetic-hash',NULL)
        """),
            {"invite": invite, "redeemed": redeemed},
        )
        conn.execute(
            text("""
          INSERT INTO account_invitations(principal_id,job_id,recipient,status,digest,expires_at)
          VALUES(:invite,gen_random_uuid(),'pending@example.test','ACCEPTED',:digest,now()+interval '1 hour'),
                (:redeemed,gen_random_uuid(),'active@example.test','REDEEMED',NULL,now()+interval '1 hour')
        """),
            {"invite": invite, "redeemed": redeemed, "digest": invite_digest},
        )
    # Guard from the documented restored-copy workflow. Apply to a transaction
    # and roll it back to demonstrate that original persisted records are unchanged.
    with owner.connect() as conn:
        instructions = (ROOT / "docs/OPERATIONS.md").read_text()
        guard = instructions.split("DELETE FROM smtp_test_outbox;", 1)[1].split("COMMIT;", 1)[0]
        conn.exec_driver_sql(guard)
        assert (
            conn.scalar(
                text(
                    "SELECT count(*) FROM external_notification_contacts "
                    "WHERE enabled OR verified_at IS NOT NULL"
                )
            )
            == 0
        )
        assert conn.scalar(text("SELECT count(*) FROM external_notification_tokens")) == 0
        assert conn.scalar(text("SELECT count(*) FROM finding_alert_jobs WHERE status='UNCERTAIN'")) == 1
        assert conn.execute(
            text("SELECT status,digest FROM account_invitations WHERE principal_id=:id"), {"id": invite}
        ).one() == ("CANCELLED", None)
        assert (
            conn.scalar(
                text("SELECT status FROM account_invitations WHERE principal_id=:id"), {"id": redeemed}
            )
            == "REDEEMED"
        )
        conn.rollback()
    with owner.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM external_notification_contacts WHERE enabled")) == 1
        assert conn.scalar(text("SELECT count(*) FROM external_notification_tokens")) >= 1
        assert conn.execute(
            text("SELECT status,digest FROM account_invitations WHERE principal_id=:id"), {"id": invite}
        ).one() == ("ACCEPTED", invite_digest)


def test_production_csrf_and_anonymous_token_endpoint(tenant_context, monkeypatch):  # noqa: F811
    from fortiwatch.api import ProductionApiSettings
    from fortiwatch.local_auth import LocalAuthSettings, hash_password
    from fortiwatch.production import create_production_app
    from fortiwatch.sessions import CSRF_COOKIE_NAME

    owner, app, tenant, _, principal, _ = tenant_context
    monkeypatch.setenv("FW_LOCAL_RECOVERY_ORIGIN", ORIGIN)
    monkeypatch.setattr("fortiwatch.external_contacts.diagnostic_worker_ready", lambda: True)
    monkeypatch.setattr("fortiwatch.external_contacts.load_smtp_settings", lambda _: SETTINGS)
    password = "synthetic-only-contact-role-password"
    local = LocalAuthSettings(
        ORIGIN,
        "synthetic-contact-test-session-key-long-enough",
        "operator",
        hash_password(password),
        principal.id,
        tenant,
    )
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=principal.id, role="admin"))
    settings = ProductionApiSettings("production", os.environ["FORTIWATCH_APP_DATABASE_URL"], local, True)
    with TestClient(create_production_app(settings), base_url=ORIGIN) as admin:
        assert (
            admin.post(
                "/auth/local/login",
                headers={"Origin": ORIGIN},
                json={"username": "operator", "password": password},
            ).status_code
            == 204
        )
        path = "/api/settings/notification-contacts?workspace_id=" + str(tenant)
        body = {
            "name": "Synthetic CISO",
            "role": "CISO",
            "email": "recipient@example.test",
            "critical": True,
            "kev": True,
        }
        assert admin.post(path, json=body).status_code == 403
        assert (
            admin.post(
                path,
                json=body,
                headers={
                    "Origin": "https://foreign.example.test",
                    "X-CSRF-Token": admin.cookies[CSRF_COOKIE_NAME],
                },
            ).status_code
            == 403
        )
        assert (
            admin.post(
                path, json=body, headers={"Origin": ORIGIN, "X-CSRF-Token": admin.cookies[CSRF_COOKIE_NAME]}
            ).status_code
            == 200
        )
    with TestClient(create_production_app(settings), base_url=ORIGIN) as anonymous:
        assert anonymous.get(path).status_code == 403
        assert (
            anonymous.post("/api/public/notification-contacts/verify", json={"token": "bad"}).status_code
            == 422
        )


def test_upgrade_preserves_existing_internal_subscription(tenant_context):
    import subprocess
    import sys

    owner, *_ = tenant_context
    database = "external_upgrade_" + uuid4().hex[:12]
    admin = create_engine(owner.url, isolation_level="AUTOCOMMIT")
    target_url = owner.url.set(database=database)
    target = create_engine(target_url)
    try:
        with admin.connect() as conn:
            conn.exec_driver_sql(f"CREATE DATABASE {database}")

        def migrate(revision):
            subprocess.run(
                [sys.executable, "-m", "alembic", "upgrade", revision],
                cwd=ROOT,
                env={
                    **os.environ,
                    "FORTIWATCH_DATABASE_URL": target_url.render_as_string(hide_password=False),
                },
                check=True,
                capture_output=True,
            )

        migrate("0086_finding_alerts")
        tenant, recipient, generation = uuid4(), uuid4(), uuid4()
        with target.begin() as conn:
            conn.execute(
                text("INSERT INTO tenants(id,name) VALUES (:id,'Synthetic upgrade customer')"), {"id": tenant}
            )
            conn.execute(
                text("""
              INSERT INTO finding_alert_subscriptions
                (tenant_id,generation,recipient_id,verified_at,enabled,critical,kev)
              VALUES (:tenant,:generation,:recipient,clock_timestamp(),true,true,false)
            """),
                {"tenant": tenant, "generation": generation, "recipient": recipient},
            )
        migrate("0087_external_contacts")
        with target.connect() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "0087_external_contacts"
            row = conn.execute(
                text("SELECT recipient_id,generation,enabled,critical,kev FROM finding_alert_subscriptions")
            ).one()
            assert tuple(row) == (recipient, generation, True, True, False)
            assert conn.scalar(text("SELECT count(*) FROM external_notification_contacts")) == 0
            assert conn.scalar(text("SELECT count(*) FROM external_notification_tokens")) == 0
        contact, address_version = uuid4(), uuid4()
        with target.begin() as conn:
            conn.execute(
                text("""
              INSERT INTO external_notification_contacts(tenant_id,id,name,email,generation,address_version,
                   enabled,verified_at,verification_status)
              VALUES(:tenant,:contact,'Synthetic verified contact','ciso@example.test',:generation,:version,
                    true,clock_timestamp(),'VERIFIED')
            """),
                {"tenant": tenant, "contact": contact, "version": address_version, "generation": generation},
            )
        migrate("0088_account_invitations")
        with target.connect() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "0088_account_invitations"
            assert conn.execute(
                text("SELECT recipient_id,generation,enabled,critical,kev FROM finding_alert_subscriptions")
            ).one() == tuple(row)
            assert conn.execute(
                text(
                    "SELECT enabled,verification_status,address_version "
                    "FROM external_notification_contacts WHERE id=:id"
                ),
                {"id": contact},
            ).one() == (True, "VERIFIED", address_version)
            assert conn.scalar(text("SELECT count(*) FROM account_invitations")) == 0
    finally:
        target.dispose()
        with admin.connect() as conn:
            conn.exec_driver_sql(f"DROP DATABASE IF EXISTS {database}")
        admin.dispose()

def test_synthetic_notification_diagnostic_queue(tenant_context):  # noqa: F811
    from fortiwatch.smtp_test_queue import process_test_one

    owner, app, *_ = tenant_context
    key = uuid4()
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE public.smtp_test_outbox"))
    try:
        with app.begin() as conn:
            query = text("SELECT public.request_notification_test(:key, :recipient)")
            assert conn.scalar(query, {"key": key, "recipient": "recipient@example.test"}) == "QUEUED"
            assert conn.scalar(query, {"key": key, "recipient": "recipient@example.test"}) == "QUEUED"
            plain = text("SELECT public.request_smtp_test(:key, :recipient)")
            assert conn.scalar(plain, {"key": uuid4(), "recipient": "recipient@example.test"}) == "THROTTLED"
        sent = []
        result = process_test_one(owner, SETTINGS, sender=lambda _, **message: sent.append(message))
        assert result and result.state == "ACCEPTED"
        assert len(sent) == 1
        assert sent[0]["recipients"] == ["recipient@example.test"]
        assert "Synthetic test notification only" in sent[0]["body"]
        assert "Example customer" in sent[0]["html_body"]
        assert "Test:" in sent[0]["subject"]
        assert sent[0]["message_id"] == key
        assert "Synthetic authentication bypass" in sent[0]["html_body"]
        assert "Example Firewall 99.0.1" in sent[0]["html_body"]
        assert "Critical 9.8" in sent[0]["html_body"]
        assert "href=" not in sent[0]["html_body"]
        assert process_test_one(owner, SETTINGS, sender=lambda _, **message: sent.append(message)) is None
        assert len(sent) == 1
        with owner.connect() as conn:
            assert conn.scalar(
                text("SELECT recipient FROM smtp_test_outbox WHERE id=:key"), {"key": key},
            ) is None
    finally:
        with owner.begin() as conn:
            conn.execute(text("TRUNCATE public.smtp_test_outbox"))
