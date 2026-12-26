"""Disposable PostgreSQL alert eligibility, scoping and delivery invariants."""

import json
from uuid import uuid4

import pytest
from sqlalchemy import insert, text
from test_tenant_isolation import CSAF_RAW, CSAF_URL, ROOT, tenant_context  # noqa: F401

from fortiwatch.db import ManagedLocalAccount
from fortiwatch.finding_alerts import configure_alerts, deliver_finding_alert_one, stage_digest
from fortiwatch.findings import evaluate_asset
from fortiwatch.importer import import_csaf
from fortiwatch.inventory import AssetInput, authorize, create_asset, create_site
from fortiwatch.kev import KEV_URL
from fortiwatch.kev_db import import_kev
from fortiwatch.local_auth import hash_password
from fortiwatch.local_recovery import LocalRecoveryAddress
from fortiwatch.smtp_delivery import SMTPDeliveryError, SMTPSettings

pytestmark = pytest.mark.integration


def test_opt_in_confirmed_only_dedupe_retry_and_revocation(tenant_context):  # noqa: F811
    owner, app, tenant, other, principal, (other_principal, _) = tenant_context
    recipient = uuid4()
    with owner.begin() as conn:
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=recipient,
                username="alert-" + recipient.hex[:10],
                password_hash=hash_password("Synthetic-Password-Not-Real-2026"),
                roles=["technician"],
            )
        )
        conn.execute(
            insert(LocalRecoveryAddress).values(
                principal_id=recipient,
                verified_email="recipient@example.test",
                verified_at=text("clock_timestamp()"),
            )
        )
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = "CVE-2026-126232"
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal, tenant, "Synthetic alert site")
    foreign = create_site(app, other_principal, other, "Synthetic other site")

    def assess(customer, actor, site_id, name, version="7.4.9"):
        asset = create_asset(
            app, actor, customer, AssetInput(site_id, name, "fortinet", "fortimanager", version)
        )
        evaluate_asset(app, actor, customer, asset, "fortinet", "FG-IR-26-247")
        return asset

    assess(tenant, principal, site, "before.example.test")
    assert stage_digest(app, principal, tenant) == 0
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        configure_alerts(conn, tenant, recipient, enabled=True, critical=True, kev=True)
    assess(tenant, principal, site, "after.example.test")
    assess(tenant, principal, site, "unknown.example.test", "unknown")
    assess(other, other_principal, foreign, "foreign.example.test")
    assert stage_digest(app, principal, tenant) == 1
    assert stage_digest(app, other_principal, other) == 0
    messages = []
    relay = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")

    def rejected(*args, **kwargs):
        messages.append(kwargs)
        raise SMTPDeliveryError("TEST_TEMPORARY", outcome="temporary")

    assert deliver_finding_alert_one(owner, None, rejected) is None
    assert deliver_finding_alert_one(owner, relay, rejected) == "TEMPORARY"
    assert deliver_finding_alert_one(owner, relay, rejected) is None
    with owner.begin() as conn:
        conn.execute(text("UPDATE finding_alert_jobs SET next_attempt_at=clock_timestamp()"))
    assert deliver_finding_alert_one(owner, relay, lambda *_a, **kw: messages.append(kw)) == "ACCEPTED"
    assert messages[0]["message_id"] == messages[1]["message_id"]
    assert messages[1]["recipients"] == ["recipient@example.test"]
    assert "CVE-2026-126232" in messages[1]["body"]
    assert "example.test" not in messages[1]["body"]
    assert "Ask an Operator to change customer notification settings." in messages[1]["body"]
    assert deliver_finding_alert_one(owner, relay, rejected) is None
    with owner.begin() as conn:
        conn.execute(text("UPDATE finding_alert_subscriptions SET next_digest_at=clock_timestamp()"))
    assert stage_digest(app, principal, tenant) == 0
    assess(tenant, principal, site, "new.example.test")
    assert stage_digest(app, principal, tenant) == 1
    with owner.begin() as conn:
        conn.execute(
            text("UPDATE managed_local_accounts SET blocked_at=clock_timestamp() WHERE principal_id=:id"),
            {"id": recipient},
        )
    assert deliver_finding_alert_one(owner, relay, rejected) is None
    with owner.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM finding_alert_jobs WHERE status='CANCELLED'")) == 1


def test_recent_kev_change_address_replacement_and_uncertain(tenant_context):  # noqa: F811
    owner, app, tenant, _, principal, _ = tenant_context
    recipient = uuid4()
    with owner.begin() as conn:
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=recipient,
                username="alert-" + recipient.hex[:10],
                password_hash=hash_password("Synthetic-Password-Not-Real-2026"),
                roles=["technician"],
            )
        )
        conn.execute(
            insert(LocalRecoveryAddress).values(
                principal_id=recipient,
                verified_email="original@example.test",
                verified_at=text("clock_timestamp()"),
            )
        )
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal, tenant, "Synthetic alert site")

    def assess(name):
        asset = create_asset(
            app, principal, tenant, AssetInput(site, name, "fortinet", "fortimanager", "7.4.9")
        )
        evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
        return asset

    assess("before-opt-in.example.test")
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        configure_alerts(conn, tenant, recipient, enabled=True, critical=True, kev=True)
    assess("new.example.test")
    assert stage_digest(app, principal, tenant) == 0
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = "CVE-2026-126232"
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    assert stage_digest(app, principal, tenant) == 1
    with owner.begin() as conn:
        conn.execute(
            text(
                "UPDATE local_recovery_addresses SET verified_email='replacement@example.test', "
                "verified_at=clock_timestamp() WHERE principal_id=:id"
            ),
            {"id": recipient},
        )
    relay = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")
    calls = []

    def unexpected(*args, **kwargs):
        calls.append(kwargs)
        raise SMTPDeliveryError("TEST_UNCERTAIN", outcome="uncertain")

    assert deliver_finding_alert_one(owner, relay, unexpected) is None
    assert not calls
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        configure_alerts(conn, tenant, recipient, enabled=True, critical=True, kev=True)
    assess("after-confirmation.example.test")
    assert stage_digest(app, principal, tenant) == 1
    assert deliver_finding_alert_one(owner, relay, unexpected) == "UNCERTAIN"
    assert calls[0]["recipients"] == ["replacement@example.test"]
    assert deliver_finding_alert_one(owner, relay, unexpected) is None
    assert len(calls) == 1


def test_operator_http_and_worker_grants(tenant_context):  # noqa: F811
    import os

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, event
    from sqlalchemy.exc import DBAPIError

    from fortiwatch.api import ApiSettings, create_app
    from fortiwatch.db import MspGrant

    owner, app, tenant, foreign, principal, (other, viewer) = tenant_context
    recipient = uuid4()
    role = "alert_worker_" + uuid4().hex[:12]
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=principal.id, role="admin"))
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=recipient,
                username="alert-" + recipient.hex[:10],
                password_hash=hash_password("Synthetic-Password-Not-Real-2026"),
                roles=["technician"],
            )
        )
        conn.execute(
            insert(LocalRecoveryAddress).values(
                principal_id=recipient,
                verified_email="recipient@example.test",
                verified_at=text("clock_timestamp()"),
            )
        )
        conn.execute(text(f"CREATE ROLE {role} NOLOGIN"))
        conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
        conn.execute(text(f"GRANT EXECUTE ON FUNCTION claim_finding_alert() TO {role}"))
        conn.execute(text(f"GRANT EXECUTE ON FUNCTION finish_finding_alert(uuid,uuid,text) TO {role}"))
    worker = create_engine(owner.url)

    @event.listens_for(worker, "connect")
    def set_role(dbapi_conn, _):
        dbapi_conn.execute(f"SET ROLE {role}")
        dbapi_conn.commit()

    try:
        private = [
            ("finding_alert_jobs", "items"),
            ("managed_local_accounts", "username"),
            ("local_recovery_addresses", "verified_email"),
        ]
        for table, column in private:
            with pytest.raises(DBAPIError), worker.connect() as conn:
                conn.execute(text(f"SELECT {column} FROM {table}"))
        assert (
            deliver_finding_alert_one(
                worker, SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")
            )
            is None
        )
        path = "/api/settings/vulnerability-notifications?workspace_id=" + str(tenant)
        body = {"recipient": str(recipient), "enabled": True, "critical": True, "kev": True}
        url = os.environ["FORTIWATCH_APP_DATABASE_URL"]
        with TestClient(create_app(ApiSettings("development", True, url, tenant, principal.id))) as client:
            response = client.get(path)
            assert response.status_code == 200 and response.json()["subscription"] is None
            assert "recipient@example.test" not in response.text
            assert client.put(path, json=body).status_code == 200
            assert client.put(path, json={**body, "recipient": str(uuid4())}).status_code == 422
        with TestClient(create_app(ApiSettings("development", True, url, foreign, other.id))) as client:
            assert client.get(path).status_code == 403
            assert client.put(path, json=body).status_code == 403
        with TestClient(create_app(ApiSettings("development", True, url, tenant, viewer.id))) as client:
            assert client.get(path).status_code == 403
            assert client.put(path, json=body).status_code == 403
        with owner.connect() as conn:
            assert (
                conn.scalar(
                    text("SELECT count(*) FROM audit_events WHERE action='NOTIFICATION_SETTINGS_CHANGED'")
                )
                == 1
            )
    finally:
        worker.dispose()
        with owner.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))


def test_critical_only_unknown_becomes_affected(tenant_context):  # noqa: F811
    from fortiwatch.inventory import update_asset_version

    owner, app, tenant, _, principal, _ = tenant_context
    recipient = uuid4()
    with owner.begin() as conn:
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=recipient,
                username="alert-" + recipient.hex[:10],
                password_hash=hash_password("Synthetic-Password-Not-Real-2026"),
                roles=["technician"],
            )
        )
        conn.execute(
            insert(LocalRecoveryAddress).values(
                principal_id=recipient,
                verified_email="recipient@example.test",
                verified_at=text("clock_timestamp()"),
            )
        )
    critical = json.loads(CSAF_RAW)
    critical["document"]["tracking"]["id"] = "FG-IR-26-248"
    critical["document"]["title"] = "Synthetic critical advisory"
    for vulnerability in critical["vulnerabilities"]:
        vulnerability["cve"] = "CVE-2026-999999"
        for score in vulnerability.get("scores", []):
            score["cvss_v3"]["baseSeverity"] = "CRITICAL"
            score["cvss_v3"]["baseScore"] = 9.8
        for reference in vulnerability.get("references", []):
            reference["url"] = "https://fortiguard.fortinet.com/psirt/FG-IR-26-248"
    import_csaf(owner, json.dumps(critical).encode(), CSAF_URL.replace("fg-ir-26-247", "fg-ir-26-248"))
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        configure_alerts(conn, tenant, recipient, enabled=True, critical=True, kev=False)
    site = create_site(app, principal, tenant, "Synthetic alert site")
    asset = create_asset(
        app,
        principal,
        tenant,
        AssetInput(site, "unknown.example.test", "fortinet", "fortimanager", "unknown"),
    )
    evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-248")
    assert stage_digest(app, principal, tenant) == 0
    update_asset_version(app, principal, tenant, asset, "unknown", "7.4.9")
    evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-248")
    assert stage_digest(app, principal, tenant) == 1
    messages = []
    relay = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")
    assert deliver_finding_alert_one(owner, relay, lambda *_a, **kw: messages.append(kw)) == "ACCEPTED"
    assert "CVE-2026-999999" in messages[0]["body"]
    assert "(includes Critical)" in messages[0]["body"]
