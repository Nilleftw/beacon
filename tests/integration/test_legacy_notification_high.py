"""Existing notification recipients only opt in to optional High matches."""

import json
from uuid import uuid4

import pytest
from sqlalchemy import insert, text
from test_tenant_isolation import CSAF_RAW, CSAF_URL, ROOT, tenant_context  # noqa:F401

from fortiwatch.db import ManagedLocalAccount
from fortiwatch.external_contacts import (
    add_contact,
    deliver_external_alert_one,
    deliver_verification_one,
    list_contacts,
    redeem_token,
    request_verification,
    update_contact,
)
from fortiwatch.finding_alerts import (
    alert_settings,
    configure_alerts,
    deliver_finding_alert_one,
    stage_digest,
)
from fortiwatch.findings import evaluate_asset
from fortiwatch.importer import import_csaf
from fortiwatch.inventory import AssetInput, authorize, create_asset, create_site
from fortiwatch.kev import KEV_URL
from fortiwatch.kev_db import import_kev
from fortiwatch.local_recovery import LocalRecoveryAddress
from fortiwatch.smtp_delivery import SMTPSettings

pytestmark = pytest.mark.integration
RELAY = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")
ORIGIN = "https://beacon.example.test"
CVE = "CVE-2026-126232"


def test_legacy_notification_high_internal_optional_dedup(tenant_context):  # noqa:F811
    owner, app, tenant, _, principal, _ = tenant_context
    recipient = uuid4()
    with owner.begin() as conn:
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=recipient,
                username="high-" + recipient.hex[:10],
                password_hash="synthetic",
                roles=["technician"],
            )
        )
        conn.execute(
            insert(LocalRecoveryAddress).values(
                principal_id=recipient,
                verified_email="reader@example.test",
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

    with app.begin() as conn:
        authorize(conn, principal, tenant)
        configure_alerts(conn, tenant, recipient, enabled=True, critical=True, kev=False)
        assert not alert_settings(conn, tenant)["subscription"]["high"]
    assess("before.example.test")
    assert stage_digest(app, principal, tenant) == 0
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        configure_alerts(conn, tenant, recipient, enabled=True, critical=False, high=True, kev=False)
        assert alert_settings(conn, tenant)["subscription"]["high"]
        # A legacy edit without High does not silently reset an opted-in setting.
        configure_alerts(conn, tenant, recipient, enabled=True, critical=False, kev=False)
        assert alert_settings(conn, tenant)["subscription"]["high"]
    assert stage_digest(app, principal, tenant) == 0
    assess("after.example.test")
    assert stage_digest(app, principal, tenant) == 1
    messages = []
    assert deliver_finding_alert_one(owner, RELAY, lambda *_a, **kw: messages.append(kw)) == "ACCEPTED"
    assert CVE in messages[0]["body"] and "includes High" in messages[0]["body"]
    assert "after.example.test" not in messages[0]["body"]
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = CVE
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        configure_alerts(conn, tenant, recipient, enabled=True, critical=False, high=True, kev=True)
    assess("both.example.test")
    assert stage_digest(app, principal, tenant) == 1
    with owner.connect() as conn:
        item = conn.scalar(text("SELECT items FROM finding_alert_jobs WHERE status='PENDING'"))[0]
        assert item["cves"] == [CVE] and item["high_cves"] == [CVE] and item["kev_cves"] == [CVE]
    # Even if the preference row is changed out of band without generation rotation,
    # neither High nor KEV currently selected means the existing queued event is cancelled.
    with owner.begin() as conn:
        conn.execute(text("UPDATE finding_alert_subscriptions SET critical=true,high=false,kev=false"))
    assert deliver_finding_alert_one(
        owner, RELAY, lambda *_a, **_kw: pytest.fail("deselected alert sent")
    ) is None


def test_legacy_notification_high_external_fresh_confirmation(tenant_context):  # noqa:F811
    owner, app, tenant, _, principal, _ = tenant_context
    opts = {"name": "Synthetic contact", "role": "CISO", "critical": True, "kev": False}
    with app.begin() as conn:
        authorize(conn, principal, tenant)
        contact = add_contact(conn, tenant, principal.id, {**opts, "email": "contact@example.test"})
        assert not list_contacts(conn, tenant)["items"][0]["high"]
        request_verification(conn, tenant, principal.id, contact)
    mail = []

    def fake(*_a, **kw):
        mail.append(kw)

    assert deliver_verification_one(owner, RELAY, ORIGIN, fake) == "ACCEPTED"
    token = mail[-1]["body"].strip().rsplit("/", 1)[1]
    assert "Selected priorities: Critical severity." in mail[-1]["body"]
    with app.begin() as conn:
        assert redeem_token(conn, token, "verify")
        authorize(conn, principal, tenant)
        update_contact(conn, tenant, principal.id, contact, {**opts, "enabled": True})
        with pytest.raises(ValueError):
            update_contact(conn, tenant, principal.id, contact, {**opts, "high": True, "enabled": True})
        update_contact(
            conn, tenant, principal.id, contact, {**opts, "critical": False, "high": True, "enabled": False}
        )
        entry = list_contacts(conn, tenant)["items"][0]
        assert entry["high"] and not entry["enabled"] and not entry["verified"]
        assert not redeem_token(conn, token, "verify")
        request_verification(conn, tenant, principal.id, contact)
    assert deliver_verification_one(owner, RELAY, ORIGIN, fake) == "ACCEPTED"
    assert "Selected priorities: High severity." in mail[-1]["body"]
    token = mail[-1]["body"].strip().rsplit("/", 1)[1]
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal, tenant, "Synthetic alert site")
    before = create_asset(
        app, principal, tenant, AssetInput(site, "before.example.test", "fortinet", "fortimanager", "7.4.9")
    )
    evaluate_asset(app, principal, tenant, before, "fortinet", "FG-IR-26-247")
    assert stage_digest(app, principal, tenant) == 0
    with app.begin() as conn:
        assert redeem_token(conn, token, "verify")
        authorize(conn, principal, tenant)
        update_contact(
            conn, tenant, principal.id, contact, {**opts, "critical": False, "high": True, "enabled": True}
        )
    new = create_asset(
        app, principal, tenant, AssetInput(site, "new.example.test", "fortinet", "fortimanager", "7.4.9")
    )
    evaluate_asset(app, principal, tenant, new, "fortinet", "FG-IR-26-247")
    assert stage_digest(app, principal, tenant) == 1
    assert deliver_external_alert_one(owner, RELAY, ORIGIN, fake) == "ACCEPTED"
    assert CVE in mail[-1]["body"] and "(High)" in mail[-1]["body"]
    assert "new.example.test" not in mail[-1]["body"]
    assert "High" in mail[-1]["html_body"]
