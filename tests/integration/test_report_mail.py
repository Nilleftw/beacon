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

from beacon import report_mail
from beacon.db import AuthSession
from beacon.external_contacts import add_contact
from beacon.findings import evaluate_asset
from beacon.importer import import_csaf
from beacon.inventory import AssetInput, authorize, create_asset, create_site
from beacon.smtp_delivery import SMTPDeliveryError, SMTPSettings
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


def test_all_nine_vendor_reports_and_one_time_mail_share_authorized_evidence(tenant_context, monkeypatch):  # noqa:F811,E501
    """Use actual retained source records, assessment, authenticated routes and queued mail rows."""
    import hashlib
    import json
    import os
    from pathlib import Path

    from fastapi.testclient import TestClient

    from beacon import cvelist
    from beacon import direct_vendor_evidence as direct
    from beacon.api import ApiSettings, create_app
    from beacon.cisco_db import import_cisco
    from beacon.db import Advisory, AdvisoryProductScope, AdvisoryRevision
    from beacon.kev import KEV_URL
    from beacon.kev_db import import_kev
    from beacon.msrc import store
    from tests.test_cvelist_experiment import raw as cna_fixture
    from tests.test_mikrotik import reviewed_cna

    owner, app, first, second, actor, (outside, viewer) = tenant_context
    client, _ = setup_client(tenant_context, monkeypatch)
    fixtures = Path(__file__).resolve().parents[1] / "fixtures"
    site = create_site(app, actor, first, "Synthetic multivendor reports")
    foreign = create_site(app, outside, second, "Hidden outside site")
    cases = {"fortinet": ("FG-IR-26-247", "fortimanager", "7.4.9", None, "AFFECTED", None)}

    aid = "cisco-sa-synthetic-firewall"
    raw = (fixtures / "cisco/synthetic-cisco-firewall.json").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    monkeypatch.setattr("beacon.cisco_matching.REVIEWED_FIREWALL_REVISIONS", {(aid, digest)})
    monkeypatch.setattr("beacon.cisco_product_scope.REVIEWED_FIREWALL_REVISIONS", {(aid, digest)})
    import_cisco(owner, raw, f"{hashlib.sha512(raw).hexdigest()}  {aid}.json".encode(), f"2026/{aid}.json")
    cases["cisco"] = (aid, "asa", "9.20.3.4", "FPR-1010", "AFFECTED", None)

    def retain(vendor, aid, digest, raw, url, products, published, updated):
        with owner.begin() as conn:
            conn.execute(insert(Advisory).values(vendor=vendor, vendor_advisory_id=aid))
            conn.execute(insert(AdvisoryRevision).values(
                vendor=vendor, vendor_advisory_id=aid, content_sha256=digest, raw_evidence=raw,
                source_url=url, parse_status="INCOMPLETE", issues=[], published_date=published,
                updated_date=updated))
            conn.execute(insert(AdvisoryProductScope).values(
                vendor=vendor, vendor_advisory_id=aid, revision_sha256=digest, products=sorted(products)))

    archive = (
        ("palo_alto", "Palo Alto Networks", "PAN-OS", "pan-os", "10.2.7-h40", "PA-440", "10.2.7-h42", [
            {"version": "10.2.0", "lessThan": "10.2.18-h16", "versionType": "custom", "status": "affected",
             "changes": [{"at": "10.2.18-h16", "status": "unaffected"},
                         {"at": "10.2.7-h42", "status": "unaffected"}]}]),
        ("juniper", "Juniper Networks", "Junos OS", "junos os", "23.4R2-S8.12", "SRX300", "23.4R2-S8.13", [
            {"version": "23.4", "lessThan": "23.4R2-S8.13", "versionType": "custom", "status": "affected"}]),
        ("ubiquiti", "Ubiquiti Inc", "UniFi Network Application", "unifi network application", "8.6.9", None,
         "8.7.0", [{"version": "0", "lessThan": "8.7.0", "versionType": "semver", "status": "affected"}]),
        ("mikrotik", "MikroTik", "RouterOS", "routeros", "7.24.2", None, "7.24.3", []),
    )
    source_cves = []
    for i, (vendor, name, product, canonical, version, model, fixed, ranges) in enumerate(archive):
        aid = f"CVE-2099-78910{i}" if vendor != "mikrotik" else "CVE-2026-67278"
        doc = json.loads(cna_fixture(product, name, versions=ranges, solutions=[]))
        doc["cveMetadata"]["cveId"] = aid
        cna = doc["containers"]["cna"]
        if vendor == "mikrotik":
            cna.update(reviewed_cna())
        cna["title"] = f"Synthetic {name} reporting advisory"
        if vendor == "palo_alto":
            cna["metrics"] = [{"cvssV4_0": {
                "version": "4.0", "baseSeverity": "CRITICAL", "baseScore": 9.3,
                "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A"},
                "scenarios": [{"lang": "en", "value": "Specific synthetic deployment"}]}]
        else:
            cna["metrics"][0]["scenarios"] = [{"lang": "en", "value": "GENERAL"}]
        raw = json.dumps(doc).encode()
        record = cvelist.parse(raw)
        retain(vendor, aid, record.digest, raw, record.url, cvelist.products(record)[vendor],
               record.published, record.updated)
        source_cves.append(aid)
        cases[vendor] = (aid, canonical, version, model, "AFFECTED", fixed)

    for vendor, fixture, url, product, version, expected in (
        ("hpe", "hpe-fix.json", "https://csaf.arubanetworking.hpe.com/2026/hpe_networking_-_hpesbnw99999.json",
         "aos-cx", "10.13.0003", "10.13.0006"),
        ("netgate", "netgate-retained-synthetic.asc", "https://docs.netgate.com/downloads/pfSense-SA-26_99.synthetic.asc",
         "pfsense ce", "2.8.1", None),
    ):
        raw = (fixtures / "direct-vendor" / fixture).read_bytes()
        # Synthetic already-retained fixtures; signature ingestion is tested separately.
        doc = direct.read(vendor, raw, url)
        retain(vendor, doc.id, doc.digest, raw, url, doc.products, doc.announced, doc.updated)
        source_cves.extend(doc.cves)
        cases[vendor] = (doc.id, product, version, None, "AFFECTED", expected)

    aid, month, product = "CVE-2099-789109", "2025-Mar", "11923"
    record = {"month": month, "cve": aid, "title": "Synthetic Windows reporting advisory",
              "components": ["Windows Kernel"], "published": "2025-03-11T00:00:00",
              "updated": "2025-03-12T00:00:00", "revision": "1", "products": {product: {
                  "names": ["Windows Server 2022"], "statuses": ["Known Affected"],
                  "severity": ["Important"], "scores": [], "fixes": [{"Description": "9999999",
                      "FixedBuild": "10.0.20348.200", "SubType": "Security Update", "URL": None}]}}}
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM ingestion_runs WHERE source = 'MSRC'"))
        assert store(conn, month, {aid: record}, {
            "20348.100": ("2025-02-11", "KB9999998"), "20348.200": ("2025-03-11", "KB9999999")}) == 1
    source_cves.append(aid)
    cases["microsoft"] = (aid, product, "20348.100", None, "AFFECTED", None)

    kev = json.loads((fixtures / "cisa-kev-mini.json").read_bytes())
    kev["vulnerabilities"] = [{**kev["vulnerabilities"][0], "cveID": cve} for cve in source_cves]
    kev["count"] = len(source_cves)
    import_kev(owner, json.dumps(kev).encode(), KEV_URL)

    for vendor, (aid, product, version, model, state, _) in cases.items():
        if vendor != "fortinet":  # setup_client already creates one assessed device.
            platform = "x64 LTSC" if vendor == "microsoft" else None
            edition = "Standard" if vendor == "microsoft" else None
            affected = create_asset(app, actor, first, AssetInput(
                site, f"{vendor}-own.example", vendor, product, version, platform, edition, model=model))
            actual = evaluate_asset(app, actor, first, affected, vendor, aid)
            assert actual["match_state"] == state, (vendor, actual)
            create_asset(app, outside, second, AssetInput(
                foreign, f"{vendor}-outside.example", vendor, product, version,
                platform, edition, model=model))
        else:
            platform = edition = None
        create_asset(app, actor, first, AssetInput(
            site, f"{vendor}-unassessed.example", vendor, product, version, platform, edition, model=model))

    # Plain NOT_AFFECTED is not a verified fix. Unknown is never counted unaffected.
    for hostname, version, state in (("pan-plain-unaffected.example", "10.2.7-h42", "NOT_AFFECTED"),
                                     ("pan-unknown.example", "10.2.8-h1", "UNKNOWN")):
        asset = create_asset(app, actor, first, AssetInput(
            site, hostname, "palo_alto", "pan-os", version, model="PA-440"))
        outcome = evaluate_asset(app, actor, first, asset, "palo_alto", cases["palo_alto"][0])
        assert outcome["match_state"] == state

    def production(principal):
        return TestClient(create_app(ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                                                 first, principal.id)))
    with production(actor) as reports, production(viewer) as denied:
        for vendor, (aid, _, _, _, _, fixed) in cases.items():
            area = "servers" if vendor == "microsoft" else "network"
            query = {"area": area, "vendor": vendor, "advisory_id": aid}
            response = reports.get("/api/internal-advisory-report", params=query)
            assert response.status_code == 200, (vendor, response.text)
            report = response.json()
            assert report["title"] != aid and report["cves"], vendor
            assert report["customer_count"] == 1 and report["counts"]["affected_firmware"] == 1
            assert report["counts"]["unassessed"] == 1
            assert all("outside" not in row["device"] for row in report["rows"])
            if vendor in {"hpe", "netgate", "palo_alto", "juniper", "ubiquiti", "mikrotik", "microsoft"}:
                assert report["kev_matches"], vendor
            if fixed:
                assert report["remediation_targets"][0]["fix"].startswith(fixed + " ("), (vendor, report)
                assert "model compatibility not verified" in report["remediation_targets"][0]["fix"]
            if vendor == "palo_alto":
                assert report["cvss_base_score"] is None and report["severity"] == "Critical"
                assert report["counts"]["not_affected"] == 1 and report["counts"]["fixed"] == 0
                assert report["counts"]["needs_review"] == 1 and report["source_context"]
            customer_path = f"/api/customers/{first}/advisory-response"
            customer = reports.get(customer_path, params=query)
            assert customer.status_code == 200, (vendor, customer.text)
            assert customer.json()["counts"] == report["counts"]
            assert "rows" not in customer.json() and "-own.example" not in customer.text
            assert denied.get("/api/internal-advisory-report", params=query).status_code == 403
            assert reports.get(f"/api/customers/{second}/advisory-response", params=query).status_code == 403
            mismatch = {**query, "area": "network" if area == "servers" else "servers"}
            assert reports.get(customer_path, params=mismatch).status_code == 422
            payload = {"kind": "notification", "vendor": vendor, "advisory_id": aid, "locale": "en",
                       "customer_id": str(first), "recipients": [{"address": "synthetic@example.test"}]}
            draft = client.post(f"/api/report-mail/preview?area={area}",
                                json=payload, headers=headers(actor, first))
            assert draft.status_code == 200, (vendor, draft.text)
            assert "outside" not in draft.text and "-own.example" not in draft.text
            preview = draft.json()
            assert "Devices currently running affected software: 1" in preview["plain"]
            assert "Work remaining" not in preview["plain"]
            batch = {"batch_id": preview["batch_id"]}
            assert client.post("/api/report-mail/batch-send", json=batch,
                               headers=headers(outside, second)).status_code == 404
            queued = client.post("/api/report-mail/batch-send", json=batch, headers=headers(actor, first))
            assert queued.status_code == 202, (vendor, queued.text)
            # Actual durable job claim and server preview bytes, with a synthetic
            # in-process transport sink (never contact an external SMTP server).
            messages = []
            assert report_mail.deliver_report_mail_one(owner, SETTINGS,
                                                       lambda _, **kw: messages.append(kw)) == "ACCEPTED"
            assert len(messages) == 1 and messages[0]["recipients"] == ["synthetic@example.test"]
            assert messages[0]["body"] == preview["plain"]
            assert report_mail._preview_html(messages[0]["html_body"]) == preview["html"]
            with owner.connect() as conn:
                assert conn.scalar(text("SELECT count(*) FROM report_mail_jobs WHERE vendor=:vendor AND "
                                        "advisory_id=:aid AND status='ACCEPTED'"),
                                   {"vendor": vendor, "aid": aid}) == 1
