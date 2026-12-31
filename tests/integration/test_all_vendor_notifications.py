"""Actual retained evidence, evaluation, opt-in and private delivery for new sources.

Acquisition provenance is independently tested at the source worker boundary;
this test establishes the downstream DB, read model and message contract.
"""
# ruff: noqa: F811
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import insert, text
from test_global_advisory_recipients import _contact, _redeem, _token, global_worker  # noqa: F401
from test_personal_advisories import ORIGIN, make_account, publish, subscribe
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon import cisco_matching, cvelist
from beacon import direct_vendor_evidence as direct
from beacon.cisco_db import import_cisco
from beacon.db import Advisory, AdvisoryProductScope, AdvisoryRevision, MspGrant
from beacon.findings import evaluate_asset
from beacon.global_advisory_recipients import (
    deliver_global_advisory_one,
    deliver_global_verification_one,
    save_contact,
    stage_global_advisories,
)
from beacon.inventory import AssetInput, create_asset, create_site
from beacon.kev import KEV_URL
from beacon.kev_db import import_kev
from beacon.live_publications import record_live_publication
from beacon.msrc import store
from beacon.notifications import list_notifications
from beacon.personal_advisories import VENDORS, deliver_personal_advisory_one, stage_personal_advisories
from tests.test_cvelist_experiment import raw
from tests.test_mikrotik import reviewed_cna
from tests.test_smtp_delivery import _settings
from tools.cvelist_lab import import_one

pytestmark = pytest.mark.integration
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.mark.parametrize(("vendor", "vendor_label", "source_product", "product", "version"), [
    ("fortinet", "Fortinet", "FortiManager", "fortimanager", "7.4.9"),
    ("cisco", "Cisco", "Cisco ASA", "asa", "9.20.3.4"),
    ("microsoft", "Microsoft", "Windows Server 2022", "11923", "20348.100"),
    ("juniper", "Juniper Networks", "Junos OS", "junos os", "22.4R2"),
    ("palo_alto", "Palo Alto Networks", "PAN-OS", "pan-os", "10.2.7"),
    ("ubiquiti", "Ubiquiti Inc", "UniFi Network Application", "unifi network application", "8.6.9"),
    ("mikrotik", "MikroTik", "RouterOS", "routeros", "7.24.2"),
    ("hpe", "HPE Aruba", "AOS-CX", "aos-cx", "10.13.0003"),
    ("netgate", "Netgate", "pfSense CE", "pfsense ce", "2.8.1"),
])
def test_new_source_notifications_confirmed_scoped_opt_in(
    tenant_context, global_worker, monkeypatch, vendor, vendor_label, source_product, product, version,
):
    owner, app, tenant, other, evaluator, _ = tenant_context
    monkeypatch.setenv("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", ORIGIN)
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE personal_advisory_subscriptions,personal_advisory_jobs,"
                          "personal_advisory_tokens,global_advisory_tokens,global_advisory_jobs,"
                          "global_advisory_contacts,global_advisory_invites"))
        conn.execute(insert(MspGrant).values(principal_id=evaluator.id, role="admin"))
        conn.execute(text("UPDATE vendor_product_settings SET products=NULL"))
    old = make_account(owner, ["viewer"], f"native-{uuid4().hex}@example.test")
    reader = make_account(owner, ["viewer"], f"reader-{uuid4().hex}@example.test")
    old_selection = [v for v in ("fortinet", "cisco", "microsoft") if v != vendor]
    assert subscribe(app, old, old_selection)["vendors"] == sorted(old_selection)
    assert subscribe(app, reader, list(VENDORS))["vendors"] == sorted(VENDORS)
    email = f"external-{uuid4().hex}@example.test"
    settings = _settings(1)
    sent = []
    def capture(*args, **kwargs):
        sent.append(kwargs)
    # Netgate signed material has no CVSS score; select exact KEV rather than invent one.
    with app.begin() as conn:
        save_contact(conn, _contact(email, [tenant], vendors=list(VENDORS),
                      high=vendor not in {"netgate", "microsoft"}, kev=vendor in {"netgate", "microsoft"}))
    assert deliver_global_verification_one(global_worker, settings, ORIGIN, capture) == "ACCEPTED"
    assert _redeem(app, _token(sent[-1]["body"], "verify"), "verify")
    # Model opt-in before publication including coarse Netgate UTC-day precision.
    with owner.begin() as conn:
        conn.execute(text("UPDATE personal_advisory_subscriptions SET enabled_at=clock_timestamp()"
                          "-interval '2 days'"))
        conn.execute(text("UPDATE global_advisory_contacts SET enabled_at=clock_timestamp()"
                          "-interval '2 days'"))
    if vendor == "netgate":
        late = make_account(owner, ["viewer"], f"late-{uuid4().hex}@example.test")
        assert subscribe(app, late, [vendor])["enabled"]
    sites = {t: create_site(app, evaluator, t, "Private Site") for t in (tenant, other)}
    def asset_input(t, v):
        kwargs = ({"platform": "x64 LTSC", "edition": "Standard"} if vendor == "microsoft"
                  else {"model": "FPR-1010"} if vendor == "cisco" else {})
        return AssetInput(sites[t], f"private-{uuid4().hex}.example.test", vendor, product, v, **kwargs)
    unknown = "20348.999" if vendor == "microsoft" else "unreadable"
    assets = [(t, create_asset(app, evaluator, t, asset_input(t, v)))
              for t, v in ((tenant, version), (other, version), (tenant, unknown))]

    now = datetime.now(UTC)
    publication = now.strftime("%Y-%m-%d") if vendor == "netgate" else now.isoformat()
    if vendor == "fortinet":
        advisory = publish(owner, 998, initial=publication)
        cve = "CVE-2026-126232"
    elif vendor == "cisco":
        doc = json.loads((FIXTURES / "cisco/synthetic-cisco-firewall.json").read_bytes())
        advisory = "cisco-sa-synthetic-firewall"
        cve = "CVE-2026-900099"
        doc["document"]["tracking"].update(initial_release_date=publication, current_release_date=publication)
        evidence = json.dumps(doc).encode()
        # Explicit synthetic reviewed revision, as in the Cisco matcher acceptance tests.
        monkeypatch.setattr(cisco_matching, "REVIEWED_FIREWALL_REVISIONS",
                            {(advisory, hashlib.sha256(evidence).hexdigest())})
        checksum = f"{hashlib.sha512(evidence).hexdigest()}  {advisory}.json".encode()
        import_cisco(owner, evidence, checksum, f"{now.year}/{advisory}.json", live_publication=True)
    elif vendor == "microsoft":
        advisory = cve = "CVE-2026-998801"
        month = now.strftime("%Y-%b")
        record = {"month": month, "cve": cve, "title": "Synthetic Windows advisory",
                  "components": ["Windows Kernel"], "published": publication, "updated": publication,
                  "revision": "1", "products": {"11923": {
                      "names": ["Windows Server 2022"], "statuses": ["Known Affected"],
                      "severity": ["Important"], "scores": [],
                      "fixes": [{"Description": "9999999", "FixedBuild": "10.0.20348.200",
                                 "SubType": "Security Update", "URL": None}]
                  }}}
        releases = {"20348.100": ((now-timedelta(days=30)).date().isoformat(), "KB9999998"),
                    "20348.200": (now.date().isoformat(), "KB9999999")}
        with owner.begin() as conn:
            conn.execute(text("DELETE FROM ingestion_runs WHERE source='MSRC'"))
            assert store(conn, month, {cve: record}, releases, live_publication=True) == 1
    elif vendor in {"hpe", "netgate"}:
        url, filename = (
            ("https://csaf.arubanetworking.hpe.com/2026/hpe_networking_-_hpesbnw99999.json",
             "hpe-initial.json") if vendor == "hpe" else
            ("https://docs.netgate.com/downloads/pfSense-SA-26_99.synthetic.asc",
             "netgate-retained-synthetic.asc")
        )
        evidence = (FIXTURES / "direct-vendor" / filename).read_bytes()
        doc = direct.read(vendor, evidence, url)
        advisory = doc.id
        cve = "CVE-2026-999990" if vendor == "hpe" else "CVE-2026-999993"
        with owner.begin() as conn:
            conn.execute(insert(Advisory).values(vendor=vendor, vendor_advisory_id=advisory))
            conn.execute(insert(AdvisoryRevision).values(
                vendor=vendor, vendor_advisory_id=advisory, content_sha256=doc.digest, raw_evidence=evidence,
                source_url=url, parse_status="INCOMPLETE", issues=[], published_date=doc.announced,
                updated_date=doc.updated))
            conn.execute(insert(AdvisoryProductScope).values(
                vendor=vendor, vendor_advisory_id=advisory, revision_sha256=doc.digest,
                products=sorted(doc.products)))
            record_live_publication(conn, vendor, advisory, publication,
                                    "HPE_CURRENT" if vendor == "hpe" else "NETGATE_CURRENT")
    else:
        record = json.loads(raw(source_product, vendor_label, versions=[
            {"version": version, "status": "affected"}], solutions=[]))
        cve = "CVE-2026-67278" if vendor == "mikrotik" else "CVE-2026-999991"
        record["cveMetadata"].update(cveId=cve, datePublished=publication, dateUpdated=publication)
        if vendor == "mikrotik":
            record["containers"]["cna"].update(reviewed_cna())
        evidence = json.dumps(record).encode()
        parsed = cvelist.parse(evidence, cvelist.SOURCE_PREFIX + cve)
        assert import_one(owner, parsed, evidence, {vendor}, 2024) == 1
        advisory = cve
        with owner.begin() as conn:
            record_live_publication(conn, vendor, advisory, publication, "CVE_GIT_DELTA")
    catalog = json.loads((FIXTURES / "cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = cve
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    evaluations = [evaluate_asset(app, evaluator, t, a, vendor, advisory) for t, a in assets]
    states = [item["match_state"] for item in evaluations]
    assert states == ["AFFECTED", "AFFECTED", "UNKNOWN"], [item["reason"] for item in evaluations]
    # Existing in-app outbox exposes real confirmed events only in the tenant's authorized scope.
    events = list_notifications(app, evaluator, tenant)
    assert {(e["vendor"], e["vendor_advisory_id"], e["asset_id"]) for e in events} == {
        (vendor, advisory, assets[0][1])}
    assert stage_personal_advisories(app, evaluator, [tenant, other]) == 1
    assert stage_global_advisories(app, evaluator, [tenant, other]) == 1
    assert stage_personal_advisories(app, evaluator, [tenant, other]) == 0
    assert stage_global_advisories(app, evaluator, [tenant, other]) == 0
    sent.clear()
    assert deliver_personal_advisory_one(owner, settings, ORIGIN, capture) == "ACCEPTED"
    personal = sent.pop()
    assert "Confirmed affected: 2 customers, 2 devices." in personal["body"]
    assert vendor + "%3A" in personal["body"]
    assert VENDORS[vendor] in personal["body"] and cve in personal["body"]
    assert deliver_global_advisory_one(global_worker, settings, ORIGIN, capture) == "ACCEPTED"
    external = sent.pop()
    assert external["recipients"] == [email]
    assert "1 affected device in your subscription scope." in external["body"]
    assert VENDORS[vendor] in external["body"] and cve in external["body"]
    assert source_product in external["body"]
    for mail in (personal, external):
        assert "Private Site" not in mail["body"] and "private-" not in mail["body"]
        assert str(tenant) not in mail["body"] and str(other) not in mail["body"]
    if vendor in {"netgate", "microsoft"}:
        assert "Unscored" in external["body"] and "KEV" in external["body"]
    else:
        assert "High" in external["body"]


def test_upgrade_preserves_consent_selection_and_function_grants(tenant_context):
    """Expand validation without subscribing any old recipient to additional sources."""
    import os
    import subprocess
    import sys

    from sqlalchemy import create_engine

    owner, *_ = tenant_context
    database = "notifications_upgrade_" + uuid4().hex[:12]
    admin = create_engine(owner.url, isolation_level="AUTOCOMMIT")
    target_url = owner.url.set(database=database)
    target = create_engine(target_url)
    try:
        with admin.connect() as conn:
            conn.exec_driver_sql(f"CREATE DATABASE {database}")

        def migrate(revision):
            subprocess.run([sys.executable, "-m", "alembic", "upgrade", revision],
                           cwd=FIXTURES.parents[1], check=True, capture_output=True,
                           env={**os.environ, "BEACON_DATABASE_URL": target_url.render_as_string(
                               hide_password=False)})

        migrate("0120_api_tokens")
        person, contact = uuid4(), uuid4()
        with target.begin() as conn:
            conn.execute(text("""
              INSERT INTO personal_advisory_subscriptions(principal_id,generation,verified_at,enabled,vendors)
              VALUES (:person,gen_random_uuid(),clock_timestamp(),true,ARRAY['fortinet','cisco','microsoft'])
            """), {"person": person})
            conn.execute(text("""
              INSERT INTO global_advisory_contacts(id,email,verified_at,enabled,scope,customer_ids,vendors,
                  critical,high,kev,verification_status)
              VALUES (:contact,'synthetic@example.test',clock_timestamp(),true,'all',ARRAY[]::uuid[],
                  ARRAY['fortinet','cisco','microsoft'],true,false,true,'VERIFIED')
            """), {"contact": contact})
            snapshot = [conn.scalar(text(f"SELECT to_jsonb(t) FROM {table} t"))
                        for table in ("personal_advisory_subscriptions", "global_advisory_contacts")]
            signatures = ("configure_personal_advisory_subscription", "global_advisory_save",
                          "personal_advisory_candidates", "enqueue_personal_advisory",
                          "global_advisory_candidates", "enqueue_global_advisory")
            acl = conn.execute(text("SELECT oid,proname,proacl::text,prosecdef,proconfig FROM pg_proc "
                                    "WHERE pronamespace='public'::regnamespace AND proname=ANY(:names) "
                                    "ORDER BY proname"), {"names": list(signatures)}).all()
        migrate("head")
        with target.begin() as conn:
            assert snapshot == [conn.scalar(text(f"SELECT to_jsonb(t) FROM {table} t"))
                                for table in ("personal_advisory_subscriptions", "global_advisory_contacts")]
            assert acl == conn.execute(text("SELECT oid,proname,proacl::text,prosecdef,proconfig "
                "FROM pg_proc WHERE pronamespace='public'::regnamespace "
                "AND proname=ANY(:names) ORDER BY proname"),
                {"names": list(signatures)}).all()
            changed_at = text("SELECT enabled_changed_at FROM cve_selection WHERE vendor='netgate'")
            stamp = conn.scalar(changed_at)
            conn.execute(text("UPDATE cve_selection SET enabled=enabled WHERE vendor='netgate'"))
            assert conn.scalar(changed_at) == stamp
            conn.execute(text("UPDATE cve_selection SET enabled=NOT enabled WHERE vendor='netgate'"))
            assert conn.scalar(changed_at) > stamp
    finally:
        target.dispose()
        with admin.connect() as conn:
            conn.exec_driver_sql(f"DROP DATABASE IF EXISTS {database}")
        admin.dispose()
