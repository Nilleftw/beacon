"""Synthetic PostgreSQL worker/read-model proof for exact native source identities.

The Netgate retained fixture is not a real signed bulletin; the ingestion boundary
authenticates real signatures separately. These tests deliberately insert the
already-retained bytes to isolate evaluation, revision and read-model behavior.
"""
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon import direct_vendor_evidence as direct
from beacon.advisory_status import CatalogIndices, advisory_status
from beacon.api import ApiSettings, create_app
from beacon.db import Advisory, AdvisoryProductScope, AdvisoryRevision
from beacon.findings import finding_overview, list_findings
from beacon.internal_advisory_report import internal_advisory_report
from beacon.inventory import AssetInput, create_asset, create_site
from beacon.jobs import process_one, reconcile_tenant
from beacon.kev import KEV_URL
from beacon.kev_db import import_kev

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[1] / "fixtures"
HPE_URL = "https://csaf.arubanetworking.hpe.com/2026/hpe_networking_-_hpesbnw99999.json"
NETGATE_URL = "https://docs.netgate.com/downloads/pfSense-SA-26_99.synthetic.asc"


def test_direct_vendor_jobs_and_positive_kev_projection(tenant_context):  # noqa: F811
    owner, app, tenant, other_tenant, operator, (outside, viewer) = tenant_context

    def retain(vendor, fixture, url, *, revision=False):
        raw = (ROOT / "direct-vendor" / fixture).read_bytes()
        doc = direct.read(vendor, raw, url)
        with owner.begin() as conn:
            if not revision:
                conn.execute(insert(Advisory).values(vendor=vendor, vendor_advisory_id=doc.id))
            conn.execute(insert(AdvisoryRevision).values(
                vendor=vendor, vendor_advisory_id=doc.id, content_sha256=doc.digest, raw_evidence=raw,
                source_url=url, parse_status="INCOMPLETE", issues=[], published_date=doc.announced,
                updated_date=doc.updated))
            conn.execute(insert(AdvisoryProductScope).values(
                vendor=vendor, vendor_advisory_id=doc.id, revision_sha256=doc.digest,
                products=sorted(doc.products)))
        return doc.id, doc.digest

    hpe_id, digest = retain("hpe", "hpe-initial.json", HPE_URL)
    netgate_id, netgate_digest = retain("netgate", "netgate-retained-synthetic.asc", NETGATE_URL)
    kev = json.loads((ROOT / "cisa-kev-mini.json").read_bytes())
    original = kev["vulnerabilities"][0]
    kev["vulnerabilities"] = [{**original, "cveID": f"CVE-2026-99999{index}"} for index in range(4)]
    kev["count"] = 4
    import_kev(owner, json.dumps(kev).encode(), KEV_URL)
    site = create_site(app, operator, tenant, "Synthetic direct source")
    hpe = create_asset(app, operator, tenant, AssetInput(
        site, "switch.example", "hpe", "aos-cx", "10.13.0003"))
    gate = create_asset(app, operator, tenant, AssetInput(
        site, "gateway.example", "netgate", "pfsense ce", "2.8.1"))
    for _ in range(2):
        job = process_one(app, operator, tenant)
        assert job and job["status"] == "DONE" and job["match_state"] == "AFFECTED", job
    assert process_one(app, operator, tenant) is None
    rows = {r["asset_id"]: r for r in list_findings(app, operator, tenant)}
    assert rows[hpe]["latest_revision_sha256"] == digest
    assert rows[hpe]["matched_cves"] == ["CVE-2026-999990"]
    assert rows[hpe]["matched_cvss_scores"][0]["severity"] == "HIGH"
    assert [r["cve"] for r in rows[hpe]["matched_kev"]] == ["CVE-2026-999990"]
    assert not rows[hpe].get("direct_first_fixed")  # Mixed/contradictory bulletin.
    assert rows[gate]["matched_cves"] == ["CVE-2026-999993"]
    assert rows[gate]["matched_cvss_scores"] == [] and not rows[gate].get("direct_first_fixed")
    overview = finding_overview(app, operator, tenant, include_unassessed=True)
    groups = {r["advisory_id"]: r for r in overview["items"]}
    assert groups[hpe_id]["source_format"] == "HPE_CSAF"
    assert groups[hpe_id]["open_kev_cves"] == ["CVE-2026-999990"]
    assert groups[hpe_id]["matched_severity"] == "HIGH"
    assert groups[netgate_id]["source_format"] == "NETGATE_ASC"
    assert groups[netgate_id]["open_kev_cves"] == ["CVE-2026-999993"]
    status = {r["advisory_id"]: r for r in advisory_status(app, operator, None, CatalogIndices())["items"]}
    assert status[hpe_id]["open_kev_cves"] == ["CVE-2026-999990"]
    assert status[netgate_id]["open_kev_cves"] == ["CVE-2026-999993"]
    with TestClient(create_app(ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                                           tenant, operator.id))) as client:
        result = client.get("/api/advisories")
        assert result.status_code == 200
        actual = {r["advisory_id"]: r for r in result.json()["items"]}
        for vendor, aid, sha, fmt in (("hpe", hpe_id, digest, "HPE_CSAF"),
                                     ("netgate", netgate_id, netgate_digest, "NETGATE_ASC")):
            assert actual[aid]["source_format"] == fmt and actual[aid]["title"]
            assert actual[aid]["asset_impact"]["affected_assets"] == 1
            revision = client.get(f"/api/advisories/{vendor}/{aid}/revisions/{sha}")
            assert revision.status_code == 200
            evidence = revision.json()
            assert evidence["source_format"] == fmt and evidence["affected_version_groups"]
            asset = hpe if vendor == "hpe" else gate
            finding = next(row for row in client.get("/api/findings").json()["items"]
                           if row["asset_id"] == str(asset))
            path = f"/api/findings/{asset}/{vendor}/{aid}"
            assigned = client.put(path + "/assignment", json={
                "assignee_id": str(operator.id), "expected_assignee_id": None, "expected_revision": 0,
            })
            assert assigned.status_code == 200 and assigned.json()["assignee"]["is_me"], assigned.text
            assert assigned.json()["revision"] == 1
            assert client.get(path + "/assignment").json()["assignee"]["id"] == str(operator.id)
            change = {
                "state": "INVESTIGATING", "reason": "Synthetic direct-source review",
                "expected_event_id": None, "expected_revision_sha256": sha,
                "expected_asset_fingerprint": finding["latest_asset_fingerprint"],
            }
            updated = client.post(path + "/workflow", json=change)
            assert updated.status_code == 200, updated.text
            assert client.get(path + "/workflow").json()["items"][0]["reason"] == change["reason"]
            assert client.post(path + "/workflow", json=change).status_code == 409
            report_response = client.get("/api/internal-advisory-report", params={"vendor": vendor,
                                         "advisory_id": aid})
            assert report_response.status_code == 200, report_response.text
            report = report_response.json()
            assert report["title"] == actual[aid]["title"] and report["cves"] == evidence["cves"]
            assert report["counts"]["affected_firmware"] == 1 and report["counts"]["fixed"] == 0
            for denied_tenant, denied_principal in ((tenant, viewer), (other_tenant, outside)):
                denied_settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                                              denied_tenant, denied_principal.id)
                with TestClient(create_app(denied_settings)) as denied:
                    assert denied.put(path + "/assignment", json={"assignee_id": str(denied_principal.id),
                                      "expected_assignee_id": str(operator.id), "expected_revision": 1}
                                      ).status_code in {403, 404}
                    assert denied.post(path + "/workflow", json=change).status_code in {403, 404}
    _, fixed_revision = retain("hpe", "hpe-fix.json", HPE_URL, revision=True)
    stale = list_findings(app, operator, tenant, asset_id=hpe)[0]
    assert stale["evaluation_stale"] and stale["matched_cves"] == [] and not stale.get("direct_first_fixed")
    pending = internal_advisory_report(app, operator, "hpe", hpe_id)
    assert pending["counts"]["needs_review"] == 1 and not pending["remediation_targets"]
    assert pending["rows"][0]["fix"] == "Not confirmed"
    assert reconcile_tenant(app, operator, tenant) == 1
    assert process_one(app, operator, tenant)["match_state"] == "AFFECTED"
    current = list_findings(app, operator, tenant, asset_id=hpe)[0]
    assert current["direct_first_fixed"] == {
        "version": "10.13.0006", "source": "HPE CSAF", "revision": fixed_revision, "advisory": hpe_id,
        "product": "aos-cx", "installed": "10.13.0003", "model": None, "platform": None, "edition": None,
    }
    confirmed = internal_advisory_report(app, operator, "hpe", hpe_id)
    assert confirmed["rows"][0]["fix"] == "10.13.0006 (HPE CSAF; model compatibility not verified)"
    _, latest = retain("hpe", "hpe-correction.json", HPE_URL, revision=True)
    stale = list_findings(app, operator, tenant, asset_id=hpe)[0]
    assert stale["evaluation_stale"] and stale["matched_cves"] == [] and not stale.get("direct_first_fixed")
    pending = internal_advisory_report(app, operator, "hpe", hpe_id)
    assert pending["counts"]["needs_review"] == 1 and not pending["remediation_targets"]
    assert pending["rows"][0]["fix"] == "Not confirmed"
    assert reconcile_tenant(app, operator, tenant) == 1
    reevaluated = process_one(app, operator, tenant)
    assert reevaluated and reevaluated["status"] == "DONE" and reevaluated["match_state"] == "NOT_AFFECTED"
    current = list_findings(app, operator, tenant, asset_id=hpe)[0]
    assert current["latest_revision_sha256"] == latest and not current["evaluation_stale"]
    assert current["matched_cves"] == [] and current["matched_kev"] == []
    after = finding_overview(app, operator, tenant, include_unassessed=True)
    group = next(r for r in after["items"] if r["advisory_id"] == hpe_id)
    assert group["not_affected_assets"] == 1
    assert group["verified_fixed_assets"] == 0 and group["completed_decisions"] == 0
    corrected = internal_advisory_report(app, operator, "hpe", hpe_id)
    assert corrected["counts"]["not_affected"] == 1 and corrected["counts"]["fixed"] == 0
    assert corrected["counts"]["completed"] == 0 and not corrected["remediation_targets"]
