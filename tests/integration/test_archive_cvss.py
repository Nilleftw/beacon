"""CNA ratings are derived from retained public evidence without reimporting it."""

import hashlib
import json
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.api import ApiSettings, create_app
from beacon.db import Advisory, AdvisoryRevision

pytestmark = pytest.mark.integration


def test_catalog_and_revision_expose_general_cna_rating(tenant_context, monkeypatch):  # noqa: F811
    owner, _, tenant, _, principal, _ = tenant_context
    monkeypatch.setenv("BEACON_VENDOR_MODULES_ARCHIVE", "1")
    cases = [
        ("palo_alto", "Palo Alto Networks", "PAN-OS", "CVE-2099-111111", "cvssV4_0",
         dict(version="4.0", baseSeverity="MEDIUM", baseScore=5.2,
              vectorString="CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U"),
         "CVSS-BT", None),
        ("ubiquiti", "Ubiquiti Inc", "UniFi Network Application", "CVE-2099-111112", "cvssV3_1",
         dict(version="3.1", baseSeverity="HIGH", baseScore=7.2,
              vectorString="CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"),
         "CVSS-B", 7.2),
        ("juniper", "Juniper Networks", "Junos OS", "CVE-2099-111113", "cvssV4_0",
         dict(version="4.0", baseSeverity="HIGH", baseScore=8.2,
              vectorString="CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L"),
         "CVSS-B", 8.2),
    ]
    bulletin = "https://community.ui.com/releases/Security-Advisory-Bulletin-074/01234567-1234-1234-1234-0123456789ab"
    digests = {}
    with owner.begin() as conn:
        for vendor, name, product, cve, key, metric, _, _ in cases:
            metrics = [{key: metric, "scenarios": [{"lang": "en", "value": "GENERAL"}]}]
            if vendor == "juniper":
                metrics.append({"cvssV3_1": {
                    "version": "3.1", "baseSeverity": "MEDIUM", "baseScore": 5.9,
                    "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
                }, "scenarios": [{"lang": "en", "value": "GENERAL"}]})
            raw = json.dumps({
                "dataType": "CVE_RECORD", "dataVersion": "5.2",
                "cveMetadata": {"cveId": cve, "state": "PUBLISHED",
                                "datePublished": "2026-12-01T10:00:00Z",
                                "dateUpdated": "2026-12-01T10:00:00Z"},
                "containers": {"cna": {"title": "Synthetic rating" if vendor != "ubiquiti" else "",
                    "problemTypes": [{"descriptions": [{"lang": "en", "cweId": "CWE-78",
                        "description": "CWE-78 OS command injection"}]}],
                    "references": [{"url": bulletin}], "affected": [
                    {"vendor": name, "product": product, "versions": [
                        {"version": "0", "lessThan": "1.0", "status": "affected"}]}],
                    "metrics": metrics}},
            }).encode()
            digest = hashlib.sha256(raw).hexdigest()
            digests[cve] = digest
            conn.execute(insert(Advisory).values(vendor=vendor, vendor_advisory_id=cve))
            conn.execute(insert(AdvisoryRevision).values(
                vendor=vendor, vendor_advisory_id=cve, content_sha256=digest, raw_evidence=raw,
                source_url=f"https://www.cve.org/CVERecord?id={cve}", parse_status="INCOMPLETE", issues=[]))
    with TestClient(create_app(ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                                          tenant, principal.id))) as client:
        response = client.get("/api/advisories")
        assert response.status_code == 200
        items = {item["advisory_id"]: item for item in response.json()["items"]}
        for vendor, _, _, cve, key, metric, kind, base in cases:
            rating = {"kind": kind, "cvss_version": metric["version"], "severity": metric["baseSeverity"],
                      "score": metric["baseScore"], "vector": metric["vectorString"],
                      "source_pointer": f"/containers/cna/metrics/0/{key}"}
            detail = client.get(f"/api/advisories/{vendor}/{cve}/revisions/{digests[cve]}")
            assert detail.status_code == 200
            for record in (items[cve], detail.json()):
                assert record["advisory_severity"] == metric["baseSeverity"]
                assert record["advisory_cvss_base_score"] == base
                assert record["advisory_cvss_rating"] == rating
                assert record["title"] == ("Synthetic rating" if vendor != "ubiquiti"
                                           else "UniFi Network Application: OS command injection")
                assert record["advisory_title_source"] == ("cna_title" if vendor != "ubiquiti"
                                                           else "cna_problem_type")
            if vendor == "ubiquiti":
                assert detail.json()["cvelist_vendor_references"] == [
                    {"label": "Security Advisory Bulletin 074", "url": bulletin}]


def test_fortinet_common_multi_cve_rating_and_ambiguous_entries(tenant_context):  # noqa: F811
    import copy

    from test_tenant_isolation import CSAF_RAW, CSAF_URL

    from beacon.importer import import_csaf

    owner, _, tenant, _, principal, _ = tenant_context
    expected = {"scope": "common", "cvss_version": "3.1", "kind": "CVSS-B", "score": 8.1,
                "severity": "HIGH", "cve_count": 2}
    cases = {}
    for i, variant in enumerate(("common", "mixed", "missing", "conflict")):
        doc = json.loads(CSAF_RAW)
        advisory = f"FG-IR-26-9{i:02}"
        doc["document"]["tracking"]["id"] = advisory
        entry = doc["vulnerabilities"][0]
        metric = {"version": "3.1", "baseScore": 8.1, "baseSeverity": "HIGH", "temporalScore": 7.7,
                  "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C"}
        entry["scores"][0]["cvss_v3"] = metric
        entries = [copy.deepcopy(entry) for _ in range(7)]
        for idx, vuln in enumerate(entries):
            vuln["cve"] = "CVE-2099-126176" if idx < 4 else "CVE-2099-126177"
        if variant == "mixed":
            entries[-1]["scores"][0]["cvss_v3"]["baseScore"] = 8.0
        elif variant == "missing":
            entries[-1]["scores"] = []
        elif variant == "conflict":
            entries[-1]["scores"].append({
                "cvss_v3": {**metric, "baseScore": 9.1, "baseSeverity": "CRITICAL"},
            })
        doc["vulnerabilities"] = entries
        raw = json.dumps(doc).encode()
        result = import_csaf(owner, raw, CSAF_URL.replace("26-247", advisory.removeprefix("FG-IR-").lower()))
        cases[advisory] = (variant, result["content_sha256"])
    with TestClient(create_app(ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                                          tenant, principal.id))) as client:
        response = client.get("/api/advisories")
        assert response.status_code == 200
        items = {item["advisory_id"]: item for item in response.json()["items"]}
        for advisory, (variant, digest) in cases.items():
            detail = client.get(f"/api/advisories/fortinet/{advisory}/revisions/{digest}")
            assert detail.status_code == 200
            assert items[advisory]["advisory_cvss_base_score"] == (8.1 if variant == "common" else None)
            assert items[advisory].get("advisory_cvss_rating") == (expected if variant == "common" else None)
            assert detail.json().get("advisory_cvss_rating") == (expected if variant == "common" else None)
