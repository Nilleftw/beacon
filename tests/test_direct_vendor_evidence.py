"""Synthetic source-native matching and immutable pointer attribution."""
import hashlib
import json

import pytest

from beacon import direct_vendor_evidence as direct
from beacon.advisory_status import CveIndex
from beacon.matching import AssetSoftware

HPE_ID = "HPESBNW99999"
HPE_URL = "https://csaf.arubanetworking.hpe.com/2026/hpe_networking_-_hpesbnw99999.json"
NETGATE_ID = "pfSense-SA-26_99.synthetic"
NETGATE_URL = f"https://docs.netgate.com/downloads/{NETGATE_ID}.asc"
CVE_A = "CVE-2026-999990"
CVE_B = "CVE-2026-999991"
CVE_C = "CVE-2026-999992"
POSITIVE = ">=10.13.0000|<=10.13.0005"
FIXED = "10.13.0006"


def hpe_raw(*, corrected=False, mixed=False) -> bytes:
    def node(pid):
        range_rule = pid.startswith(">")
        return {"category": "product_version_range" if range_rule else "product_version",
                "name": "vers:semver/" + pid if range_rule else pid,
                "product": {"name": "AOS-CX", "product_id": pid}}
    def score(pid, value, severity):
        return {"products": [pid], "cvss_v3": {"version": "3.1", "baseScore": value,
                                              "baseSeverity": severity}}
    initial_status = "known_not_affected" if corrected else "known_affected"
    vulns = [{"cve": CVE_A, "product_status": {initial_status: [POSITIVE], "fixed": [FIXED]},
              "scores": [score(POSITIVE, 7.5, "HIGH")]}]
    if mixed:
        vulns += [{"cve": CVE_B, "product_status": {"known_not_affected": [POSITIVE], "fixed": [FIXED]},
                   "scores": [score(POSITIVE, 9.8, "CRITICAL")]},
                  {"cve": CVE_C, "product_status": {"known_affected": [POSITIVE],
                                                  "known_not_affected": [POSITIVE], "fixed": [FIXED]},
                   "scores": [score(POSITIVE, 10.0, "CRITICAL")]}]
    return json.dumps({
        "document": {"csaf_version": "2.0", "title": "Synthetic AOS-CX bulletin",
                     "publisher": {"category": "vendor", "name": "HPE Networking",
                                   "namespace": "https://www.hpe.com/support/security-response-policy"},
                     "tracking": {"id": HPE_ID, "status": "final",
                                  "initial_release_date": "2026-01-01T00:00:00Z",
                                  "current_release_date": "2026-01-02T00:00:00Z" if corrected
                                  else "2026-01-01T00:00:00Z"}},
        "product_tree": {"branches": [{"category": "vendor", "name": "HPE Networking",
                                      "branches": [{"category": "product_name", "name": "AOS-CX",
                                                    "branches": [node(POSITIVE), node(FIXED)]}]}]},
        "vulnerabilities": vulns,
    }).encode()


def netgate_raw(*, multiple=False) -> bytes:
    cves = CVE_A + (" " + CVE_B if multiple else "")
    # Synthetic armor for read-retained contract only; the ingestion adapter
    # verifies signatures before writing an immutable DB revision.
    message = f"""-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

{NETGATE_ID} Security Advisory

Topic:          Synthetic signed advisory
Category:       pfSense Base System
Module:         webgui
Announced:      2026-04-29
CVE ID:         {cves}
Affects:        pfSense Plus software versions <= 26.03
                pfSense CE software versions <= 2.8.1
Corrected:      2026-04-07 18:23:14 UTC (pfSense Plus master, 26.07)
                2026-04-07 18:23:14 UTC (pfSense CE master, 2.9.0)

0.   Revision History
v1.0  2026-04-29 Synthetic SA
I.   Background
Synthetic only.
-----BEGIN PGP SIGNATURE-----
SYNTHETIC
-----END PGP SIGNATURE-----
"""
    return message.encode()


def test_hpe_positive_scope_and_immutable_identity():
    raw = hpe_raw(mixed=True)
    digest = hashlib.sha256(raw).hexdigest()
    result = direct.evaluate("hpe", raw, HPE_URL, AssetSoftware("aos-cx", "10.13.0003"),
                             expected_digest=digest, expected_id=HPE_ID)
    assert result.state == "AFFECTED" and result.exposure == "UNKNOWN" and result.fixed_version is None
    info = direct.metadata("hpe", raw, HPE_URL, expected_digest=digest, expected_id=HPE_ID)
    assert info["source_format"] == "HPE_CSAF" and info["cves"] == [CVE_A, CVE_B, CVE_C]
    assert info["advisory_cvss_base_score"] is None
    index = CveIndex({}, direct.evidence_map("hpe", raw, HPE_URL, expected_digest=digest))
    assert index.matches("hpe", {("aos-cx", result.evidence_pointers)}) == {CVE_A}
    scores = direct.matched_scores("hpe", raw, HPE_URL, list(result.evidence_pointers))
    assert [score["cve"] for score in scores] == [CVE_A] and scores[0]["severity"] == "HIGH"
    assert direct.evaluate("hpe", raw, HPE_URL, AssetSoftware("aos-cx", "10.13.0003"),
                           expected_digest="0" * 64).state == "UNKNOWN"
    with pytest.raises(ValueError):
        direct.metadata("hpe", raw, HPE_URL, expected_id="other")
    assert not direct.is_source("netgate", HPE_URL)


def test_netgate_retained_bounds_no_unverified_fix_or_multi_cve_attribution():
    raw = netgate_raw()
    digest = hashlib.sha256(raw).hexdigest()
    query = AssetSoftware("pfSense CE", "2.8.1")
    affected = direct.evaluate("netgate", raw, NETGATE_URL, query, expected_digest=digest)
    assert affected.state == "AFFECTED" and affected.fixed_version is None
    validated = direct.evaluate("netgate", raw, NETGATE_URL, query,
                                released=frozenset({("pfsense ce", "2.9.0")}))
    assert validated.fixed_version == "2.9.0"
    assert direct.evaluate("netgate", raw, NETGATE_URL,
                           AssetSoftware("pfSense CE", "2.9.0")).state == "NOT_AFFECTED"
    assert direct.evaluate("netgate", raw, NETGATE_URL,
                           AssetSoftware("pfSense CE", "2.9.1")).state == "UNKNOWN"
    info = direct.metadata("netgate", raw, NETGATE_URL)
    assert info["source_format"] == "NETGATE_ASC"
    assert info["advisory_severity"] is None and info["advisory_cvss_base_score"] is None
    assert direct.evidence_map("netgate", raw, NETGATE_URL) == {"Affects": {CVE_A}}
    assert not direct.evidence_map("netgate", netgate_raw(multiple=True), NETGATE_URL)
    assert not direct.is_source(
        "netgate", NETGATE_URL.replace("docs.netgate.com", "docs.netgate.com.evil.test"))
