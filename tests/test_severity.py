"""Vendor CVSS labels are attributed only to an exact matched product entry."""

from copy import deepcopy
from pathlib import Path
from typing import cast

from fortiwatch.csaf import normalize_csaf
from fortiwatch.severity import matched_cvss_scores, matched_severity_increased

ROOT = Path(__file__).resolve().parents[1]
RAW = (ROOT / "tests/fixtures/live-csaf/fg-ir-26-247.csaf.json").read_bytes()
URL = ("https://filestore.fortinet.com/fortiguard/psirt/"
       "csaf_improper-certificate-validation-in-radius-protocol_fg-ir-26-247.json")


def test_matched_fortimanager_score_uses_exact_vulnerability_and_product() -> None:
    parsed = normalize_csaf(RAW, URL)
    entries = cast(list[dict[str, object]], parsed["entries"])
    pointer = ["/vulnerabilities/2/product_status/known_affected/0"]
    assert matched_cvss_scores(entries, "fortimanager", None, pointer) == [{
        "cve": "CVE-2026-126232", "severity": "HIGH", "cvss_version": "3.1",
        "source_pointer": "/vulnerabilities/2/scores/0",
    }]
    assert matched_cvss_scores(entries, "fortianalyzer", None, pointer) == []
    assert matched_cvss_scores(entries, "fortimanager", None,
                               ["/vulnerabilities/1/product_status/known_affected/0"]) == []


def test_malformed_severity_is_not_displayed() -> None:
    entries: list[dict[str, object]] = [{"cve": "CVE-2026-126232", "scores": [
        {"products": ["FortiManager"], "cvss_v3": {
            "version": "3.1", "baseSeverity": ["HIGH"]}},
        {"products": ["FortiAnalyzer"], "cvss_v3": {
            "version": "3.1", "baseSeverity": "HIGH"}},
    ]}]
    assert matched_cvss_scores(entries, "fortimanager", None,
                               ["/vulnerabilities/0/product_status/known_affected/0"]) == []


def test_severity_escalation_needs_same_matched_cve_and_exact_product() -> None:
    entries = cast(list[dict[str, object]], normalize_csaf(RAW, URL)["entries"])
    elevated = deepcopy(entries)
    elevated[2]["scores"][0]["cvss_v3"]["baseSeverity"] = "CRITICAL"
    pointers = ["/vulnerabilities/2/product_status/known_affected/0"]
    assert matched_severity_increased(entries, pointers, elevated, pointers,
                                      "fortimanager", None)
    assert not matched_severity_increased(elevated, pointers, entries, pointers,
                                          "fortimanager", None)
    assert not matched_severity_increased(entries, pointers, elevated, pointers,
                                          "fortianalyzer", None)
    assert not matched_severity_increased(entries, pointers, elevated, pointers,
                                          "fortimanager", "windows")
    elevated[2]["cve"] = "CVE-2026-999999"
    assert not matched_severity_increased(entries, pointers, elevated, pointers,
                                          "fortimanager", None)
