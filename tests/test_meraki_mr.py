"""MR matches only the reviewed firmware cohort and specific affected CVE."""

import hashlib
import json

import pytest

from fortiwatch.cisco_matching import cisco_finding_metadata, cisco_matched_cvss, evaluate_cisco
from fortiwatch.matching import AssetSoftware
from fortiwatch.meraki_mr import MR_PRODUCT_ID, mr_release

ADVISORY_ID = "cisco-sa-synthetic-mr"


def payload():
    families = [
        ("Cisco Meraki MR Wireless Access Points Software", MR_PRODUCT_ID),
        ("Cisco Meraki MX Firmware", "CSAFPID-204724"),
        ("Cisco Meraki MV Firmware", "CSAFPID-305284"),
    ]
    return {
        "document": {
            "csaf_version": "2.0", "tracking": {"id": ADVISORY_ID, "status": "final"},
            "notes": [{}, {"title": "Vulnerable Products", "text": "Synthetic scope"},
                      {}, {}, {}, {"title": "Fixed Software", "text": "Synthetic reviewed rows"}],
        },
        "product_tree": {"branches": [{"name": "Cisco", "category": "vendor", "branches": [
            {"name": family, "category": "product_family",
             "product": {"name": family + " ", "product_id": pid}} for family, pid in families
        ]}]},
        "vulnerabilities": [{
            "cve": cve,
            "product_status": {"known_affected": ["CSAFPID-305284", "CSAFPID-204724"]
                               + ([MR_PRODUCT_ID] if i == 1 else [])},
            "scores": [{"products": [MR_PRODUCT_ID],
                        "cvss_v3": {"version": "3.1", "baseSeverity": "CRITICAL"}}],
        } for i, cve in enumerate((
            "CVE-2026-76463", "CVE-2026-76464", "CVE-2026-76467", "CVE-2026-76468",
            "CVE-2026-76469", "CVE-2026-76470", "CVE-2026-76472",
        ))],
    }


def reviewed(doc, monkeypatch):
    raw = json.dumps(doc).encode()
    monkeypatch.setattr("fortiwatch.meraki_mr.REVIEWED_MR_REVISIONS",
                        {(ADVISORY_ID, hashlib.sha256(raw).hexdigest())})
    return raw


@pytest.mark.parametrize(("model", "version", "state"), [
    ("MR42", "30.7.2", "AFFECTED"), ("MR42E", "30.7.3", "NOT_AFFECTED"),
    ("MR45", "31.1.8", "AFFECTED"), ("MR55", "31.1.8.1", "NOT_AFFECTED"),
    ("MR55", "31.1.8.2", "NOT_AFFECTED"), ("MR46", "31.1.8", "UNKNOWN"),
    ("MR46", "32.2.4", "AFFECTED"), ("MR46", "32.2.4.1", "AFFECTED"),
    ("MR36", "32.2.5", "NOT_AFFECTED"), ("MR56", "33.1.2", "AFFECTED"),
    ("MR57", "33.1.3", "NOT_AFFECTED"), ("MR45", "32.2.4", "UNKNOWN"),
    ("MR42", "33.1.2", "UNKNOWN"), ("MR46", "32.1.7", "UNKNOWN"),
    ("MR999", "32.2.4", "UNKNOWN"), (None, "32.2.4", "UNKNOWN"),
    ("MS225", "32.2.4", "UNKNOWN"), ("MR46", "MR 32.2.4", "UNKNOWN"),
    ("MR46", "32.02.4", "UNKNOWN"), ("MR46", "32.2.4-beta", "UNKNOWN"),
])
def test_mr_reviewed_model_train_boundaries(monkeypatch, model, version, state):
    raw = reviewed(payload(), monkeypatch)
    result = evaluate_cisco(raw, AssetSoftware("meraki_mr", version, model=model))
    assert (result.state, result.exposure) == (state, "UNKNOWN")
    if state == "NOT_AFFECTED":
        assert result.fixed_version is not None
    if state == "AFFECTED":
        assert "/document/notes/5/text" in result.evidence_pointers
        metadata = cisco_finding_metadata(raw, ADVISORY_ID)
        assert cisco_matched_cvss(metadata.entries, metadata.cves, list(result.evidence_pointers)) == [{
            "cve": "CVE-2026-76464", "severity": "CRITICAL", "cvss_version": "3.1",
            "source_pointer": "/vulnerabilities/1/scores/0",
        }]


@pytest.mark.parametrize(
    "change", ["extra_cve", "duplicate_id", "missing_note", "contradiction", "wrong_cve"],
)
def test_mr_review_requires_exact_cve_identity(monkeypatch, change):
    doc = payload()
    if change == "extra_cve":
        doc["vulnerabilities"][0]["product_status"]["known_affected"].append(MR_PRODUCT_ID)
    elif change == "duplicate_id":
        doc["product_tree"]["full_product_names"] = [{"name": "Other", "product_id": MR_PRODUCT_ID}]
    elif change == "missing_note":
        doc["document"]["notes"].pop()
    elif change == "wrong_cve":
        doc["vulnerabilities"][2]["cve"] = "CVE-2026-76465"
    else:
        doc["vulnerabilities"][1]["product_status"]["fixed"] = [MR_PRODUCT_ID]
    raw = reviewed(doc, monkeypatch)
    assert evaluate_cisco(raw, AssetSoftware("meraki_mr", "32.2.4", model="MR46")).state == "UNKNOWN"


def test_mr_revision_and_family_isolation(monkeypatch):
    raw = reviewed(payload(), monkeypatch)
    assert evaluate_cisco(raw + b"\n", AssetSoftware("meraki_mr", "32.2.4", model="MR46")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("meraki_ms", "32.2.4", model="MS225")).state == "UNKNOWN"
    assert mr_release("31.1.8.1") == (31, 1, 8, 1)
    assert mr_release("31.1.8.0.1") is None
