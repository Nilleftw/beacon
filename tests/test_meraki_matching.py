"""Meraki MX/Z rules keep firmware, model, CVE and exposure separate."""

import hashlib
import json

import pytest

from fortiwatch.cisco_matching import cisco_finding_metadata, cisco_matched_cvss, evaluate_cisco
from fortiwatch.matching import AssetSoftware
from fortiwatch.meraki_matching import REVIEWED_MX_REVISIONS, meraki_release
from fortiwatch.meraki_mr import REVIEWED_CVES

RULES = tuple(REVIEWED_MX_REVISIONS.values())
ADVISORY_ID = "cisco-sa-synthetic-meraki"


def payload(cve):
    return {
        "document": {
            "csaf_version": "2.0", "tracking": {"id": ADVISORY_ID, "status": "final"},
            "notes": [
                {"title": "Summary"}, {"title": "Vulnerable Products", "text": "Synthetic scope"},
                {}, {}, {"title": "Fixed Software", "text": "Synthetic reviewed firmware"},
            ],
        },
        "product_tree": {"branches": [{"name": "Cisco", "category": "vendor", "branches": [{
            "name": "Cisco Meraki MX Firmware", "category": "product_family",
            "product": {"name": "Cisco Meraki MX Firmware ", "product_id": "CSAFPID-204724"},
        }]}]},
        "vulnerabilities": [{
            "cve": cve, "product_status": {"known_affected": ["CSAFPID-204724"]},
            "scores": [{
                "products": ["CSAFPID-204724"],
                "cvss_v3": {"version": "3.1", "baseSeverity": "HIGH"},
            }],
        }],
    }


def reviewed(document, monkeypatch, rule):
    raw = json.dumps(document).encode()
    monkeypatch.setattr("fortiwatch.meraki_matching.REVIEWED_MX_REVISIONS",
                        {(ADVISORY_ID, hashlib.sha256(raw).hexdigest()): rule})
    return raw


@pytest.mark.parametrize(("product", "model", "version", "expected"), [
    ("meraki_mx", "MX67", "16.2.1", "AFFECTED"),
    ("meraki_mx", "MX67", "16.1.9", "UNKNOWN"),
    ("meraki_mx", "MX67", "16.16.9", "UNKNOWN"),
    ("meraki_mx", "MX64", "17.5.9", "UNKNOWN"),
    ("meraki_mx", "MX64", "17.6.0", "AFFECTED"),
    ("meraki_mx", "MX65W", "17.5.9", "UNKNOWN"),
    ("meraki_mx", "MX400", "16.2.0", "AFFECTED"),
    ("meraki_mx", "MX400", "16.2.1", "UNKNOWN"),
    ("meraki_mx", "MX600", "17.6.0", "UNKNOWN"),
    ("meraki_mx", "MX67", "18.107.12", "AFFECTED"),
    ("meraki_mx", "MX67", "18.107.13", "NOT_AFFECTED"),
    ("meraki_mx", "MX67", "18.107.100", "NOT_AFFECTED"),
    ("meraki_mx", "MX67", "18.211.5", "AFFECTED"),
    ("meraki_mx", "MX67", "18.211.6", "NOT_AFFECTED"),
    ("meraki_z", "Z4", "19.1.7", "AFFECTED"),
    ("meraki_z", "Z4", "19.1.8", "NOT_AFFECTED"),
    ("meraki_z", "Z4", "19.2.1", "UNKNOWN"),
    ("meraki_z", "Z4", "26.1.1", "UNKNOWN"),
    ("meraki_z", "Z1", "17.6.0", "UNKNOWN"),
    ("meraki_z", "MX67", "17.6.0", "UNKNOWN"),
    ("meraki_mx", "Z4", "17.6.0", "UNKNOWN"),
    ("meraki_mx", None, "17.6.0", "UNKNOWN"),
    ("meraki_mx", "MX999", "17.6.0", "UNKNOWN"),
    ("meraki_mx", "MX67", "MX 18.107.12", "UNKNOWN"),
    ("meraki_mx", "MX67", "18.107.12-beta", "UNKNOWN"),
    ("meraki_mx", "MX67", "18.107", "UNKNOWN"),
])
def test_reviewed_model_and_firmware_bounds(monkeypatch, product, model, version, expected):
    rule = RULES[0]
    raw = reviewed(payload(rule.cve), monkeypatch, rule)
    result = evaluate_cisco(raw, AssetSoftware(product, version, model=model))
    assert (result.state, result.exposure) == (expected, "UNKNOWN")
    if expected == "NOT_AFFECTED":
        assert result.fixed_version is not None
        assert "/document/notes/4/text" in result.evidence_pointers
    if expected == "AFFECTED":
        assert "/document/notes/4/text" in result.evidence_pointers
        metadata = cisco_finding_metadata(raw, ADVISORY_ID)
        scores = cisco_matched_cvss(metadata.entries, metadata.cves, list(result.evidence_pointers))
        assert scores == [{"cve": rule.cve, "severity": "HIGH", "cvss_version": "3.1",
                           "source_pointer": "/vulnerabilities/0/scores/0"}]


@pytest.mark.parametrize(("version", "expected"), [
    ("18.107.11", "AFFECTED"), ("18.107.12", "NOT_AFFECTED"),
    ("18.211.3", "AFFECTED"), ("18.211.4", "NOT_AFFECTED"),
    ("19.1.3", "AFFECTED"), ("19.1.4", "NOT_AFFECTED"),
])
def test_second_cve_has_its_own_fixed_releases(monkeypatch, version, expected):
    rule = RULES[1]
    raw = reviewed(payload(rule.cve), monkeypatch, rule)
    assert evaluate_cisco(raw, AssetSoftware("meraki_mx", version, model="MX67")).state == expected


@pytest.mark.parametrize("change", ["cve", "contradiction", "extra_cve", "tree", "notes"])
def test_review_requires_expected_cve_and_evidence(monkeypatch, change):
    rule = RULES[0]
    doc = payload(rule.cve)
    if change == "cve":
        doc["vulnerabilities"][0]["cve"] = RULES[1].cve
    elif change == "contradiction":
        doc["vulnerabilities"][0]["product_status"]["fixed"] = ["CSAFPID-204724"]
    elif change == "extra_cve":
        doc["vulnerabilities"].append(doc["vulnerabilities"][0])
    elif change == "tree":
        doc["product_tree"]["full_product_names"] = [{"name": "Other", "product_id": "CSAFPID-204724"}]
    else:
        doc["document"]["notes"].pop()
    raw = reviewed(doc, monkeypatch, rule)
    assert evaluate_cisco(raw, AssetSoftware("meraki_mx", "18.107.12", model="MX67")).state == "UNKNOWN"


def test_changed_revision_and_qualifiers_remain_unknown(monkeypatch):
    rule = RULES[0]
    raw = reviewed(payload(rule.cve), monkeypatch, rule)
    asset = AssetSoftware("meraki_mx", "18.107.12", model="MX67")
    assert evaluate_cisco(raw + b"\n", asset).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("meraki_mx", asset.version,
                                             model=asset.model, edition="unreviewed")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("meraki_mr", asset.version, model="MR46")).state == "UNKNOWN"
    assert meraki_release("18.0107.12") is None


def test_legacy_mx_firmware_scope_uses_only_reviewed_trains(monkeypatch):
    rule = RULES[2]
    raw = reviewed(payload(rule.cve), monkeypatch, rule)
    for model, product, version, expected in (
        ("MX67", "meraki_mx", "18.211.2", "AFFECTED"),
        ("MX67", "meraki_mx", "18.211.3", "NOT_AFFECTED"),
        ("MX67", "meraki_mx", "18.210.2", "UNKNOWN"),
        ("Z4", "meraki_z", "18.107.12", "AFFECTED"),
        ("Z4", "meraki_z", "19.1.1", "UNKNOWN"),
        ("Z4", "meraki_z", "19.2.1", "UNKNOWN"),
        ("MX64", "meraki_mx", "17.5.9", "UNKNOWN"),
        ("MX64", "meraki_mx", "17.6.0", "AFFECTED"),
        ("MX600", "meraki_mx", "17.6.0", "UNKNOWN"),
    ):
        result = evaluate_cisco(raw, AssetSoftware(product, version, model=model))
        assert (result.state, result.exposure) == (expected, "UNKNOWN")


@pytest.mark.parametrize(("product", "model", "version", "expected"), [
    ("meraki_mx", "MX64", "17.6.0", "AFFECTED"),
    ("meraki_mx", "MX65", "17.10.0", "AFFECTED"),
    ("meraki_z", "Z3", "17.9.9", "AFFECTED"),
    ("meraki_z", "Z3C", "17.10.0", "AFFECTED"),
    ("meraki_z", "Z4", "17.9.9", "UNKNOWN"),
    ("meraki_mx", "MX85", "17.9.9", "UNKNOWN"),
    ("meraki_mx", "MX67", "17.5.9", "UNKNOWN"),
    ("meraki_mx", "MX68", "17.10.1", "NOT_AFFECTED"),
    ("meraki_mx", "MX68", "16.2.0", "UNKNOWN"),
    ("meraki_mx", "MX68", "18.107.1", "UNKNOWN"),
    ("meraki_mx", "Z3", "17.6.0", "UNKNOWN"),
])
def test_reviewed_2022_mx_z3_advisory_requires_revision_specific_scope(
    monkeypatch, product, model, version, expected,
):
    rule, = (value for value in RULES if value.cve == "CVE-2022-20933")
    doc = payload(rule.cve)
    doc["document"]["notes"].insert(4, {"title": "Workarounds"})
    raw = reviewed(doc, monkeypatch, rule)
    asset = AssetSoftware(product, version, model=model)
    result = evaluate_cisco(raw, asset)
    assert (result.state, result.exposure) == (expected, "UNKNOWN")
    if expected == "AFFECTED":
        assert "/document/notes/5/text" in result.evidence_pointers
        assert "/vulnerabilities/0/product_status/known_affected/0" in result.evidence_pointers
    assert evaluate_cisco(raw + b"\n", asset).state == "UNKNOWN"


def historical_multi_cve_payload(rule):
    doc = payload(rule.cve)
    doc["document"]["notes"].insert(4, {"title": "Workarounds"})
    doc["vulnerabilities"] = [
        payload(cve)["vulnerabilities"][0] for cve in (rule.cve, *rule.additional_cves)
    ]
    return doc


def test_historical_meraki_mx_multi_cve_scores_and_evidence(monkeypatch):
    rule = RULES[3]
    raw = reviewed(historical_multi_cve_payload(rule), monkeypatch, rule)
    asset = AssetSoftware("meraki_z", "18.211.1", model="Z3")
    result = evaluate_cisco(raw, asset)
    assert (result.state, result.exposure) == ("AFFECTED", "UNKNOWN")
    assert "/document/notes/5/text" in result.evidence_pointers
    metadata = cisco_finding_metadata(raw, ADVISORY_ID)
    scores = cisco_matched_cvss(metadata.entries, metadata.cves, list(result.evidence_pointers))
    assert {s["cve"] for s in scores} == {rule.cve, *rule.additional_cves}
    assert evaluate_cisco(raw + b"\n", asset).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("meraki_z", "18.211.2", model="Z3")).state == "NOT_AFFECTED"


@pytest.mark.parametrize("change", ["missing", "duplicate", "contradictory", "missing_fixed_note"])
def test_historical_meraki_mx_requires_every_exact_cve_status(monkeypatch, change):
    rule = RULES[3]
    doc = historical_multi_cve_payload(rule)
    if change == "missing":
        doc["vulnerabilities"].pop()
    elif change == "duplicate":
        doc["vulnerabilities"][-1] = doc["vulnerabilities"][0]
    elif change == "missing_fixed_note":
        doc["document"]["notes"].pop()
    else:
        doc["vulnerabilities"][-1]["product_status"]["fixed"] = ["CSAFPID-204724"]
    raw = reviewed(doc, monkeypatch, rule)
    assert evaluate_cisco(raw, AssetSoftware("meraki_mx", "18.211.1", model="MX67")).state == "UNKNOWN"

def hardening_mx_payload():
    doc = payload(REVIEWED_CVES[0])
    doc["document"]["notes"].insert(4, {"title": "Workarounds"})
    families = [
        ("Cisco Meraki MR Wireless Access Points Software", "CSAFPID-204723"),
        ("Cisco Meraki MX Firmware", "CSAFPID-204724"),
        ("Cisco Meraki MV Firmware", "CSAFPID-305284"),
    ]
    doc["product_tree"]["branches"][0]["branches"] = [
        {"name": name, "category": "product_family",
         "product": {"name": name + " ", "product_id": pid}} for name, pid in families
    ]
    doc["vulnerabilities"] = [
        {"cve": cve, "product_status": {
            "known_affected": ["CSAFPID-305284", "CSAFPID-204724"]
            + (["CSAFPID-204723"] if cve == "CVE-2026-76464" else []),
        }} for cve in REVIEWED_CVES
    ]
    return doc


def reviewed_mx_hardening(doc, monkeypatch):
    raw = json.dumps(doc).encode()
    monkeypatch.setattr("fortiwatch.meraki_matching.MX_HARDENING_REVISION",
                        (ADVISORY_ID, hashlib.sha256(raw).hexdigest()))
    return raw


@pytest.mark.parametrize(("product", "model", "version", "expected"), [
    ("meraki_mx", "MX95", "26.1.1", "AFFECTED"),
    ("meraki_mx", "MX95", "26.1.6", "AFFECTED"),
    ("meraki_mx", "MX95", "26.1.0", "UNKNOWN"),
    ("meraki_mx", "MX95", "26.1.7", "NOT_AFFECTED"),
    ("meraki_mx", "MX95", "26.2.2", "UNKNOWN"),
    ("meraki_mx", "MX67", "18.107.13", "UNKNOWN"),
    ("meraki_mx", "MX85", "26.1.6", "UNKNOWN"),
    ("meraki_z", "Z3", "19.2.1", "AFFECTED"),
    ("meraki_z", "Z3", "19.2.8", "AFFECTED"),
    ("meraki_z", "Z3", "19.2.9", "NOT_AFFECTED"),
    ("meraki_z", "Z3C", "19.2.8", "UNKNOWN"),
    ("meraki_z", "Z4", "19.2.8", "UNKNOWN"),
    ("meraki_z", "MX95", "26.1.6", "UNKNOWN"),
])
def test_reviewed_mx_hardening_model_and_boundaries(monkeypatch, product, model, version, expected):
    raw = reviewed_mx_hardening(hardening_mx_payload(), monkeypatch)
    asset = AssetSoftware(product, version, model=model)
    result = evaluate_cisco(raw, asset)
    assert (result.state, result.exposure) == (expected, "UNKNOWN")
    if expected == "AFFECTED":
        pointers = tuple(f"/vulnerabilities/{i}/product_status/known_affected/1"
                         for i in range(len(REVIEWED_CVES)))
        assert result.evidence_pointers[-len(pointers):] == pointers
        assert evaluate_cisco(raw + b"\n", asset).state == "UNKNOWN"


@pytest.mark.parametrize("change", ["wrong_product", "contradiction", "fixed_note"])
def test_reviewed_mx_hardening_requires_all_match_evidence(monkeypatch, change):
    doc = hardening_mx_payload()
    status = doc["vulnerabilities"][0]["product_status"]
    if change == "wrong_product":
        status["known_affected"].remove("CSAFPID-204724")
    elif change == "contradiction":
        status["known_not_affected"] = ["CSAFPID-204724"]
    else:
        doc["document"]["notes"].pop()
    raw = reviewed_mx_hardening(doc, monkeypatch)
    assert evaluate_cisco(raw, AssetSoftware("meraki_mx", "26.1.6", model="MX95")).state == "UNKNOWN"
