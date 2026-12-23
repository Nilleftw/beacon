"""Synthetic reproductions of the reviewed MS source shape; not vendor exports."""

import hashlib
import json
from pathlib import Path

import pytest

from fortiwatch.cisco_matching import (
    cisco_catalog_metadata,
    cisco_finding_metadata,
    cisco_matched_cve_indices,
    cisco_matched_cvss,
    evaluate_cisco,
)
from fortiwatch.matching import AssetSoftware
from fortiwatch.meraki_matching import meraki_model_supported, meraki_version_supported
from fortiwatch.meraki_ms import MS_FAMILY, ms_release

FIXTURES = Path(__file__).parent / "fixtures" / "cisco"


def payload(scope):
    return json.loads((FIXTURES / f"synthetic-meraki-ms-{scope}.json").read_bytes())


def reviewed(doc, monkeypatch, scope):
    raw = json.dumps(doc).encode()
    advisory_id = doc["document"]["tracking"]["id"]
    monkeypatch.setattr("fortiwatch.meraki_ms.REVIEWED_MS_REVISIONS",
                        {(advisory_id, hashlib.sha256(raw).hexdigest()): scope})
    return raw, advisory_id


@pytest.mark.parametrize(("scope", "model", "version", "state"), [
    ("legacy", "MS225-24", "9.36", "AFFECTED"),
    ("legacy", "MS225-24", "9.37", "NOT_AFFECTED"),
    ("legacy", "MS220-8", "10.19", "AFFECTED"),
    ("legacy", "MS220-8", "10.20", "NOT_AFFECTED"),
    ("legacy", "MS120-8", "9.35", "UNKNOWN"),
    ("legacy", "MS120-8", "9.36", "AFFECTED"),
    ("legacy", "MS125-24", "10.19", "UNKNOWN"),
    ("legacy", "MS225-24", "9.36.0", "UNKNOWN"),
    ("legacy", "MS225-24", "8.99", "UNKNOWN"),
    ("hardening", "MS225-24", "17.2.1", "AFFECTED"),
    ("hardening", "MS225-24", "18.1.8", "AFFECTED"),
    ("hardening", "MS225-24", "18.1.9", "NOT_AFFECTED"),
    ("hardening", "MS225-24", "18.2.0", "UNKNOWN"),
    ("hardening", "MS220-8", "17.2.2", "UNKNOWN"),
    ("hardening", "MS130-24P", "18.1.8", "AFFECTED"),
    ("hardening", "MS390-24", "17.2.1", "UNKNOWN"),
    ("hardening", "C9300-24P-M", "17.2.1", "UNKNOWN"),
    ("hardening", None, "17.2.1", "UNKNOWN"),
    ("hardening", "MS999-24", "18.1.8", "UNKNOWN"),
    ("hardening", "MS225-24", "IOS XE 17.15.5", "UNKNOWN"),
    ("hardening", "MS225-24", "18.1.8-beta", "UNKNOWN"),
    ("hardening", "MS225-24", "18.01.8", "UNKNOWN"),
    ("hardening", "MS225-24", "18.1", "UNKNOWN"),
])
def test_reviewed_ms_bounds_and_cve_attribution(monkeypatch, scope, model, version, state):
    raw, advisory_id = reviewed(payload(scope), monkeypatch, scope)
    result = evaluate_cisco(raw, AssetSoftware("meraki_ms", version, model=model))
    assert (result.state, result.exposure) == (state, "UNKNOWN")
    if state == "NOT_AFFECTED":
        assert result.fixed_version is not None
    metadata = cisco_finding_metadata(raw, advisory_id)
    assert MS_FAMILY in cisco_catalog_metadata(metadata)[0]
    pointers = list(result.evidence_pointers)
    expected = {0} if state == "AFFECTED" and scope == "legacy" else set()
    assert cisco_matched_cve_indices(metadata, "meraki_ms", pointers) == expected
    assert cisco_matched_cvss(metadata.entries, metadata.cves, pointers) == []
    assert cisco_matched_cve_indices(metadata, "meraki_mr", pointers) == set()


@pytest.mark.parametrize("change", ["new_hash", "no_scope", "no_fixed", "other_cve", "extra_cve", "tree"])
def test_ms_prose_scope_fails_closed(monkeypatch, change):
    doc = payload("legacy")
    if change == "no_scope":
        doc["document"]["notes"][1]["text"] = "MR devices only"
    elif change == "no_fixed":
        doc["document"]["notes"][4]["text"] = "MS 9 firmware"
    elif change == "other_cve":
        doc["vulnerabilities"][0]["cve"] = "CVE-2018-9999"
    elif change == "extra_cve":
        doc["vulnerabilities"].append(doc["vulnerabilities"][0])
    elif change == "tree":
        doc["product_tree"]["full_product_names"] = []
    raw, advisory_id = reviewed(doc, monkeypatch, "legacy")
    if change == "new_hash":
        raw += b"\n"
    assert evaluate_cisco(raw, AssetSoftware("meraki_ms", "9.36", model="MS225-24")).state == "UNKNOWN"
    metadata = cisco_finding_metadata(raw, advisory_id)
    assert MS_FAMILY not in cisco_catalog_metadata(metadata)[0]


def test_ms_identity_and_firmware_warning_helpers(monkeypatch):
    raw, advisory_id = reviewed(payload("legacy"), monkeypatch, "legacy")
    assert evaluate_cisco(raw, AssetSoftware("meraki_ms", "9.36", model="MS225-24",
                                             platform="unreviewed")).state == "UNKNOWN"
    assert ms_release("9.36") == (9, 36)
    assert ms_release("18.1.8") == (18, 1, 8)
    assert ms_release("18.1.8.1") is None
    assert meraki_model_supported("meraki_ms", "MS225-24")
    assert not meraki_model_supported("meraki_ms", "MR46")
    assert meraki_version_supported("meraki_ms", "9.36")
    assert not meraki_version_supported("meraki_ms", "IOS XE 17.15.5")
    metadata = cisco_finding_metadata(raw, advisory_id)
    assert cisco_matched_cve_indices(
        metadata, "meraki_ms", ["/vulnerabilities/0/product_status/known_affected/0"]
    ) == set()


def test_ms_hardening_rejects_altered_cve_scope(monkeypatch):
    doc = payload("hardening")
    doc["vulnerabilities"][0]["product_status"]["known_affected"].append("CSAFPID-204723")
    raw, advisory_id = reviewed(doc, monkeypatch, "hardening")
    assert evaluate_cisco(raw, AssetSoftware("meraki_ms", "18.1.8", model="MS225-24")).state == "UNKNOWN"
    assert MS_FAMILY not in cisco_catalog_metadata(cisco_finding_metadata(raw, advisory_id))[0]


def test_meraki_hardening_routing_excludes_asa_and_keeps_reviewed_families(monkeypatch):
    from fortiwatch.cisco_product_scope import derive_cisco_scope

    raw, advisory_id = reviewed(payload("hardening"), monkeypatch, "hardening")
    assert derive_cisco_scope(advisory_id, raw) == [
        "ios_xe", "meraki_mr", "meraki_ms", "meraki_mx", "meraki_z",
    ]
    assert evaluate_cisco(raw, AssetSoftware("asa", "9.16.4.103")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("meraki_ms", "18.1.8", model="MS225-24")).state == "AFFECTED"
    # Changed bytes need a fresh review rather than inheriting the closed scope.
    assert derive_cisco_scope(advisory_id, raw + b"\n") is None


def test_meraki_hardening_routing_rejects_changed_product_status(monkeypatch):
    from fortiwatch.cisco_product_scope import derive_cisco_scope

    doc = payload("hardening")
    doc["vulnerabilities"][0]["product_status"]["known_affected"].append("CSAFPID-204723")
    raw, advisory_id = reviewed(doc, monkeypatch, "hardening")
    assert derive_cisco_scope(advisory_id, raw) is None
