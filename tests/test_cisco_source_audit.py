"""Offline evidence sampling tests; no requests to Cisco."""

import hashlib
import json

import pytest

from fortiwatch.cisco_source import BASE_URL, CHANGES_URL, INDEX_URL, PROVIDER_URL
from tools.audit_cisco_sources import (
    REFERENCE_PATHS,
    audit,
    describe,
    select_cisco_coverage_samples,
    select_meraki_samples,
    select_samples,
)


def test_sample_selection_is_bounded_and_keeps_reference_exports():
    changes = {f"2026/cisco-sa-asa-example-{i:02}.json": "2026-12-01T12:00:00Z" for i in range(50)}
    changes.update({f"2026/cisco-sa-meraki-example-{i:02}.json": "2026-12-01T12:00:00Z" for i in range(50)})
    changes.update({f"2026/cisco-sa-ios-example-{i:02}.json": "2026-12-01T12:00:00Z" for i in range(50)})
    selected = select_samples(changes)
    assert selected[:len(REFERENCE_PATHS)] == list(REFERENCE_PATHS)
    assert len(selected) == len(set(selected)) == 15
    assert selected[len(REFERENCE_PATHS)] == "2026/cisco-sa-asa-example-49.json"


def test_audit_archives_verified_evidence_and_reports_unindexed_references(tmp_path):
    path = REFERENCE_PATHS[0]
    name = path.split("/")[1]
    raw = json.dumps({
        "document": {"csaf_version": "2.0", "tracking": {"id": name[:-5], "status": "final"}},
        "product_tree": {"branches": [{"category": "vendor", "name": "Cisco", "branches": [
            {"category": "product_family", "name": "IOS", "branches": [
                {"category": "product_version", "name": "12.2CY", "branches": [
                    {"category": "service_pack", "name": "12.2(33)CY1"},
                ]},
            ]},
        ]}]},
    }).encode()
    responses = {
        PROVIDER_URL: json.dumps({
            "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
            "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"},
        }).encode(),
        INDEX_URL: f"{path}\n".encode(),
        CHANGES_URL: f"{path},2026-12-01T12:00:00Z\n".encode(),
        BASE_URL + path: raw,
        BASE_URL + path + ".sha512": f"{hashlib.sha512(raw).hexdigest()}  {name}".encode(),
    }
    report = audit(tmp_path, responses.__getitem__)
    assert report["verified"] == 1
    assert report["failures"] == len(REFERENCE_PATHS) - 1
    assert report["coverage"] == "SAMPLE_ONLY"
    assert report["signature_verified"] is False
    assert (tmp_path / "cisco" / path[:-5] / f"{hashlib.sha256(raw).hexdigest()}.json").read_bytes() == raw
    evidence = describe(raw)
    assert evidence["families"] == ["IOS"]
    assert evidence["service_pack_examples"] == {"IOS": [["Cisco", "IOS", "12.2CY", "12.2(33)CY1"]]}


def test_discovery_failure_does_not_claim_source_coverage(tmp_path):
    report = audit(tmp_path, lambda url: b"bad")
    assert report["discovery_error"] == "ValueError"
    assert report["failures"] == 1
    assert "verified" not in report


def test_meraki_sample_selection_is_bounded_and_not_a_product_verdict():
    changes = {f"2026/cisco-sa-meraki-example-{i:02}.json": "2026-12-01T12:00:00Z" for i in range(30)}
    changes["2026/cisco-sa-ios-example.json"] = "2026-12-01T12:00:00Z"
    paths = select_meraki_samples(changes)
    assert len(paths) == 20
    assert paths[0].endswith("29.json")
    assert paths[-1].endswith("10.json")
    assert all("meraki" in path for path in paths)


def test_audit_family_status_summary_preserves_cve_identity():
    doc = {
        "product_tree": {"branches": [{"category": "vendor", "name": "Cisco", "branches": [
            {"category": "product_family", "name": "MR", "product": {"product_id": "mr"}},
            {"category": "product_family", "name": "MX", "product": {"product_id": "mx"}},
            {"category": "product_family", "name": "MS", "product": {"product_id": "ambiguous"}},
            {"category": "product_family", "name": "Other", "product": {"product_id": "ambiguous"}},
        ]}]},
        "vulnerabilities": [
            {"cve": "CVE-2026-90001", "product_status": {"known_affected": ["mx", "ambiguous"]}},
            {"cve": "CVE-2026-90002", "product_status": {"known_affected": ["mr", "mx"]}},
        ],
    }
    evidence = describe(json.dumps(doc).encode())
    assert evidence["direct_family_statuses"] == [
        {"cve": "CVE-2026-90001", "status": "known_affected", "families": ["MX"]},
        {"cve": "CVE-2026-90002", "status": "known_affected", "families": ["MR", "MX"]},
    ]


def test_cisco_coverage_sample_excludes_reviewed_ids_and_pages_by_family():
    stamp = "2026-12-01T12:00:00Z"
    firewall = [f"2026/cisco-sa-asa-example-{i:02}.json" for i in range(25)]
    ios = [f"2026/cisco-sa-ios-example-{i:02}.json" for i in range(25)]
    changes = dict.fromkeys(firewall + ios, stamp)
    changes[REFERENCE_PATHS[0]] = "2026-12-02T00:00:00Z"
    changes[REFERENCE_PATHS[2]] = "2026-12-02T00:00:00Z"
    changes["2020/cisco-sa-ios-profinet-dos-65qyg3w5.json"] = "2026-12-02T00:00:00Z"
    changes["2025/cisco-sa-ios-xe-cmd-inject-rpjm8bgl.json"] = "2026-12-02T00:00:00Z"
    changes["2026/cisco-sa-asaftd-ospf-zh8phbsw.json"] = "2026-12-02T00:00:00Z"
    changes["2026/cisco-sa-iosxe-example.json"] = stamp
    changes["2026/cisco-sa-meraki-example.json"] = stamp
    changes["2026/cisco-sa-ios-asa-mixed-example.json"] = "2026-12-02T00:00:00Z"
    page = select_cisco_coverage_samples(changes)
    assert len(page) == len(set(page)) == 20
    assert page[:10] == ["2026/cisco-sa-ios-asa-mixed-example.json", *reversed(firewall[-9:])]
    assert page[10:] == list(reversed(ios[-10:]))
    second = select_cisco_coverage_samples(changes, 10)
    assert len(second) == 20 and not set(page) & set(second)
    assert len(select_cisco_coverage_samples(changes, 20)) == 11
    assert select_cisco_coverage_samples(changes, 30) == []


@pytest.mark.parametrize("offset", [-1, 10000])
def test_cisco_coverage_offset_is_bounded(offset):
    with pytest.raises(ValueError, match="offset"):
        select_cisco_coverage_samples({}, offset)


def test_coverage_audit_checks_indexed_bytes_and_isolates_bad_checksum(tmp_path):
    good = "2026/cisco-sa-ios-example.json"
    bad = "2026/cisco-sa-asa-example.json"
    responses = {
        PROVIDER_URL: json.dumps({
            "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
            "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"},
        }).encode(),
        INDEX_URL: f"{good}\n{bad}\n".encode(),
        CHANGES_URL: "".join(f"{p},2026-12-01T12:00:00Z\n" for p in (good, bad)).encode(),
    }
    for path in (good, bad):
        name = path.split("/")[1]
        raw = json.dumps({
            "document": {"csaf_version": "2.0", "tracking": {"id": name[:-5], "status": "final"}},
        }).encode()
        digest = hashlib.sha512(raw).hexdigest() if path == good else "0" * 128
        responses[BASE_URL + path] = raw
        responses[BASE_URL + path + ".sha512"] = f"{digest}  {name}".encode()
    report = audit(tmp_path, responses.__getitem__, cisco_coverage=True)
    assert report["sample_scope"] == "FIREWALL_IOS_CANDIDATES"
    assert report["sample_offset"] == 0
    assert report["attempted"] == 2 and report["verified"] == 1 and report["failures"] == 1
    assert report["signature_verified"] is False
    assert len(list((tmp_path / "cisco" / "rejected").glob("*.json"))) == 1
