"""Offline tests for exact-CVE CISA KEV snapshots."""

import json

import pytest

from fortiwatch.kev import KEV_URL, match_kev, parse_kev, sync_kev

# Minimized from the official CISA mirror, catalog 2026.11.25, released
# 2026-11-25T19:48:12.4344Z, source SHA-256
# a76360009e4a65794a2b8073df5475f7a787a3bb83c3bfad2b0c3434a067631a.
SOURCE = {
    "catalogVersion": "2026.11.25",
    "dateReleased": "2026-11-25T19:48:12.4344Z",
    "count": 2,
    "vulnerabilities": [
        {"cveID": "CVE-2024-55591", "vendorProject": "Fortinet",
         "product": "FortiOS and FortiProxy",
         "vulnerabilityName": "Fortinet FortiOS and FortiProxy Authentication Bypass Vulnerability",
         "dateAdded": "2025-01-14", "dueDate": "2025-01-21",
         "shortDescription": (
             "Fortinet FortiOS and FortiProxy contain an authentication bypass vulnerability "
             "that may allow an unauthenticated, remote attacker to gain super-admin privileges "
             "via crafted requests to Node.js websocket module."
         ),
         "requiredAction": (
             "Apply mitigations per vendor instructions or discontinue use of the product "
             "if mitigations are unavailable."
         ),
         "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2024-47575", "vendorProject": "Fortinet", "product": "FortiManager",
         "vulnerabilityName": "Fortinet FortiManager Missing Authentication Vulnerability",
         "dateAdded": "2024-10-23", "dueDate": "2024-11-13",
         "shortDescription": (
             "Fortinet FortiManager contains a missing authentication vulnerability in the fgfmd "
             "daemon that allows a remote, unauthenticated attacker to execute arbitrary code "
             "or commands via specially crafted requests."
         ),
         "requiredAction": (
             "Apply mitigations per vendor instructions or discontinue use of the product "
             "if mitigations are unavailable."
         ),
         "knownRansomwareCampaignUse": "Unknown"},
    ],
}
RAW = json.dumps(SOURCE, sort_keys=True).encode()


def test_exact_cve_join_never_claims_non_exploitation():
    catalog = parse_kev(RAW)
    assert catalog["count"] == 2
    matches = match_kev(["CVE-2024-55591", "CVE-2024-55591", "CVE-2024-99999"], catalog)
    assert matches == [{"cve": "CVE-2024-55591", "date_added": "2025-01-14",
                        "vendor": "Fortinet", "product": "FortiOS and FortiProxy",
                        "ransomware_use": "Known"}]
    assert match_kev(["CVE-2024-99999"], catalog) == []


@pytest.mark.parametrize("change", [
    lambda data: data.update(count=3),
    lambda data: data.update(count=0, vulnerabilities=[]),
    lambda data: data["vulnerabilities"].append(data["vulnerabilities"][0]),
    lambda data: data["vulnerabilities"][0].update(cveID="CVE-invalid"),
    lambda data: data["vulnerabilities"][0].update(dateAdded="2025-99-99"),
    lambda data: data.update(dateReleased="2026-11-25"),
    lambda data: data["vulnerabilities"][0].update(dateAdded="2025-W03-2"),
])
def test_incomplete_or_ambiguous_catalog_is_rejected(change):
    source = json.loads(RAW)
    change(source)
    with pytest.raises(ValueError):
        parse_kev(json.dumps(source).encode())


def test_duplicate_json_keys_are_rejected():
    with pytest.raises(ValueError):
        parse_kev(RAW.replace(b'"count": 2', b'"count": 2, "count": 2'))


def test_nonstandard_json_constant_is_rejected():
    with pytest.raises(ValueError):
        parse_kev(RAW.replace(b'"count": 2', b'"count": NaN'))


def test_sync_is_idempotent_and_keeps_raw_snapshot(tmp_path):
    def fetch(url):
        assert url == KEV_URL
        return RAW

    first = sync_kev(tmp_path, fetch)
    second = sync_kev(tmp_path, fetch)
    assert first["new_snapshot"] is True
    assert second["new_snapshot"] is False
    assert first["sha256"] == second["sha256"]
    assert (tmp_path / "kev" / f'{first["sha256"]}.json').read_bytes() == RAW
    metadata = json.loads((tmp_path / "kev" / f'{first["sha256"]}.meta.json').read_text())
    assert metadata["source_url"] == KEV_URL


def test_parse_failure_retains_raw_without_replacing_valid_snapshot(tmp_path):
    first = sync_kev(tmp_path, lambda _url: RAW)
    broken = b'{"count": 1, "vulnerabilities": []}'
    with pytest.raises(ValueError):
        sync_kev(tmp_path, lambda _url: broken)
    rejected = list((tmp_path / "kev" / "rejected").glob("*.json"))
    assert len(rejected) == 1 and rejected[0].read_bytes() == broken
    assert (tmp_path / "kev" / f'{first["sha256"]}.json').read_bytes() == RAW
