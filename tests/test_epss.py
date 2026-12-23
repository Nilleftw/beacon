"""Offline EPSS lookup tests using a minimized official response."""

import json

import pytest

from fortiwatch.epss import epss_url, parse_epss, requested_cves, sync_epss

# Public FIRST API response observed 2026-11-26 for these two CVEs.
CVES = ["CVE-2024-55591", "CVE-2024-47575"]
URL = epss_url(CVES)
RESPONSE = {"status": "OK", "status-code": 200, "version": "1.0", "total": 2,
            "offset": 0, "limit": 100, "data": [
                {"cve": "CVE-2024-55591", "epss": "0.454500000",
                 "percentile": "0.990870000", "date": "2026-11-26"},
                {"cve": "CVE-2024-47575", "epss": "0.594590000",
                 "percentile": "0.993450000", "date": "2026-11-26"},
            ]}
RAW = json.dumps(RESPONSE, sort_keys=True).encode()


def test_exact_batch_and_decimal_strings():
    assert requested_cves(URL) == sorted(CVES)
    parsed = parse_epss(RAW, URL)
    assert parsed["returned"] == 2
    assert parsed["scores"]["CVE-2024-55591"]["epss"] == "0.454500000"
    assert "CVE-2026-99999" not in parsed["scores"]


@pytest.mark.parametrize("change", [
    lambda body: body.update(total=3),
    lambda body: body.update(offset=1),
    lambda body: body["data"][0].update(cve="CVE-2024-00000"),
    lambda body: body["data"][0].update(epss="1.000000001"),
    lambda body: body["data"][0].update(epss="NaN"),
    lambda body: body["data"][0].update(date="2026-99-99"),
])
def test_incomplete_or_ambiguous_response_rejected(change):
    body = json.loads(RAW)
    change(body)
    with pytest.raises(ValueError):
        parse_epss(json.dumps(body).encode(), URL)


def test_duplicate_json_key_rejected():
    with pytest.raises(ValueError):
        parse_epss(RAW.replace(b'"total": 2', b'"total": 2, "total": 2'), URL)


def test_url_rejects_noncanonical_or_extra_query():
    with pytest.raises(ValueError):
        requested_cves(URL + "&q=anything")
    with pytest.raises(ValueError):
        epss_url([CVES[0], CVES[0]])


def test_snapshot_is_idempotent_and_failure_is_retained(tmp_path):
    first = sync_epss(tmp_path, CVES, lambda url: RAW if url == URL else b"")
    second = sync_epss(tmp_path, CVES, lambda _url: RAW)
    assert first["new_snapshot"] is True and second["new_snapshot"] is False
    assert (tmp_path / "epss" / f'{first["sha256"]}.json').read_bytes() == RAW
    with pytest.raises(ValueError):
        sync_epss(tmp_path, CVES, lambda _url: b'{"data": []}')
    assert len(list((tmp_path / "epss" / "rejected").glob("*.json"))) == 1
