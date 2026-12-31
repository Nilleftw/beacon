"""Public catalog proof, excluding unverified model and upgrade claims."""
from __future__ import annotations

import json

import httpx
import pytest

from beacon import meraki_releases as m
from beacon.product_releases import read_catalog, refresh
from beacon.vendor_products import catalog_kind


def page(title, contents):
    return f"<html><h1>{title}</h1>{contents}</html>".encode()


def table(rows):
    return "<table>" + "".join("<tr>" + "".join(f"<td>{value}</td>" for value in row) + "</tr>"
                               for row in rows) + "</table>"


def restrictions(*, actual=True):
    return page("Product Firmware Version Restrictions",
                "<h3>MR/CW</h3>" + table([m.HEADER, ["MR57", "MR 28.6.1", "Current"],
                    ["CW9166I and CW9164 MR28 MR78", "MR 28.7.1", "Current"], ["MR42", "MR 24", "MR 30"]])
                + "<h3>MS</h3>" + table([m.HEADER, ["MS150", "MS 17.1.4", "Current"],
                    ["MS22 MS42 MS320", "MS 5", "MS 17.2.2 MS 17.2.1 is not available for these devices"]])
                + "<h3>MX</h3>" + table([m.HEADER, ["MX64/W MX65/W MX84", "MX 12.1.2", "MX 18.1***"],
                    ["MX100", "MX 10", "MX 18.1***"], ["Z4", "MX 18.107.2", "Current"]])
                + ("<p>For example, an MX84 appliance configured to run MX 18.211.6 "
                   "will instead run MX 18.107.13.</p>"
                   "<p>For instance, if a network with an MX100 device is upgraded to MX 18.211.2, "
                   "it will run MX 18.107.13.</p>" if actual else ""))


HISTORY = page("MR Firmware Release Notes (32.1.6 and older)",
               "<h2>[ARCHIVE] MR Access Point Release notes</h2><h3>MR 32.1.6 changelog</h3>"
               "<h3>MR 31.2.5.1 changelog</h3><h3>MR 30.7 changelog</h3>")
CURRENT = page("MR Firmware Release Status and Nomenclature", table([
    ["Release stage", "Current release"], ["Beta release", "CWC 27.1.1"],
    ["Generally Available release", "MR 33.1.4"], ["Cisco Recommended release", "MR 32.2.6"]]))


def test_restrictions_exact_pairs_no_series_or_network_configuration():
    mx = {r["version"]: r["models"] for r in m.parse_restrictions(restrictions(), "mx")}
    assert mx == {"12.1.2": ["MX84"], "18.107.13": ["MX100", "MX84"]}
    assert {r["version"]: r["models"] for r in m.parse_restrictions(restrictions(), "z")} == {
        "18.107.2": ["Z4"]}
    assert {r["version"]: r["models"] for r in m.parse_restrictions(restrictions(), "mr")} == {
        "28.6.1": ["MR57"], "28.7.1": ["MR28", "MR78"]}
    assert {r["version"]: r["models"] for r in m.parse_restrictions(restrictions(), "ms")} == {
        "17.1.4": [], "17.2.2": []}
    assert "18.211.6" not in mx and "18.211.2" not in mx
    for family in m.FAMILIES:
        assert catalog_kind("cisco", "meraki_" + family) == "firmware"


def test_public_mr_history_never_generates_pairs():
    rows = m.parse_mr_history(HISTORY) + m.parse_mr_current(CURRENT)
    assert {r["version"] for r in rows} == {"32.1.6", "31.2.5.1", "33.1.4", "32.2.6"}
    assert all(r["models"] == [] and r["kind"] == "family" and "compatibility_source" not in r for r in rows)
    with pytest.raises(ValueError):
        m.parse_mr_history(HISTORY.replace(b"[ARCHIVE]", b"[OTHER]"))


def test_exact_source_and_atomic_snapshot_with_historical_model_pair_demotion(tmp_path):
    payload = {m.RESTRICTIONS: restrictions(), m.MR_HISTORY: HISTORY, m.MR_CURRENT: CURRENT}
    requests = []

    def respond(request):
        requests.append(str(request.url))
        return httpx.Response(200, headers={"content-type": "text/html"}, content=payload[str(request.url)])

    transport = httpx.MockTransport(respond)
    for family in m.FAMILIES:
        directory = tmp_path / family
        directory.mkdir()
        refresh("cisco-meraki-" + family, directory, transport)
        rows = read_catalog(directory)
        assert all(r["source"] in m.SOURCES and len(r["source_sha256"]) == 64 for r in rows)
    assert requests == [m.RESTRICTIONS, m.RESTRICTIONS, m.RESTRICTIONS,
                        m.MR_HISTORY, m.MR_CURRENT, m.RESTRICTIONS]
    mx = tmp_path / "mx"
    latest = json.loads((mx / "releases.json").read_text())
    payload[m.RESTRICTIONS] = restrictions(actual=False)
    refresh("cisco-meraki-mx", mx, transport)
    assert next(r for r in read_catalog(mx) if r["version"] == "18.107.13")["models"] == []
    good = (mx / "releases.json").read_bytes()
    with pytest.raises(ValueError):
        refresh("cisco-meraki-mx", mx, httpx.MockTransport(
            lambda _q: httpx.Response(403, content=b"challenge")))
    assert (mx / "releases.json").read_bytes() == good and latest["items"]


def test_no_arbitrary_endpoint_redirect_or_unchecked_page():
    with httpx.Client(transport=httpx.MockTransport(lambda _q: httpx.Response(
            302, headers={"location": "https://example.invalid/"})), trust_env=False) as client:
        with pytest.raises(ValueError, match="Unapproved"):
            m.fetch(client, "https://documentation.meraki.com/arbitrary")
        with pytest.raises(ValueError, match="Unexpected"):
            m.fetch(client, m.MR_CURRENT)
    with pytest.raises(ValueError):
        m.parse_restrictions(restrictions().replace(b"Maximum Runnable Firmware", b"Other"), "mr")
