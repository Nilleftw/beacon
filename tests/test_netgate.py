"""Synthetic parser cases; no network, customer inventory or third-party fixtures."""

import hashlib
from types import SimpleNamespace

import pytest

from beacon import netgate, netgate_catalog
from beacon import netgate_advisories as advisories
from beacon.matching import AssetSoftware

URL = "https://docs.netgate.com/downloads/pfSense-SA-26_99.webgui.asc"
TEXT = """=============================================================================
pfSense-SA-26_99.webgui                                     Security Advisory
                                                                      pfSense

Topic:          Synthetic signed advisory
Category:       pfSense Base System
Module:         webgui
Announced:      2026-04-29
CVE ID:         CVE-2026-999990
Affects:        pfSense Plus software versions <= 26.03
                pfSense CE software versions <= 2.8.1
Corrected:      2026-04-07 18:23:14 UTC (pfSense Plus master, 26.07)
                2026-04-07 18:23:14 UTC (pfSense CE master, 2.9.0)

0.   Revision History

v1.1  2026-05-01 Synthetic update
v1.0  2026-04-29 Initial SA draft

I.   Background

Synthetic only.
"""


def test_edition_matching_and_safe_correction():
    assert netgate.version("pfSense CE", "2.8.1-RELEASE") == (2, 8, 1, 0)
    assert netgate.version("pfSense Plus", "25.11.1") == (25, 11, 1, 0)
    assert netgate.version("pfSense Plus", "21.02-p1") == (21, 2, 0, 1)
    assert netgate.version("pfSense CE", "25.11.1") is None
    assert netgate.version("pfSense Plus", "2.8.1") is None
    assert netgate.version("pfSense Plus", "26.10") is None
    assert netgate.version("pfSense CE", "2.9.0-RC") is None
    assert netgate.product("pfSense") is None
    assert netgate.product("pfSense Community Edition") == "pfsense ce"
    rule = {"version": "0", "status": "affected", "versionType": "custom", "lessThan": "26.07"}
    assert netgate.match("pfSense Plus", rule, "26.03") == ("affected", None)
    assert netgate.match("pfSense Plus", rule, "26.07") is None
    assert netgate.match("pfSense CE", rule, "2.8.1") == ("unknown", None)
    row = {"product": "pfSense Plus", "versions": [rule], "defaultStatus": "unaffected"}
    assert netgate.explicit_default("pfSense Plus", row, "26.07")
    assert not netgate.explicit_default("pfSense Plus", {**row, "packageURL": "pkg:unknown"}, "26.07")


def test_direct_advisory_bounds_fixed_release_and_identity():
    advisory = advisories.parse_message(TEXT, URL, "a" * 64)
    assert advisory.id == advisory.advisory_id == "pfSense-SA-26_99.webgui"
    assert advisory.cves == ("CVE-2026-999990",)
    assert advisory.products == {"pfsense ce", "pfsense plus"}
    assert advisory.updated.isoformat() == "2026-05-01"
    match = advisories.evaluate(advisory, AssetSoftware("pfSense CE", "2.8.1"))
    assert match.state == "AFFECTED" and match.fixed_version is None
    match = advisories.evaluate(advisory, AssetSoftware("pfSense CE", "2.8.1"),
                                released=frozenset({("pfsense ce", "2.9.0")}))
    assert match.fixed_version == "2.9.0"
    assert advisories.evaluate(advisory, AssetSoftware("pfSense CE", "2.9.0")).state == "NOT_AFFECTED"
    assert advisories.evaluate(advisory, AssetSoftware("pfSense CE", "2.9.1")).state == "UNKNOWN"
    assert advisories.evaluate(advisory, AssetSoftware("pfSense Plus", "26.03")).state == "AFFECTED"
    assert advisories.evaluate(advisory, AssetSoftware("pfSense CE", "26.03")).state == "UNKNOWN"
    assert advisories.evaluate(advisory, AssetSoftware("pfSense", "2.8.1")).state == "UNKNOWN"
    package = advisories.parse_message(TEXT.replace("pfSense Base System", "pfSense Base System Packages"),
                                       URL, "b" * 64)
    assert advisories.evaluate(package, AssetSoftware("pfSense CE", "2.8.1")).state == "UNKNOWN"
    unsigned_scope = advisories.parse_message(TEXT.replace("pfSense Plus software versions <= 26.03",
                                                           "Unknown versions"), URL, "c" * 64)
    assert advisories.evaluate(unsigned_scope, AssetSoftware("pfSense CE", "2.8.1")).state == "UNKNOWN"
    with pytest.raises(ValueError):
        advisories.parse_message(TEXT, URL.replace("26_99", "26_98"), "a" * 64)
    with pytest.raises(ValueError):
        advisories.parse_message(TEXT, URL.replace("docs.netgate.com", "docs.netgate.com.evil.test"),
                                 "a" * 64)


def test_pinned_signature_and_immutable_retained_bytes(monkeypatch):
    armored = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + TEXT
               + "-----BEGIN PGP SIGNATURE-----\nSYNTHETIC\n-----END PGP SIGNATURE-----\n").encode()
    fingerprint = advisories.FINGERPRINT
    status = f"[GNUPG:] VALIDSIG {fingerprint} 2026-05-01 1 0 4 0 1 10 01 {fingerprint}\n".encode()
    monkeypatch.setattr(advisories.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=0, stdout=TEXT.encode(), stderr=status))
    imported = advisories.parse_advisory(armored, URL)
    assert imported == advisories.read_retained(armored, URL, hashlib.sha256(armored).hexdigest())
    with pytest.raises(ValueError, match="digest mismatch"):
        advisories.read_retained(armored.replace(b"Synthetic only.", b"Changed"), URL, imported.digest)
    with pytest.raises(ValueError, match="clear-sign"):
        advisories.parse_advisory(armored + b"unsigned trailing text", URL)
    monkeypatch.setattr(advisories.subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=0, stdout=TEXT.encode(), stderr=status.replace(fingerprint.encode(), b"1" * 40)))
    with pytest.raises(ValueError, match="Unverified"):
        advisories.parse_advisory(armored, URL)


def test_advisory_index_identity_and_official_catalog():
    index = (b"<table><tr><th>Advisory Name</th><th>Announced</th><th>Last Updated</th></tr>"
             b'<tr><td><a href="/downloads/pfSense-SA-26_99.webgui.asc">pfSense-SA-26_99.webgui</a></td>'
             b"<td>2026-04-29</td><td>2026-05-01</td></tr></table>")
    assert advisories.parse_index(index)[0].url == URL
    with pytest.raises(ValueError):
        advisories.parse_index(index.replace(b'/downloads/', b'https://evil.test/downloads/'))
    header = '<tr>' + ''.join(f'<th>{name}</th>' for name in netgate_catalog.HEADER) + '</tr>'

    def row(ver, state, day, href):
        link = f'<a href="{href}">{ver}</a>' if href else ver
        return (f'<tr><td>{link}</td><td><img alt="{state}"/></td><td>{day}</td>'
                '<td>24.8</td><td>FreeBSD</td><td>branch</td></tr>')

    html = ('<section id="pfsense-plus-software"><table>' + header
            + row('26.03', 'fa-times', '2026-04-01', '26-03.html')
            + row('26.07', 'fa-check', '2026-08-13', '26-07.html')
            + row('26.07.2', 'fa-check', '2026-11-19', '26-07-2_2-9-2.html')
            + row('26.10', 'fa-clock', 'TBD', None) + '</table></section>'
            + '<section id="pfsense-ce-software"><table>' + header
            + row('2.8.1', 'fa-times', '2025-09-04', '2-8-1.html')
            + row('2.9.0', 'fa-check', '2026-08-20', '2-9-0.html')
            + row('2.9.2', 'fa-check', '2026-11-19', '26-07-2_2-9-2.html') + '</table></section>')
    catalog = netgate_catalog.build_catalog(html.encode())
    assert len(catalog['releases']) == 6 and catalog['models'] == []
    assert all(not row['models'] for row in catalog['releases'])
    assert {row['version'] for row in catalog['releases'] if row['vendor_eol']} == {'26.03', '2.8.1'}
    assert not any(row['version'] == '26.10' for row in catalog['releases'])
    with pytest.raises(ValueError):
        netgate_catalog.build_catalog(html.replace('26-03.html', 'https://evil.test/26-03.html').encode())


def test_hardware_dates_are_not_software_support_or_release_compatibility():
    index = "".join(
        f'<a href="{path}">{name}</a>' for path, name in netgate_catalog.MODELS.items()
    )
    manuals = ('<section id="physical-appliances">' + index + '</section>').encode()
    lifecycle = (
        b'<table><tr><th>Product Information</th><th>EOS Date</th><th>EOL Date</th></tr>'
        b'<tr><td>Netgate 3100<br>Replaced by: Netgate 2100</td><td>2021-10-22</td>'
        b'<td>2023-10-22</td></tr><tr><td>Netgate 4200 MAX</td><td>2020-01-01</td>'
        b'<td>2021-01-01</td></tr></table>'
    )
    pages = tuple(
        f'{name.replace("Netgate ", "Netgate® ")} Firewall Appliance'.encode()
        for name in netgate_catalog.FORM_FACTOR_MODELS.values()
    )
    models = {row["name"]: row for row in netgate_catalog.parse_hardware(manuals, lifecycle, *pages)}
    assert len(models) == 14
    assert models["Netgate 3100"]["hardware_eol"] == "2023-10-22"
    assert models["Netgate 3100"]["hardware_eol_source"] == netgate_catalog.LIFECYCLE
    assert "hardware_eol" not in models["Netgate 4200"]  # no MAX SKU inference
    assert "Netgate 1537 1U" in models and "Netgate 1537" not in models
    assert all(row["product"] == "pfSense Plus" and not row["compatibility_known"]
               and not row["release_count"] and "end_of_support" not in row for row in models.values())
    with pytest.raises(ValueError):
        netgate_catalog.parse_hardware(manuals, lifecycle.replace(b"2023-10-22", b"2020-01-01"), *pages)
    with pytest.raises(ValueError):
        netgate_catalog.parse_hardware(manuals, lifecycle, b"wrong model", pages[1])
    with pytest.raises(ValueError):
        netgate_catalog.parse_hardware(manuals.replace(b"Netgate 3100", b"OTHER"), lifecycle, *pages)
