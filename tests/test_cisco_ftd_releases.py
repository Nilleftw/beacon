"""Conservative joins across exact-build and explicit device compatibility evidence."""

import httpx
import pytest

from fortiwatch.cisco_ftd_releases import COMPATIBILITY, SOURCE, discover, parse_ftd_catalog, sku

RELEASES = """
<table><caption>Table 2. Version 7.6 dates and builds</caption>
<tr><th>Version</th><th>Build</th><th>Date</th><th>Platforms: Upgrade</th><th>Platforms: Reimage</th></tr>
<tr><td>7.6.10</td><td>0030</td><td>2026-11-23</td><td>All</td><td>All</td></tr>
<tr><td>7.6.5</td><td>106</td><td>2026-02-17</td>
 <td>Firewall Management Center</td><td>Firewall Management Center</td></tr>
<tr><td>7.6.3</td><td>113</td><td>2025-10-23</td>
 <td>Firewall Management Center</td><td>Firewall Threat Defense Virtual in the public cloud</td></tr>
<tr><td rowspan="2">7.6.0</td><td>113</td><td>2024-09-16</td><td>All</td><td>All</td></tr>
<tr><td>41</td><td>2024-06-27</td><td>—</td><td>No longer available.</td></tr>
</table>
"""
MODELS = """
<table><caption>Table 4. Firepower hardware compatibility with Firewall Threat Defense and
Firewall Management Center
</caption>
<tr><th rowspan="2">Threat Defense</th><th colspan="2">Manager</th><th colspan="4">Device model</th></tr>
<tr><th>On-Prem</th><th>Cloud</th><th>1010E</th><th>1010 1120 1140</th><th>1150</th><th>2110</th></tr>
<tr><td>7.6</td><td>7.6+</td><td>YES</td><td>YES</td><td>YES</td><td>YES</td><td>—</td></tr>
</table>
<table><caption>Table 5. Firepower hardware compatibility with Firewall Threat Defense and
Firewall Device Manager
</caption>
<tr><th rowspan="2">Threat Defense</th><th colspan="4">Device model</th></tr>
<tr><th>1010E</th><th>1010 1120 1140</th><th>1150</th><th>2110</th></tr>
<tr><td>7.6</td><td>YES</td><td>YES</td><td>NO</td><td>—</td></tr>
</table>
"""


def test_exact_build_only_for_models_verified_in_both_modes():
    rows = parse_ftd_catalog(RELEASES, MODELS)
    assert [(row["version"], row["build"]) for row in rows] == [("7.6.10", "0030"), ("7.6.0", "113")]
    assert rows[0] == dict(
        version="7.6.10", build="0030", models=["FPR1010", "FPR1010E", "FPR1120", "FPR1140"],
        source=SOURCE, compatibility_source=COMPATIBILITY, published_at="2026-11-23", kind="standard",
    )


def test_different_exact_builds_of_same_release_are_not_collapsed():
    releases = RELEASES.replace("<td>—</td><td>No longer available.</td>", "<td>All</td><td>All</td>")
    assert [row["build"] for row in parse_ftd_catalog(releases, MODELS) if row["version"] == "7.6.0"] == [
        "113", "41",
    ]


@pytest.mark.parametrize("old,new", [
    ('colspan="4"', 'colspan="3"'),
    ("<td>7.6</td>", "<td>7.7</td>"),
    ("Firepower hardware compatibility", "Secure Firewall hardware compatibility"),
    ("1010 1120 1140", "1010 1120 1150"),
    ("1010 1120 1140", "1010 1120 1140 2110"),
])
def test_bad_model_evidence_cannot_be_joined(old, new):
    with pytest.raises(ValueError):
        parse_ftd_catalog(RELEASES, MODELS.replace(old, new))


@pytest.mark.parametrize("old,new", [
    ('rowspan="2"', 'rowspan="3"'),
    ("7.6.5", "7.7.5"),
    ("2026-11-23", "2026-13-23"),
    ("0030", "30A"),
    ("Platforms: Reimage", "Platform name"),
])
def test_bad_release_evidence_cannot_be_joined(old, new):
    with pytest.raises(ValueError):
        parse_ftd_catalog(RELEASES.replace(old, new), MODELS)


def test_partial_or_conditional_yes_does_not_add_model():
    narrowed = MODELS.replace("<td>YES</td><td>NO</td>", "<td>YES Requires 7.6.4+</td><td>NO</td>")
    assert parse_ftd_catalog(RELEASES, narrowed)[0]["models"] == ["FPR1010E"]


@pytest.mark.parametrize("model,expected", [
    ("Cisco Firepower 1140", "FPR1140"),
    ("FPR-1140-FTD-K9", "FPR1140"),
    ("FPR-1140-ASA-K9", "FPR-1140-ASA-K9"),
    ("Cisco Firepower 1010E", "FPR1010E"),
])
def test_canonical_ftd_sku_does_not_claim_asa(model, expected):
    assert sku(model) == expected


def test_discovery_uses_only_two_fixed_documents():
    urls = []

    def fixture(request):
        urls.append(str(request.url))
        body = {SOURCE: RELEASES, COMPATIBILITY: MODELS}[urls[-1]]
        return httpx.Response(200, text=body, headers={"Content-Type": "text/html"})

    with httpx.Client(transport=httpx.MockTransport(fixture)) as client:
        assert len(discover(client)) == 2
    assert urls == [SOURCE, COMPATIBILITY]


def test_discovery_rejects_redirect_without_following_external_host():
    urls = []

    def fixture(request):
        urls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://example.test/"})

    with (
        httpx.Client(transport=httpx.MockTransport(fixture), follow_redirects=True) as client,
        pytest.raises(ValueError),
    ):
        discover(client)
    assert urls == [SOURCE]
