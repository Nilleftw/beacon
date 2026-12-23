"""Small synthetic excerpts in the vendor matrix's actual table layout."""

import httpx
import pytest

from fortiwatch.cisco_asa_releases import SOURCE, discover, parse_matrix, sku

MATRIX = """
<table>
  <caption>Table 1. ASA and ASDM Compatibility: 9.18</caption>
  <thead>
    <tr>
      <th rowspan="2">ASA</th><th rowspan="2">ASDM</th>
      <th colspan="3">ASA Model</th>
    </tr>
    <tr>
      <th><p>ASA Virtual</p></th>
      <th><p>Firepower 1010</p><p>1140</p></th>
      <th><p>Firepower 1010E</p></th>
    </tr>
  </thead>
  <tbody>
    <tr><td>9.18(4)</td><td>7.19(1)95</td><td>YES</td><td>YES</td><td>YES</td></tr>
    <tr><td>9.18(2.218)</td><td>7.18(2.1)</td><td>—</td><td>NO</td><td><strong>YES</strong></td></tr>
  </tbody>
</table>
<table>
  <caption>Table 2. Firepower compatibility with ASA and Firewall Threat Defense</caption>
  <tr><td>2.18.15</td><td>Firepower 4112</td><td>9.24.15</td><td>10.1.5</td></tr>
</table>
"""


def test_exact_releases_and_yes_only_model_eligibility():
    assert parse_matrix(MATRIX) == [
        dict(version="9.18.4", build="", models=["ASAV", "FPR1010", "FPR1010E", "FPR1140"],
             source=SOURCE, kind="standard"),
        dict(version="9.18.2.218", build="", models=["FPR1010E"], source=SOURCE, kind="standard"),
    ]


def test_vendor_interim_syntax_preserves_exact_release():
    assert parse_matrix(MATRIX.replace("9.18(4)", "9.18(4)103"))[0]["version"] == "9.18.4.103"


@pytest.mark.parametrize("old,new", [
    ('colspan="3"', 'colspan="2"'),
    ("<td>NO</td>", ""),
    ("9.18(2.218)", "9.18(4)"),
    ("Firepower 1010E", "Other 1010E"),
    ("Firepower 1010E", "Firepower 1010"),
    ("<td>—</td>", "<td>YES (conditional)</td>"),
    ("</tbody>\n</table>", ""),
])
def test_suspicious_or_ambiguous_matrix_cannot_replace_previous_catalog(old, new):
    with pytest.raises(ValueError):
        parse_matrix(MATRIX.replace(old, new))


@pytest.mark.parametrize("given,canonical", [
    ("Cisco Firepower 1140", "FPR1140"),
    ("FPR-1140-ASA-K9", "FPR1140"),
    ("Cisco ASA 5506-X", "ASA5506-X"),
    ("Secure Firewall 240P", "SECUREFIREWALL240P"),
    ("ASAv", "ASAV"),
    ("FPR-1010E", "FPR1010E"),
    ("FPR-1010-FTD-K9", "FPR-1010-FTD-K9"),
    ("ASA5506", "ASA5506"),
    (None, ""),
])
def test_model_aliases_do_not_guess_by_prefix(given, canonical):
    assert sku(given) == canonical


def test_discovery_reads_only_official_matrix():
    requests = []

    def fixture(request):
        requests.append((request.method, str(request.url)))
        return httpx.Response(200, text=MATRIX, headers={"Content-Type": "text/html; charset=utf-8"})

    with httpx.Client(transport=httpx.MockTransport(fixture)) as client:
        assert len(discover(client)) == 2
    assert requests == [("GET", SOURCE)]


@pytest.mark.parametrize("status,headers,body", [
    (302, {"Location": "https://example.test/"}, ""),
    (200, {"Content-Type": "text/plain"}, MATRIX),
    (200, {"Content-Type": "text/html", "Content-Encoding": "gzip"}, ""),
    (200, {"Content-Type": "text/html"}, "a" * 2_000_001),
])
def test_discovery_rejects_bad_response_before_following_or_parsing(status, headers, body):
    requests = []

    def fixture(request):
        requests.append(str(request.url))
        return httpx.Response(status, headers=headers, text=body)

    with (
        httpx.Client(transport=httpx.MockTransport(fixture), follow_redirects=True) as client,
        pytest.raises(ValueError),
    ):
        discover(client)
    assert requests == [SOURCE]
