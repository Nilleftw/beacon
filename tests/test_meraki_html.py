"""Minimal source-contract syntax and factual version test vector."""

import pytest

from fortiwatch.meraki_html import SOURCE_URL, extract_meraki_table, sync_meraki_html

HTML = b"""<html><body><p>cisco-sa-meraki-mx-vpn-dos-sM5GCfm7</p>
<p>This vulnerability affects the following Cisco Meraki products if they are running
a vulnerable release of Cisco Meraki MX firmware and have Cisco AnyConnect VPN
with client certificate authentication enabled:</p>
<table><tr><th>Cisco Meraki MX Firmware Release</th><th>First Fixed Release</th></tr>
<tr><td>Earlier than 16.2</td><td>Not affected.</td></tr>
<tr><td>16.2</td><td>Migrate to a fixed release.</td></tr>
<tr><td>17</td><td>Migrate to a fixed release.</td></tr>
<tr><td>18.1xx</td><td>18.107.13</td></tr>
<tr><td>18.2xx</td><td>18.211.6</td></tr>
<tr><td>19.1</td><td>19.1.8</td></tr></table>
<p>Cisco Meraki MX64 and MX65 are affected only when they are running
Cisco Meraki MX firmware releases 17.6 and later.</p>
<p>Cisco Meraki MX400 and MX600 support only firmware releases 16.16.9 and earlier.
These models have entered the end-of-life process and will not receive a fix
for this vulnerability.</p>
</body></html>"""


def test_exact_table_is_evidence_only():
    parsed = extract_meraki_table(HTML, SOURCE_URL)
    assert parsed["coverage"] == "EVIDENCE_ONLY"
    assert parsed["fixed_release_rows"][3] == ["18.1xx", "18.107.13"]


@pytest.mark.parametrize("raw", [
    HTML.replace(b"18.107.13", b"18.107.12"),
    HTML.replace(b"17.6 and later", b"17.7 and later"),
    HTML.replace(b"client certificate authentication enabled", b"VPN enabled"),
    HTML.replace(b"<th>First Fixed Release</th>", b"<th>Release</th>"),
])
def test_changed_rule_or_qualifier_is_rejected(raw):
    with pytest.raises(ValueError):
        extract_meraki_table(raw, SOURCE_URL)


def test_other_source_is_rejected():
    with pytest.raises(ValueError):
        extract_meraki_table(HTML, "https://example.test/advisory")


def test_immutable_archive_and_rejected_raw(tmp_path):
    first = sync_meraki_html(tmp_path, lambda: HTML)
    second = sync_meraki_html(tmp_path, lambda: HTML)
    assert first["new_capture"] is True and second["new_capture"] is False
    assert first["coverage"] == "EVIDENCE_ONLY"
    with pytest.raises(ValueError):
        sync_meraki_html(tmp_path, lambda: HTML.replace(b"19.1.8", b"19.1.7"))
    assert len(list((tmp_path / "meraki-html" / "rejected").glob("*.html"))) == 1
