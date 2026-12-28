"""Public catalog parser uses synthetic fixtures; local smoke compares official pages."""

import pytest

from beacon.vendor_catalog import build_panos, parse_matrix, parse_sitemap, supports

MATRIX = b"""<table><tr><th>Palo Alto Networks Firewall Model</th><th>PAN-OS 10.1</th>
<th>PAN-OS 10.2</th><th>PAN-OS 12.1<sup>1</sup></th></tr>
<tr><td>Hardware Firewalls</td></tr>
<tr><div><td>PA-220</td><td>&#8730;</td><td>&#8730;</td><td>&mdash;</td></div></tr>
<tr><td>PA-440, PA-450, and PA-460</td><td>&#8730; 10.1.2 &amp; later</td><td>
&#8730;</td><td>&#8730;</td></tr>
<tr><td>PA-501</td><td>&mdash;</td><td>&mdash;</td><td>&#8730; 12.1.4-h2 &amp; later</td></tr>
<tr><td>PA-800 Series</td><td>&#8730;</td><td>&#8730;</td><td>&mdash;</td></tr>
</table><p><sup>1</sup> The support for PAN-OS 12.x begins at version 12.1.2.</p>"""
SITEMAP = b"""<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-release-notes/pan-os-10-2-7-known-and-addressed-issues/pan-os-10-2-7-h42-addressed-issues</loc></url>
<url><loc>https://docs.paloaltonetworks.com/ngfw/release-notes/12-1/pan-os-12-1-4-known-and-addressed-issues/pan-os-12-1-4-h1-addressed-issues</loc></url>
<url><loc>https://docs.paloaltonetworks.com/ngfw/release-notes/12-1/pan-os-12-1-4-known-and-addressed-issues/pan-os-12-1-4-h2-addressed-issues</loc></url>
</urlset>"""
LIFECYCLE = b"""<table><tr><th>End-of-Sale Product</th><th>End-of-Sale Date</th>
<th>End-of-Life Date</th></tr><tr><td>PA-220</td><td>January 31, 2023</td>
<td>January 31, 2028</td></tr></table>"""


def test_matrix_exact_models_and_minimums():
    rows, families = parse_matrix(MATRIX)
    assert set(rows) == {"PA-220", "PA-440", "PA-450", "PA-460", "PA-501"}
    assert list(families) == ["PA-800 Series"]
    assert supports(rows["PA-220"], "10.2.7-h42")
    assert not supports(rows["PA-220"], "11.1.4")
    assert not supports(rows["PA-440"], "12.1.0")
    assert not supports(rows["PA-501"], "12.1.4-h1")
    assert supports(rows["PA-501"], "12.1.4-h2")
    assert not supports(rows["PA-501"], "garbage")
    with pytest.raises(ValueError):
        parse_matrix(MATRIX.replace(b"12.1.2.", b"latest."))


def test_release_index_and_compatibility():
    data = build_panos(MATRIX, SITEMAP, LIFECYCLE)
    assert len(data["models"]) == 5
    assert len(data["releases"]) == 3
    assert len(data["sources"]) == 3
    versions = {row["version"]: row for row in data["releases"]}
    assert "PA-220" in versions["10.2.7-h42"]["models"]
    assert "PA-220" not in versions["12.1.4-h2"]["models"]
    assert "PA-501" not in versions["12.1.4-h1"]["models"]
    assert "PA-501" in versions["12.1.4-h2"]["models"]
    assert next(m for m in data["models"] if m["name"] == "PA-220")["end_of_support"] == "2028-01-31"
    with pytest.raises(ValueError):
        parse_sitemap(SITEMAP.replace(b"docs.paloaltonetworks.com", b"untrusted.example"))
    with pytest.raises(ValueError):
        parse_sitemap(b"<!DOCTYPE data><urlset/>")


def test_explicit_series_membership_not_prefix_guessing():
    lifecycle = LIFECYCLE.replace(
        b"</table>",
        b"<tr><td>PA-800 Series (PA-820, PA-850)</td><td>August 31, 2024</td>"
        b"<td>August 31, 2029</td></tr></table>",
    )
    data = build_panos(MATRIX, SITEMAP, lifecycle)
    names = {m["name"] for m in data["models"]}
    assert "PA-820" in names and "PA-850" in names and "PA-830" not in names
    assert "PA-800 Series" not in data["unresolved_model_groups"]
    assert "PA-820" in data["releases"][0]["models"]
