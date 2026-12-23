"""Synthetic detail HTML and adversarial parser cases for advisory prose."""

from pathlib import Path

import pytest

from fortiwatch.fortinet_detail import parse_component, parse_summary

ROOT = Path(__file__).resolve().parents[1]
DETAIL = "https://fortiguard.fortinet.com/psirt/FG-IR-26-247"


def test_official_summary_is_plain_text_and_identity_bound():
    raw = (ROOT / "tests/fixtures/fortinet-detail/fg-ir-26-247-summary.html").read_bytes()
    summary = parse_summary(raw, DETAIL)
    assert summary.startswith("Synthetic certificate validation example")
    assert summary.endswith("uses an invalid certificate.")
    assert "<" not in summary


def test_component_requires_exact_sidebar_identity_and_observed_value():
    raw = (ROOT / "tests/fixtures/fortinet-detail/fg-ir-26-247-summary.html").read_bytes()
    assert parse_component(raw, DETAIL) == "API"
    assert parse_component(raw.replace(b"FG-IR-26-247</td>", b"FG-IR-26-999</td>"), DETAIL) is None
    assert parse_component(raw.replace(b"<td>API</td>", b"<td>UNVERIFIED</td>"), DETAIL) is None
    duplicate = raw.replace(b"</table>", b"<tr><td>Component</td><td>GUI</td></tr></table>")
    assert parse_component(duplicate, DETAIL) is None
    hidden_duplicate = raw.replace(
        b"</table>", b"<tr class='changed'><td>Component</td><td>GUI</td></tr></table>",
    )
    assert parse_component(hidden_duplicate, DETAIL) is None


@pytest.mark.parametrize("advisory", ["22-230", "23-001", "24-423", "24-535"])
def test_saved_official_historical_html_has_one_summary(advisory):
    raw = (ROOT / f"tests/fixtures/live-source/fg-ir-{advisory}.html").read_bytes()
    assert len(parse_summary(raw, f"https://fortiguard.fortinet.com/psirt/FG-IR-{advisory}")) > 40


def test_html_markup_is_not_rendered_and_mismatched_identity_is_rejected():
    raw = (ROOT / "tests/fixtures/fortinet-detail/fg-ir-26-247-summary.html").read_bytes()
    changed = raw.replace(b"Synthetic certificate", b"<script>not evidence</script>Synthetic certificate")
    assert "not evidence" not in parse_summary(changed, DETAIL)
    with pytest.raises(ValueError, match="identity"):
        parse_summary(raw.replace(b"FG-IR-26-247</td>", b"FG-IR-26-999</td>"), DETAIL)
    with pytest.raises(ValueError, match="Summary"):
        parse_summary(raw.replace(b">Summary</h2>", b">Other</h2>"), DETAIL)
    with pytest.raises(ValueError):
        parse_summary(raw, "https://evil.example/psirt/FG-IR-26-247")


def test_published_severity_and_base_score_are_independent():
    from fortiwatch.descriptions import complete_vendor_ratings
    from fortiwatch.fortinet_detail import parse_vendor_ratings

    url = "https://fortiguard.fortinet.com/psirt/FG-IR-23-165"
    html = (
        b'<table lang="en" class="table table-responsive table-borderless meta">'
        b"<tr><td>IR Number</td><td>FG-IR-23-165</td></tr>"
        b'<tr><td>Severity</td><td><i aria-hidden="true"></i> Medium</td></tr>'
        b'<tr><td>CVSSv3 Score</td><td><a href="https://example.test/">7.5</a></td></tr>'
        b"<tr><td>CVSSv3 Temporal Score</td><td>6.7</td></tr></table>"
    )
    assert parse_vendor_ratings(html, url) == ("MEDIUM", 7.5)
    assert parse_vendor_ratings(html, url.replace("165", "166")) == (None, None)
    assert parse_vendor_ratings(html.replace(b"CVSSv3 Score", b"Other"), url) == ("MEDIUM", None)
    assert parse_vendor_ratings(html.replace(b"Temporal Score", b"Score"), url) == ("MEDIUM", None)
    evidence = {"vendor_severity": "MEDIUM", "cvss_base_score": 7.5}
    assert complete_vendor_ratings(None, 7.5, evidence) == ("MEDIUM", 7.5)
    assert complete_vendor_ratings(None, 9.8, evidence) == (None, 9.8)
    assert complete_vendor_ratings("HIGH", None, evidence) == ("HIGH", None)
    assert complete_vendor_ratings(None, None, evidence, ambiguous_score=True) == ("MEDIUM", None)
