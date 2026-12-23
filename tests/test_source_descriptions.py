"""Exact source-description selection from synthetic CSAF fixtures."""

from pathlib import Path

from fortiwatch.csaf import normalize_csaf
from fortiwatch.source_descriptions import (
    csaf_note_summary,
    matched_firmware_scopes,
    matched_impacts,
    reference_descriptions,
)

ROOT = Path(__file__).resolve().parents[1]
CSAF_URL = ("https://filestore.fortinet.com/fortiguard/psirt/"
            "csaf_improper-certificate-validation-in-radius-protocol_fg-ir-26-247.json")


def test_reference_description_is_bound_to_selected_vulnerability():
    raw = (ROOT / "tests/fixtures/live-csaf/fg-ir-26-247.csaf.json").read_bytes()
    entries = normalize_csaf(raw, CSAF_URL)["entries"]
    descriptions = reference_descriptions(entries, "FG-IR-26-247", {2})
    assert len(descriptions) == 1
    assert descriptions[0]["cve"] == "CVE-2026-126232"
    assert "RADIUS" in descriptions[0]["text"]
    assert descriptions[0]["source_pointer"] == "/vulnerabilities/2/references/0"
    assert reference_descriptions(entries, "FG-IR-26-247", set()) == []


def test_reference_description_rejects_unrelated_url_and_bad_text():
    summary = "A valid-looking text about a vulnerability."
    entry = {"cve": "CVE-2026-126232", "references": [
        {"url": "https://evil.example/psirt/FG-IR-26-247", "summary": summary},
        {"url": "https://fortiguard.fortinet.com/psirt/FG-IR-26-210", "summary": summary},
        {"url": "https://fortiguard.fortinet.com/psirt/FG-IR-26-247", "summary": "short"},
    ]}
    assert reference_descriptions([entry], "FG-IR-26-247") == []


def test_vendor_impact_is_limited_to_selected_vulnerability():
    raw = (ROOT / "tests/fixtures/live-csaf/fg-ir-26-247.csaf.json").read_bytes()
    entries = normalize_csaf(raw, CSAF_URL)["entries"]
    assert matched_impacts(entries, {2}) == ["Improper access control"]
    assert matched_impacts(entries, set()) == []

def test_csaf_summary_notes_are_bounded_and_not_confused_with_guidance():
    summary = {"category": "summary", "title": "Summary", "text": "  A vendor summary.\n "}
    guidance = {"category": "general", "title": "Additional info", "text": "Not the summary."}
    entries = [{"notes": [summary, guidance]}]
    assert csaf_note_summary(entries) == "A vendor summary."
    assert csaf_note_summary(entries * 2) == "A vendor summary."
    assert csaf_note_summary([{"notes": [guidance]}]) is None
    assert csaf_note_summary(entries + [{"notes": [guidance]}]) is None
    assert csaf_note_summary(entries + [{"notes": [{**summary, "text": "Another entry."}]}]) is None
    assert csaf_note_summary([{"notes": [{**summary, "text": "x" * 4001}]}]) is None
    assert csaf_note_summary([{"notes": [{**summary, "text": "invalid\x00text"}]}]) is None

def test_matched_firmware_scopes_never_quote_unmatched_or_unparsed_rules():
    from dataclasses import asdict

    from fortiwatch.csaf import parse_product_id

    rules = [
        ("FortiOS >=7.6.0|<=7.6.7", "known_affected", "/match"),
        ("FortiOS 7.4 all versions", "known_affected", "/branch"),
        ("FortiOS-7.6.8", "known_not_affected", "/fixed"),
        ("FortiOS-7.6.9", "known_not_affected", "/unselected"),
        ("FortiOS-upcoming 7.6.10", "known_not_affected", "/upcoming"),
    ]
    entries = [{"rules": [asdict(parse_product_id(*rule)) for rule in rules]}]
    pointers = ["/match", "/branch", "/fixed", "/upcoming"]
    assert matched_firmware_scopes(entries, "fortios", "AFFECTED", pointers) == [
        "7.6.0–7.6.7", "7.4 (all versions)",
    ]
    assert matched_firmware_scopes(entries, "fortios", "NOT_AFFECTED", pointers) == ["7.6.8"]
    assert matched_firmware_scopes(entries, "fortios", "UNKNOWN", pointers) == []
    assert matched_firmware_scopes(entries, "fortiproxy", "AFFECTED", pointers) == []
