"""Offline checks against synthetic CSAF source-shape fixtures and failure cases."""

import copy
import json
from dataclasses import asdict
from pathlib import Path

import pytest

from fortiwatch.advisory_metadata import fortinet_affected_versions
from fortiwatch.csaf import csaf_advisory_id, discover_csaf, normalize_csaf, parse_product_id
from fortiwatch.fortinet import Version

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/live-source"
MANIFEST = json.loads((ROOT / "docs/live-source-manifest.json").read_text())
CSAF_FILES = [entry for entry in MANIFEST["files"] if entry["path"].endswith(".csaf.json")]


def test_live_rss_links_are_distinct_and_official():
    refs = discover_csaf((FIXTURES / "ir.xml").read_bytes())
    assert len(refs) == len({aid for aid, _, _ in refs}) == 50
    assert all(csaf_advisory_id(csaf_url) == aid for aid, _, csaf_url in refs)


@pytest.mark.parametrize("entry", CSAF_FILES, ids=lambda entry: Path(entry["path"]).name)
def test_live_csaf_preserves_entries_and_unknown_applicability(entry):
    raw = (ROOT / entry["path"]).read_bytes()
    result = normalize_csaf(raw, entry["source_url"])
    source = json.loads(raw)
    assert result["advisory_id"] == source["document"]["tracking"]["id"]
    assert result["coverage"] == "INCOMPLETE"
    assert result["applicability"] == "UNKNOWN"
    assert len(result["entries"]) == len(source.get("vulnerabilities", []))
    for index, original in enumerate(source.get("vulnerabilities", [])):
        entry_result = result["entries"][index]
        assert entry_result["cve"] == original.get("cve")
        assert len(entry_result["rules"]) == sum(len(ids) for ids in original["product_status"].values())
    assert result["raw_evidence"].encode() == raw


def test_same_cve_multiple_product_entries_are_retained():
    entry = next(item for item in CSAF_FILES if "24-535" in item["path"])
    result = normalize_csaf((ROOT / entry["path"]).read_bytes(), entry["source_url"])
    assert len(result["entries"]) == 4
    assert len({item["cve"] for item in result["entries"]}) == 2
    assert all(item["pointer"] == f"/vulnerabilities/{index}" for index, item in enumerate(result["entries"]))


@pytest.mark.parametrize("status", ["draft", "withdrawn", "", None, 3, ["final"], {}])
def test_unpublished_or_unknown_tracking_state_does_not_enter_matching(status):
    entry = CSAF_FILES[0]
    source = json.loads((ROOT / entry["path"]).read_bytes())
    source["document"]["tracking"]["status"] = status
    with pytest.raises(ValueError, match="published tracking state"):
        normalize_csaf(json.dumps(source).encode(), entry["source_url"])


def test_interim_tracking_state_is_eligible_for_conservative_matching():
    entry = CSAF_FILES[0]
    source = json.loads((ROOT / entry["path"]).read_bytes())
    source["document"]["tracking"]["status"] = "interim"
    result = normalize_csaf(json.dumps(source).encode(), entry["source_url"])
    assert result["tracking"]["status"] == "interim"
    assert result["coverage"] == "INCOMPLETE"


@pytest.mark.parametrize(
    ("product_id", "status", "expected_kind"),
    [
        ("FortiOS >=7.4.9|<=7.4.10", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiOS 7.4.10", "known_affected", "EXACT_VERSION"),
        ("FortiOS/ 7.4 all versions", "known_affected", "ALL_VERSIONS_IN_BRANCH"),
        ("FortiClientMac >=7.2.0|<=7.2.4", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiMail >=7.4.0|<=7.4.8", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiMail >= 7.4.0 and <= 7.4.8", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiVoice >= 7.4.0 and <= 7.4.8", "known_affected", None),
        ("FortiAuthenticator 6.5.1", "known_affected", "EXACT_VERSION"),
        ("FortiManager-7.6.8", "known_not_affected", "EXACT_VERSION"),
        ("FortiManager Cloud >=7.4.0|<=7.4.4", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiAnalyzer Cloud-7.4.12", "known_not_affected", "EXACT_VERSION"),
        ("FortiAnalyzer-BigData >=7.4.0|<=7.4.6", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiPAM/ 7.0 all versions", "known_affected", "ALL_VERSIONS_IN_BRANCH"),
        ("FortiRecorder >=7.6.0|<=7.6.2", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiVoice >=7.4.0|<=7.4.2", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiADC 7.6.0", "known_affected", "EXACT_VERSION"),
        ("FortiGuest/ 2.0 all versions", "known_not_affected", "ALL_VERSIONS_IN_BRANCH"),
        ("FortiPortal >=6.0.0|<=6.0.14", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiSandbox >=4.4.0|<=4.4.6", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiSwitch >=7.0.0|<=7.0.7", "known_affected", "INCLUSIVE_RANGE"),
        ("FortiSwitchManager 7.2.0", "known_affected", "EXACT_VERSION"),
        ("FortiWeb-7.4.5", "known_not_affected", "EXACT_VERSION"),
        ("FortiSwitchAXFixed 7.0.0", "known_affected", None),
        ("FortiSASE-Sovereign 25 all versions", "known_affected", None),
        ("FortiRecorder-upcoming 7.6.3", "known_not_affected", None),
        ("FortiOS >=7.4.0|<=7.6.0", "known_affected", None),
        ("FortiOS-upcoming 7.4.11", "known_not_affected", None),
        ("FortiOS 7.4.3 build6002", "known_affected", None),
    ],
)
def test_product_id_syntax_is_branch_and_platform_specific(product_id, status, expected_kind):
    rule = parse_product_id(product_id, status, "/test")
    assert rule.kind == expected_kind
    assert rule.syntax_status == ("PARSED_SYNTAX" if expected_kind else "UNKNOWN")
    if product_id == "FortiOS >=7.4.9|<=7.4.10":
        assert rule.lower == Version(7, 4, 9)
        assert rule.upper == Version(7, 4, 10)
    if product_id.startswith("FortiClientMac"):
        assert rule.platform == "macos"
    if product_id.startswith("FortiManager Cloud"):
        assert rule.product == "fortimanager_cloud"
    if product_id.startswith("FortiAnalyzer Cloud"):
        assert rule.product == "fortianalyzer_cloud"
    for label, canonical in (
        ("FortiAnalyzer-BigData", "fortianalyzer_bigdata"),
        ("FortiPAM", "fortipam"),
        ("FortiRecorder >=", "fortirecorder"),
        ("FortiVoice", "fortivoice"),
        ("FortiSwitch ", "fortiswitch"),
        ("FortiSwitchManager ", "fortiswitchmanager"),
    ):
        if expected_kind and product_id.startswith(label):
            assert rule.product == canonical


def test_upcoming_release_stays_unknown_with_specific_reason():
    rule = parse_product_id("FortiManager Cloud-upcoming  7.4.13", "known_not_affected", "/test")
    assert rule.syntax_status == "UNKNOWN"
    assert rule.product is None
    assert rule.issue == "future release marker; availability and installed applicability unverified"
    assert parse_product_id("Unmapped-upcoming 7.4.13", "known_not_affected", "/test").issue == (
        "unsupported product ID grammar or mapping"
    )


def test_source_identity_and_rss_host_validation():
    entry = CSAF_FILES[0]
    raw = (ROOT / entry["path"]).read_bytes()
    with pytest.raises(ValueError, match="allowlisted"):
        normalize_csaf(raw, entry["source_url"].replace("filestore.fortinet.com", "evil.example"))
    with pytest.raises(ValueError, match="identity"):
        normalize_csaf(raw, entry["source_url"].replace("fg-ir-24-535", "fg-ir-99-999"))
    feed = (FIXTURES / "ir.xml").read_text()
    with pytest.raises(ValueError, match="identity"):
        discover_csaf(feed.replace("fg-ir-26-247.json", "fg-ir-99-999.json", 1).encode())


def test_unknown_status_and_qualifier_stay_reviewable():
    entry = CSAF_FILES[0]
    original = json.loads((ROOT / entry["path"]).read_bytes())
    changed = copy.deepcopy(original)
    changed["vulnerabilities"][0]["product_status"]["under_investigation"] = ["FortiOS 7.4.0"]
    result = normalize_csaf(json.dumps(changed).encode(), entry["source_url"])
    assert result["applicability"] == "UNKNOWN"
    assert any("unreviewed CSAF status" in issue for issue in result["issues"])
    assert any(rule["source_status"] == "under_investigation" for rule in result["entries"][0]["rules"])


def test_unexpected_csaf_version_is_rejected():
    entry = CSAF_FILES[0]
    changed = json.loads((ROOT / entry["path"]).read_bytes())
    changed["document"]["csaf_version"] = "3.0"
    with pytest.raises(ValueError, match="unsupported CSAF version"):
        normalize_csaf(json.dumps(changed).encode(), entry["source_url"])


def test_observed_document_without_vulnerabilities_stays_unknown():
    entry = CSAF_FILES[0]
    changed = json.loads((ROOT / entry["path"]).read_bytes())
    del changed["vulnerabilities"]
    result = normalize_csaf(json.dumps(changed).encode(), entry["source_url"])
    assert result["entries"] == []
    assert result["coverage"] == "INCOMPLETE"
    assert result["applicability"] == "UNKNOWN"
    assert any("no vulnerabilities array" in issue for issue in result["issues"])


def test_duplicate_keys_and_excessive_input_are_rejected():
    entry = CSAF_FILES[0]
    raw = (ROOT / entry["path"]).read_bytes()
    with pytest.raises(ValueError, match="duplicate JSON key"):
        normalize_csaf(raw.replace(b'"document":', b'"document":{},"document":', 1), entry["source_url"])
    with pytest.raises(ValueError, match="byte limit"):
        normalize_csaf(b" " * 1_000_001, entry["source_url"])

def test_overview_versions_keep_products_gaps_and_branches_separate():
    rules = [
        ("FortiOS 7.4.10", "known_affected"),
        ("FortiOS 7.4.7", "known_affected"),
        ("FortiOS 7.4.7", "known_affected"),
        ("FortiOS 7.4.8", "known_not_affected"),
        ("FortiOS 7.4.9", "fixed"),
        ("FortiOS 7.2 all versions", "known_affected"),
        ("FortiProxy >=7.4.6|<=7.4.7", "known_affected"),
        ("FortiProxy >=7.2.1|<=7.4.2", "known_affected"),
    ]
    assert fortinet_affected_versions([{
        "rules": [asdict(parse_product_id(label, status, "/synthetic")) for label, status in rules],
    }]) == [
        {"product": "FortiOS", "versions": ["7.2 (all versions)", "7.4.7", "7.4.10"]},
        {"product": "FortiProxy", "versions": ["7.4.6–7.4.7"]},
    ]


def _synthetic_csaf_21():
    entry = CSAF_FILES[0]
    source = json.loads((ROOT / entry["path"]).read_bytes())
    source["$schema"] = "https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json"
    source["document"]["csaf_version"] = "2.1"
    source["vulnerabilities"] = [{
        "cve": "CVE-2099-1234",
        "product_status": {
            "known_affected": ["FortiOS >=7.4.9|<=7.4.10"],
            "known_not_affected": ["FortiOS-7.4.11"],
        },
        "metrics": [
            {"products": ["FortiOS"], "content": {"cvss_v4": {"version": "4.0"}}},
            {"products": ["FortiOS"], "content": {
                "cvss_v3": {"version": "3.1", "baseSeverity": "HIGH", "baseScore": 8.0},
            }},
            {"products": ["FortiWeb"], "content": {
                "cvss_v3": {"version": "3.1", "baseSeverity": "MEDIUM", "baseScore": 5.0},
            }},
        ],
    }]
    return source, entry["source_url"]


def test_csaf_21_preserves_raw_status_rules_and_metric_provenance():
    from fortiwatch.advisory_metadata import advisory_cvss_base_score, advisory_severity
    from fortiwatch.fortinet import PRODUCTS
    from fortiwatch.severity import matched_cvss_scores

    source, url = _synthetic_csaf_21()
    raw = json.dumps(source).encode()
    result = normalize_csaf(raw, url)
    entries = result["entries"]
    assert result["raw_evidence"].encode() == raw
    assert result["applicability"] == "UNKNOWN"
    assert [rule["syntax_status"] for rule in entries[0]["rules"]] == ["PARSED_SYNTAX"] * 2
    assert advisory_severity(entries) == "HIGH"
    assert advisory_cvss_base_score(entries, "HIGH") == 8.0
    product, platform = PRODUCTS["FortiOS"]
    assert matched_cvss_scores(entries, product, platform, [
        "/vulnerabilities/0/product_status/known_affected/0",
    ]) == [{
        "cve": "CVE-2099-1234", "severity": "HIGH", "cvss_version": "3.1",
        "source_pointer": "/vulnerabilities/0/metrics/1/content/cvss_v3",
    }]


@pytest.mark.parametrize(("version", "schema"), [
    ("2.1", "https://example.invalid/csaf.json"),
    ("2.0", "https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json"),
    ("2.1", []),
    ("2.2", "https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json"),
])
def test_csaf_rejects_mismatched_schema_or_unknown_version(version, schema):
    source, url = _synthetic_csaf_21()
    source["document"]["csaf_version"] = version
    source["$schema"] = schema
    with pytest.raises(ValueError, match="schema annotation|unsupported CSAF version"):
        normalize_csaf(json.dumps(source).encode(), url)


def test_csaf_21_never_uses_legacy_scores_as_fallback():
    source, url = _synthetic_csaf_21()
    entry = source["vulnerabilities"][0]
    entry["scores"] = entry.pop("metrics")
    result = normalize_csaf(json.dumps(source).encode(), url)
    assert result["entries"][0]["scores"] == []
