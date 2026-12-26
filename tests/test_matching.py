"""CSAF applicability; all generated changes are synthetic test cases."""

import copy
import hashlib
import json
from pathlib import Path

import pytest

from fortiwatch import matching
from fortiwatch.csaf import FORTINET_PARSER_REVISION
from fortiwatch.findings import _assessment_fingerprint, _fingerprint
from fortiwatch.matching import (
    NO_FORTIOS_STATUS_REASON,
    REVIEWED_FORTIOS_NOTES,
    AssetSoftware,
    evaluate_csaf,
    parse_installed_version,
)

ROOT = Path(__file__).resolve().parents[1]
RAW = (ROOT / "tests/fixtures/live-csaf/fg-ir-26-247.csaf.json").read_bytes()
URL = (
    "https://filestore.fortinet.com/fortiguard/psirt/"
    "csaf_improper-certificate-validation-in-radius-protocol_fg-ir-26-247.json"
)


def test_explicit_affected_endpoints_and_numeric_ordering():
    for version in ("7.4.0", "7.4.9", "7.4.10", "7.4.11"):
        result = evaluate_csaf(RAW, URL, AssetSoftware("fortimanager", version))
        assert result.state == "AFFECTED", version
        assert result.exposure == "UNKNOWN"
        assert result.evidence_pointers


def test_on_prem_exact_exclusions_in_official_revision():
    for product, index in (("fortimanager", 2), ("fortianalyzer", 0)):
        asset = AssetSoftware(product, "7.4.12")
        result = evaluate_csaf(RAW, URL, asset)
        assert (result.state, result.exposure) == ("NOT_AFFECTED", "UNKNOWN")
        assert result.evidence_pointers == (f"/vulnerabilities/{index}/product_status/known_not_affected/2",)
        later = evaluate_csaf(RAW, URL, AssetSoftware(product, "7.4.13"))
        assert (later.state, later.fixed_version) == ("NOT_AFFECTED", "7.4.12")
        assert evaluate_csaf(RAW, URL, AssetSoftware(product, "7.2.14")).state == "UNKNOWN"
        assert evaluate_csaf(RAW, URL, AssetSoftware(product, "7.4.12", edition="cloud")).state == "UNKNOWN"


@pytest.mark.parametrize(("label", "product", "other"), [
    ("FortiSwitch", "fortiswitch", "fortiswitchmanager"),
    ("FortiSwitchManager", "fortiswitchmanager", "fortiswitch"),
    ("FortiPortal", "fortiportal", "fortiswitch"),
    ("FortiAP", "fortiap", "fortiap_u"),
    ("FortiAP-U", "fortiap_u", "fortiap"),
    ("FortiAP-W2", "fortiap_w2", "fortiap"),
])
def test_historical_product_scope_and_note_review_are_exact(monkeypatch, label, product, other):
    document = json.loads(RAW)
    target = document["vulnerabilities"][0]
    document["vulnerabilities"] = [target]
    target["product_status"] = {"known_affected": [f"{label} >=7.0.0|<=7.0.3"]}
    target["notes"] = [{"category": "summary", "text": "Synthetic software scope"}]

    def encode():
        return json.dumps(document).encode()

    asset = AssetSoftware(product, "7.0.3")
    result = evaluate_csaf(encode(), URL, asset)
    assert (result.state, result.exposure) == ("AFFECTED", "UNKNOWN")
    assert result.evidence_pointers == ("/vulnerabilities/0/product_status/known_affected/0",)
    assert evaluate_csaf(encode(), URL, AssetSoftware(other, "7.0.3")).state == "UNKNOWN"
    assert evaluate_csaf(encode(), URL, AssetSoftware(product, "7.1.0")).state == "UNKNOWN"

    target["notes"].append({"category": "general", "text": "Synthetic scope requiring review"})
    assert evaluate_csaf(encode(), URL, asset).state == "UNKNOWN"
    reviewed_revision = (product, "FG-IR-26-247", hashlib.sha256(encode()).hexdigest())
    monkeypatch.setattr(matching, "REVIEWED_PRODUCT_REVISIONS", {reviewed_revision})
    assert evaluate_csaf(encode(), URL, asset).state == "AFFECTED"
    target["notes"][-1]["text"] += " changed"
    assert evaluate_csaf(encode(), URL, asset).state == "UNKNOWN"


def test_on_prem_exclusion_requires_exact_evidence_for_every_relevant_entry():
    advisory = json.loads(RAW)
    primary = advisory["vulnerabilities"][2]
    secondary = copy.deepcopy(primary)
    advisory["vulnerabilities"].append(secondary)
    asset = AssetSoftware("fortimanager", "7.4.12")
    result = evaluate_csaf(json.dumps(advisory).encode(), URL, asset)
    assert result.state == "NOT_AFFECTED"
    assert len(result.evidence_pointers) == 2
    for secondary_status in (
        {},
        {"known_affected": ["FortiManager 7.4.11"]},
        {"known_affected": ["FortiManager 7.4.12"]},
        {"known_not_affected": ["FortiManager >=7.4.12|<=7.4.15"]},
        {"known_not_affected": ["FortiManager 7.4.12", "FortiManager legacy range"]},
        {"known_not_affected": ["FortiManager 7.4.12", "FortiManager-upcoming  7.4.13"]},
    ):
        secondary["product_status"] = secondary_status
        assert evaluate_csaf(json.dumps(advisory).encode(), URL, asset).state == "UNKNOWN"
    secondary["product_status"] = primary["product_status"]
    secondary["notes"] = [{"category": "general", "text": "Synthetic unresolved product scope"}]
    assert evaluate_csaf(json.dumps(advisory).encode(), URL, asset).state == "UNKNOWN"


def test_branch_and_product_identity_are_not_inferred():
    for asset in (
        AssetSoftware("fortimanager", "7.2.14"),
        AssetSoftware("fortimanager", "7.5.0"),
        AssetSoftware("fortios", "7.4.9"),
        AssetSoftware("fortigate", "7.4.9"),
        AssetSoftware("fortimanager", "7.4.9", platform="linux"),
        AssetSoftware("fortimanager", "7.4.9", edition="cloud"),
    ):
        assert evaluate_csaf(RAW, URL, asset).state == "UNKNOWN"


def test_fortinet_firmware_builds_and_switch_alias_require_exact_evidence():
    document = json.loads(RAW)
    target = document["vulnerabilities"][0]
    document["vulnerabilities"] = [target]
    target["product_status"] = {
        "known_affected": ["FortiSwitch 7.0 all versions", "FortiAP 7.0 all versions"],
    }
    target["notes"] = [{"category": "summary", "text": "Synthetic software scope"}]
    raw = json.dumps(document).encode()
    for product, version in (
        ("fortiswitch", "v7.0.0-build022-210415"),
        ("fortiswitchos", "v7.0.0-build0022"),
        ("fortiap", "v7.0.7-build0134"),
    ):
        assert evaluate_csaf(raw, URL, AssetSoftware(product, version)).state == "AFFECTED"
    for product, version in (
        ("fortiswitchos", "v7.0.0-build022-210416"),
        ("fortiswitchmanager", "v7.0.0-build0022"),
        ("fortiap", "v7.0.7.F-build0367"),
        ("fortiap_w2", "v7.0.7-build0115"),
    ):
        assert evaluate_csaf(raw, URL, AssetSoftware(product, version)).state == "UNKNOWN"


def test_cloud_products_match_only_their_own_explicit_rules():
    manager_cloud = evaluate_csaf(RAW, URL, AssetSoftware("fortimanager_cloud", "7.4.9"))
    analyzer_cloud = evaluate_csaf(RAW, URL, AssetSoftware("fortianalyzer_cloud", "7.4.9"))
    on_prem = evaluate_csaf(RAW, URL, AssetSoftware("fortimanager", "7.4.9"))
    assert manager_cloud.state == analyzer_cloud.state == on_prem.state == "AFFECTED"
    assert manager_cloud.evidence_pointers != on_prem.evidence_pointers
    assert analyzer_cloud.evidence_pointers != on_prem.evidence_pointers
    fixed_cloud = evaluate_csaf(RAW, URL, AssetSoftware("fortimanager_cloud", "7.4.12"))
    assert (fixed_cloud.state, fixed_cloud.fixed_version) == ("NOT_AFFECTED", "7.4.12")
    assert fixed_cloud.evidence_pointers != evaluate_csaf(
        RAW, URL, AssetSoftware("fortimanager", "7.4.12"),
    ).evidence_pointers


def test_unsupported_build_and_suffix_remain_unknown():
    for version in ("7.4.9 build6002", "7.4.9a", "v7.4.9", "7.4"):
        assert evaluate_csaf(RAW, URL, AssetSoftware("fortimanager", version)).state == "UNKNOWN"


def test_verified_fortios_ga_build_formats():
    for raw, expected in (
        ("v7.6.8M-build3744", (7, 6, 8)),
        ("v7.6.7M-build3704", (7, 6, 7)),
        ("v7.2.2.F-build1255", (7, 2, 2)),
        ("v7.4.12.M-build2902", (7, 4, 12)),
        ("v7.4.13.M-build2933", (7, 4, 13)),
        ("v7.4.10.M-build2867", (7, 4, 10)),
        ("v7.4.11M-build2878", (7, 4, 11)),
        ("v7.6.5.F-build3651", (7, 6, 5)),
        ("v7.6.6.M-build3652", (7, 6, 6)),
    ):
        version = parse_installed_version("fortios", raw)
        assert (version.major, version.minor, version.patch) == expected
    for raw in ("v7.6.7M-build9999", "v7.6.7M-build3704-extra", "v7.6.7-build3704",
                "v7.4.11M-build6830", "v7.6.5F-build3652"):
        try:
            parse_installed_version("fortios", raw)
        except ValueError:
            pass
        else:
            raise AssertionError(f"unsupported FortiOS format accepted: {raw}")


def test_verified_fortianalyzer_build_cannot_be_used_for_other_products():
    asset = AssetSoftware("fortianalyzer", "v7.4.7-build2685")
    assert evaluate_csaf(RAW, URL, asset).state == "AFFECTED"
    for product, version in (
        ("fortianalyzer", "v7.4.7-build2686"),
        ("fortianalyzer_cloud", "v7.4.7-build2685"),
        ("fortianalyzer", "v7.4.13.M-build2933"),
    ):
        result = evaluate_csaf(RAW, URL, AssetSoftware(product, version))
        assert (result.state, result.reason) == ("UNKNOWN", "unsupported installed version or build")


@pytest.mark.parametrize(("release", "build"), [
    ("7.4.8", 2744), ("7.4.9", 2776), ("7.4.10", 2778), ("7.4.11", 2804),
])
def test_reviewed_fortianalyzer_builds_match_exact_on_premises_release(release, build):
    version = f"v{release}-build{build}"
    plain = evaluate_csaf(RAW, URL, AssetSoftware("fortianalyzer", release))
    observed = evaluate_csaf(RAW, URL, AssetSoftware("fortianalyzer", version))
    assert observed == plain and (observed.state, observed.exposure) == ("AFFECTED", "UNKNOWN")
    for product, raw in (
        ("fortianalyzer_cloud", version),
        ("fortimanager", version),
        ("fortianalyzer", f"v{release}-build{build + 1}"),
        ("fortianalyzer", f"{version}-special"),
    ):
        result = evaluate_csaf(RAW, URL, AssetSoftware(product, raw))
        assert (result.state, result.exposure) == ("UNKNOWN", "UNKNOWN")


def test_only_newly_verified_fortianalyzer_observations_change_fingerprint():
    for product, version, changes in (
        ("fortianalyzer", "v7.4.8-build2744", True),
        ("fortianalyzer", "v7.4.11-build2804", True),
        ("fortianalyzer", "v7.4.11-build2805", False),
        ("fortianalyzer", "7.4.11", False),
        ("fortianalyzer", "v7.4.7-build2685", False),
        ("fortianalyzer_cloud", "v7.4.8-build2744", False),
        ("fortimanager", "v7.4.8-build2744", False),
    ):
        asset = {"vendor": "fortinet", "product": product, "version": version,
                 "platform": None, "edition": None, "model": None}
        previous = hashlib.sha256(json.dumps(
            {**asset, "parser_revision": FORTINET_PARSER_REVISION},
            sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()
        assert (_fingerprint(asset) != previous) is changes
        assert asset["version"] == version


def test_verified_fortios_build_keeps_unparsed_conflict_unknown():
    changed = copy.deepcopy(json.loads(RAW))
    target = changed["vulnerabilities"][0]
    target["product_status"] = {"known_affected": ["FortiOS >=7.6.0|<=7.6.7"]}
    target["notes"] = [{"category": "summary", "text": "Synthetic test condition"}]
    raw = json.dumps(changed).encode()
    asset = AssetSoftware("fortios", "v7.6.6.M-build3652")
    assert evaluate_csaf(raw, URL, asset).state == "AFFECTED"
    target["product_status"]["known_not_affected"] = ["FortiOS-7.6.6-unsupported"]
    assert evaluate_csaf(json.dumps(changed).encode(), URL, asset).state == "UNKNOWN"
    assert evaluate_csaf(raw, URL, AssetSoftware("fortios", "v7.6.8M-build3744")).state == "UNKNOWN"


def test_exact_vendor_not_affected_requires_one_clear_fortios_entry():
    changed = copy.deepcopy(json.loads(RAW))
    target = changed["vulnerabilities"][0]
    changed["vulnerabilities"] = [target]
    target["product_status"] = {
        "known_affected": ["FortiOS >=7.6.0|<=7.6.7"],
        "known_not_affected": ["FortiOS-7.6.8"],
    }
    target["notes"] = [{"category": "summary", "text": "Synthetic software status"}]
    asset = AssetSoftware("fortios", "v7.6.8M-build3744")
    result = evaluate_csaf(json.dumps(changed).encode(), URL, asset)
    assert result.state == "NOT_AFFECTED"
    assert result.evidence_pointers == ("/vulnerabilities/0/product_status/known_not_affected/0",)
    target["product_status"]["known_not_affected"].append("FortiOS-upcoming  7.2.14")
    assert evaluate_csaf(json.dumps(changed).encode(), URL, asset).state == "NOT_AFFECTED"
    assert evaluate_csaf(json.dumps(changed).encode(), URL,
                         AssetSoftware("fortios", "7.2.14")).state == "UNKNOWN"
    target["product_status"]["known_not_affected"][-1] = "FortiOS-upcoming  7.6.9"
    assert evaluate_csaf(json.dumps(changed).encode(), URL, asset).state == "UNKNOWN"
    target["product_status"]["known_not_affected"].pop()
    assert evaluate_csaf(json.dumps(changed).encode(), URL,
                         AssetSoftware("fortios", "v7.6.7M-build3704")).state == "AFFECTED"
    changed["vulnerabilities"].append(copy.deepcopy(target))
    assert evaluate_csaf(json.dumps(changed).encode(), URL, asset).state == "UNKNOWN"
    changed["vulnerabilities"][1]["product_status"] = {
        "known_affected": ["FortiManager 7.4.9"],
    }
    assert evaluate_csaf(json.dumps(changed).encode(), URL, asset).state == "NOT_AFFECTED"
    changed["vulnerabilities"] = [target]
    target["product_status"]["known_affected"].append("FortiOS 7.6.8")
    assert evaluate_csaf(json.dumps(changed).encode(), URL, asset).state == "UNKNOWN"
    target["product_status"]["known_affected"] = ["FortiOS >=7.6.0|<=7.6.7",
                                                  "FortiOS-7.6.8-ambiguous"]
    assert evaluate_csaf(json.dumps(changed).encode(), URL, asset).state == "UNKNOWN"


def test_general_note_blocks_positive_match():
    changed = json.loads(RAW)
    for entry in changed["vulnerabilities"]:
        entry["notes"].append({"category": "general", "text": "SYNTHETIC condition requiring review"})
    result = evaluate_csaf(json.dumps(changed).encode(), URL, AssetSoftware("fortimanager", "7.4.9"))
    assert result.state == "UNKNOWN"
    assert "notes" in result.reason


def test_absent_fortios_status_is_separate_from_unresolved_match():
    result = evaluate_csaf(RAW, URL, AssetSoftware("fortios", "v7.6.6.M-build3652"))
    assert result.state == "UNKNOWN"
    assert result.reason == NO_FORTIOS_STATUS_REASON


def test_product_scope_never_infers_a_safe_version_and_retains_ambiguous_evidence():
    doc = json.loads(RAW)
    entry = doc["vulnerabilities"][0]
    entry["product_status"] = {"known_affected": ["FortiOS 7.4 all versions"]}
    entry["notes"] = [{"category": "summary", "text": "Synthetic FortiOS issue"}]
    doc["document"]["title"] = "Synthetic FortiOS assessment"
    doc["vulnerabilities"] = [entry]
    asset = AssetSoftware("fortiswitchos", "v7.4.7-build9999")

    def assess(software=asset):
        return evaluate_csaf(json.dumps(doc).encode(), URL, software)

    result = assess()
    assert result.state == "UNKNOWN"
    assert result.reason == matching.OUTSIDE_PRODUCT_SCOPE_PREFIX + "fortiswitchos"
    assert assess(AssetSoftware("forticlient_ems", "7.4.8")).reason.startswith(
        matching.OUTSIDE_PRODUCT_SCOPE_PREFIX,
    )
    for software in (
        AssetSoftware("fortios", "unsupported"),
        AssetSoftware("fortiswitchos", "7.4.7", platform="unverified"),
        AssetSoftware("unsupported_family", "7.4.7"),
    ):
        result = assess(software)
        assert result.state == "UNKNOWN"
        assert not result.reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)
    entry["notes"][0]["text"] += " and FortiSwitchOS is under review"
    assert not assess().reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)
    entry["notes"] = [{"category": "general", "text": "Synthetic unreviewed condition"}]
    assert not assess().reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)
    entry["notes"] = []
    entry["product_status"]["known_affected"].append("Unrecognized product 7.4 all versions")
    assert not assess().reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)
    entry["product_status"]["known_affected"].pop()
    doc["vulnerabilities"].append({"product_status": {}})
    assert not assess().reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)


def test_only_pinned_fortimail_cloud_notes_unblock_on_premises_scope(monkeypatch):
    doc = json.loads(RAW)
    entry = doc["vulnerabilities"][0]
    doc["document"]["title"] = "Synthetic FortiMail review"
    entry["product_status"] = {
        "known_affected": ["FortiMail >=7.4.0|<=7.4.8"],
        "known_not_affected": ["FortiMail-7.4.9"],
    }
    entry["notes"] = [
        {"category": "summary", "text": "Synthetic FortiMail issue"},
        {"category": "general", "text": "Synthetic remediation in FortiMail Cloud only"},
    ]
    doc["vulnerabilities"] = [entry]
    raw = json.dumps(doc).encode()
    on_prem = AssetSoftware("fortimail", "7.4.4")
    unrelated = AssetSoftware("fortimanager", "7.4.9")
    assert evaluate_csaf(raw, URL, on_prem).state == "UNKNOWN"
    assert not evaluate_csaf(raw, URL, unrelated).reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)
    digest = hashlib.sha256(raw).hexdigest()
    monkeypatch.setitem(matching.REVIEWED_FORTIMAIL_CLOUD_ONLY, "FG-IR-26-247", digest)
    result = evaluate_csaf(raw, URL, on_prem)
    assert result.state == "AFFECTED" and result.exposure == "UNKNOWN" and result.evidence_pointers
    assert evaluate_csaf(raw, URL, unrelated).reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)
    assert evaluate_csaf(raw, URL, AssetSoftware("fortimail", "7.4.9")).state == "UNKNOWN"
    cloud = evaluate_csaf(raw, URL, AssetSoftware("fortimail_cloud", "7.4.4"))
    assert not cloud.reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX) and cloud.state == "UNKNOWN"
    changed = raw + b" "
    assert evaluate_csaf(changed, URL, on_prem).state == "UNKNOWN"
    assert not evaluate_csaf(changed, URL, unrelated).reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)


def test_exact_reviewed_appliance_note_keeps_negative_and_cloud_unresolved(monkeypatch):
    doc = json.loads(RAW)
    entry = doc["vulnerabilities"][0]
    doc["document"]["title"] = "Synthetic FortiManager scope review"
    entry["product_status"] = {
        "known_affected": ["FortiManager >=7.4.0|<=7.4.11", "FortiManager Cloud >=7.4.0|<=7.4.11"],
        "known_not_affected": ["FortiManager-7.4.12"],
    }
    entry["notes"] = [
        {"category": "summary", "text": "Synthetic appliance issue"},
        {"category": "general", "text": "Synthetic exposure condition requiring configuration"},
    ]
    doc["vulnerabilities"] = [entry]
    raw = json.dumps(doc).encode()
    digest = hashlib.sha256(raw).hexdigest()
    id = "FG-IR-26-247"
    appliance = AssetSoftware("fortimanager", "7.4.9")
    other = AssetSoftware("fortiswitch", "7.4.7")
    monkeypatch.setitem(matching.REVIEWED_APPLIANCE_EXPOSURE_NOTES, id, (digest, frozenset({"fortimanager"})))
    result = evaluate_csaf(raw, URL, appliance)
    assert result.state == "AFFECTED" and result.exposure == "UNKNOWN" and result.evidence_pointers
    assert evaluate_csaf(raw + b" ", URL, appliance).state == "UNKNOWN"
    assert evaluate_csaf(raw, URL, AssetSoftware("fortimanager", "7.4.12")).state == "UNKNOWN"
    assert evaluate_csaf(raw, URL, AssetSoftware("fortimanager_cloud", "7.4.9")).state == "UNKNOWN"
    assert not evaluate_csaf(raw, URL, other).reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)
    monkeypatch.setitem(matching.REVIEWED_COMPLETE_PRODUCT_SCOPE, id, digest)
    assert evaluate_csaf(raw, URL, other).reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)
    assert not evaluate_csaf(raw + b" ", URL, other).reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)


def test_future_release_is_family_evidence_only():
    doc = json.loads(RAW)
    doc["document"]["title"] = "Synthetic mail scope"
    entry = doc["vulnerabilities"][0]
    entry["product_status"] = {
        "known_affected": ["FortiMail >=7.4.0|<=7.4.8"],
        "known_not_affected": ["FortiMail-upcoming  8.0.3"],
    }
    entry["notes"] = [{"category": "summary", "text": "Test of appliance matching"}]
    doc["vulnerabilities"] = [entry]
    raw = json.dumps(doc).encode()
    other = AssetSoftware("fortimanager", "7.4.9")
    assert evaluate_csaf(raw, URL, other).reason.startswith(matching.OUTSIDE_PRODUCT_SCOPE_PREFIX)
    assert evaluate_csaf(raw, URL, AssetSoftware("fortimail", "8.0.3")).state == "UNKNOWN"
    assert evaluate_csaf(raw, URL, AssetSoftware("fortimail", "7.4.4")).state == "AFFECTED"
    entry["product_status"]["known_not_affected"][0] = "Unmapped-upcoming  8.0.3"
    assert not evaluate_csaf(json.dumps(doc).encode(), URL, other).reason.startswith(
        matching.OUTSIDE_PRODUCT_SCOPE_PREFIX,
    )
    entry["product_status"]["known_not_affected"][0] = "FortiManager-upcoming  8.0.3"
    assert not evaluate_csaf(json.dumps(doc).encode(), URL, other).reason.startswith(
        matching.OUTSIDE_PRODUCT_SCOPE_PREFIX,
    )


def test_reviewed_fortios_note_requires_exact_fingerprint(monkeypatch):
    changed = copy.deepcopy(json.loads(RAW))
    changed["document"]["tracking"]["id"] = "FG-IR-26-193"
    target = changed["vulnerabilities"][0]
    target["product_status"] = {
        "known_affected": ["FortiOS >=7.6.0|<=7.6.7"],
        "known_not_affected": ["FortiOS-7.6.8"],
    }
    target["notes"] = [
        {"category": "summary", "text": "Synthetic summary"},
        {"category": "general", "text": "Synthetic workaround; software status unchanged"},
    ]
    url = "https://filestore.fortinet.com/fortiguard/psirt/csaf_test_fg-ir-26-193.json"
    digest = hashlib.sha256(json.dumps(
        target["notes"], sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode()).hexdigest()
    monkeypatch.setitem(REVIEWED_FORTIOS_NOTES, "FG-IR-26-193", digest)
    asset = AssetSoftware("fortios", "v7.6.6.M-build3652")
    assert evaluate_csaf(json.dumps(changed).encode(), url, asset).state == "AFFECTED"
    target["notes"][1]["text"] = "Synthetic applicability restriction requiring review"
    assert evaluate_csaf(json.dumps(changed).encode(), url, asset).state == "UNKNOWN"
    target["notes"][1]["text"] = "Synthetic workaround; software status unchanged"
    target["product_status"]["known_not_affected"].append("FortiOS-7.6.6")
    assert evaluate_csaf(json.dumps(changed).encode(), url, asset).state == "UNKNOWN"


def test_synthetic_conflicting_status_blocks_positive_match():
    changed = json.loads(RAW)
    target = next(v for v in changed["vulnerabilities"] if any(
        item.startswith("FortiManager >=7.4") for item in v["product_status"]["known_affected"]
    ))
    target["product_status"]["known_not_affected"].append("FortiManager-7.4.9")
    result = evaluate_csaf(json.dumps(changed).encode(), URL, AssetSoftware("fortimanager", "7.4.9"))
    assert result.state == "UNKNOWN"
    assert "conflicting" in result.reason


def test_synthetic_all_versions_is_branch_scoped():
    changed = copy.deepcopy(json.loads(RAW))
    target = next(v for v in changed["vulnerabilities"] if any(
        item.startswith("FortiManager >=7.4") for item in v["product_status"]["known_affected"]
    ))
    target["product_status"]["known_affected"] = ["FortiManager/ 7.4 all versions"]
    raw = json.dumps(changed).encode()
    assert evaluate_csaf(raw, URL, AssetSoftware("fortimanager", "7.4.99")).state == "AFFECTED"
    assert evaluate_csaf(raw, URL, AssetSoftware("fortimanager", "7.5.0")).state == "UNKNOWN"


def test_same_cve_entries_are_not_collapsed():
    result = evaluate_csaf(RAW, URL, AssetSoftware("fortimanager", "7.4.9"))
    assert result.state == "AFFECTED"
    assert len(result.evidence_pointers) >= 1
    assert all(pointer.startswith("/vulnerabilities/") for pointer in result.evidence_pointers)


def test_reviewed_manager_exclusion_requires_exact_source_product_and_version(monkeypatch):
    doc = json.loads(RAW)
    entry = doc["vulnerabilities"][2]
    doc["vulnerabilities"] = [entry]
    entry["product_status"] = {
        "known_affected": ["FortiManager >=7.4.0|<=7.4.7"],
        "known_not_affected": ["FortiManager-7.4.8"],
    }
    entry["notes"] = [{"category": "summary", "text": "Synthetic scope"}]
    raw = json.dumps(doc).encode()
    pointer = "/vulnerabilities/0/product_status/known_not_affected/0"
    digest = hashlib.sha256(raw).hexdigest()
    id = "FG-IR-26-247"
    asset = AssetSoftware("fortimanager", "7.4.9")
    assert evaluate_csaf(raw, URL, asset).state == "UNKNOWN"
    monkeypatch.setitem(matching.REVIEWED_FMG_749_EXCLUSIONS, id, (digest, (pointer,)))
    actual = evaluate_csaf(raw, URL, asset)
    assert actual.state == "NOT_AFFECTED"
    assert (actual.exposure, actual.evidence_pointers) == ("UNKNOWN", (pointer,))
    assert evaluate_csaf(raw + b" ", URL, asset).state == "UNKNOWN"
    assert evaluate_csaf(raw, URL, AssetSoftware("fortimanager", "7.4.10")).state == "UNKNOWN"
    assert evaluate_csaf(raw, URL, AssetSoftware("fortimanager_cloud", "7.4.9")).state == "UNKNOWN"
    assert evaluate_csaf(raw, URL, AssetSoftware("fortimanager", "7.4.7")).state == "AFFECTED"
    monkeypatch.setitem(matching.REVIEWED_FMG_749_EXCLUSIONS, id, (digest, ("/unrelated",)))
    assert evaluate_csaf(raw, URL, asset).state == "UNKNOWN"


def test_reviewed_fortios_722_requires_exact_version_revision_and_affected_pointer(monkeypatch):
    doc = json.loads(RAW)
    entry = doc["vulnerabilities"][0]
    doc["vulnerabilities"] = [entry]
    entry["product_status"] = {
        "known_affected": ["FortiOS >=7.2.0|<=7.2.3"],
    }
    entry["notes"] = [{"category": "general", "text": "Synthetic optional mitigation"}]
    raw = json.dumps(doc).encode()
    id = "FG-IR-26-247"
    digest = hashlib.sha256(raw).hexdigest()
    pointer = "/vulnerabilities/0/product_status/known_affected/0"
    monkeypatch.setitem(matching.REVIEWED_FORTIOS_722_POSITIVES, id, (digest, (pointer,)))
    actual = evaluate_csaf(raw, URL, AssetSoftware("fortios", "7.2.2"))
    assert actual.state == "AFFECTED" and actual.exposure == "UNKNOWN"
    assert actual.evidence_pointers == (pointer,)
    assert evaluate_csaf(raw + b" ", URL, AssetSoftware("fortios", "7.2.2")).state == "UNKNOWN"
    assert evaluate_csaf(raw, URL, AssetSoftware("fortios", "7.2.1")).state == "UNKNOWN"
    monkeypatch.setitem(matching.REVIEWED_FORTIOS_722_POSITIVES, id, (digest, ("/unrelated",)))
    assert evaluate_csaf(raw, URL, AssetSoftware("fortios", "7.2.2")).state == "UNKNOWN"


def test_reviewed_configuration_note_leaves_exposure_unknown(monkeypatch):
    document = json.loads(RAW)
    entry = document["vulnerabilities"][0]
    document["vulnerabilities"] = [entry]
    entry["product_status"] = {
        "known_affected": ["FortiOS 7.4 all versions", "FortiOS >=7.6.0|<=7.6.7"],
        "known_not_affected": ["FortiOS-7.6.8"],
    }
    entry["notes"] = [{"category": "general", "text": "Synthetic configuration condition."}]
    raw = json.dumps(document).encode()
    digest = hashlib.sha256(raw).hexdigest()
    monkeypatch.setattr(matching, "REVIEWED_EXPOSURE_CHECKS", {
        ("FG-IR-26-247", digest, "fortios"): "CHECK_SSL_VPN_WEB_MODE",
    })
    for version, state in (("7.4.77", "AFFECTED"), ("7.6.7", "AFFECTED"),
                           ("7.6.8", "NOT_AFFECTED"), ("9.0.0", "UNKNOWN")):
        result = evaluate_csaf(raw, URL, AssetSoftware("fortios", version))
        assert (result.state, result.exposure) == (state, "UNKNOWN")
    assert matching.reviewed_exposure_check("FG-IR-26-247", digest, "fortimanager") is None
    changed = evaluate_csaf(raw + b"\n", URL, AssetSoftware("fortios", "7.4.77"))
    assert changed.state == "UNKNOWN"
    assert matching.reviewed_exposure_check("FG-IR-26-247", changed.revision_sha256, "fortios") is None


def test_reviewed_firmware_status_counts_complete_explicit_branch_exclusions(monkeypatch):
    document = json.loads(RAW)
    entry = document["vulnerabilities"][0]
    entry["product_status"] = {
        "known_affected": ["FortiManager >=7.6.0|<=7.6.9"],
        "known_not_affected": ["FortiManager/ 7.4 all versions", "FortiManager-upcoming  7.6.10"],
    }
    entry["notes"] = [{"category": "general", "text": "Synthetic configuration note."}]
    document["vulnerabilities"] = [entry]
    raw = json.dumps(document).encode()
    review = ("FG-IR-26-247", hashlib.sha256(raw).hexdigest(), "fortimanager")
    monkeypatch.setitem(matching.REVIEWED_FIRMWARE_STATUS, review, None)

    for release, status in (
        ("7.4.9", "NOT_AFFECTED"), ("7.6.9", "AFFECTED"), ("7.6.10", "UNKNOWN"),
        ("7.2.9", "UNKNOWN"),
    ):
        result = evaluate_csaf(raw, URL, AssetSoftware("fortimanager", release))
        assert (result.state, result.exposure) == (status, "UNKNOWN")
    changed = evaluate_csaf(raw + b" ", URL, AssetSoftware("fortimanager", "7.4.9"))
    assert changed.state == "UNKNOWN"
    other_product = evaluate_csaf(raw, URL, AssetSoftware("fortianalyzer", "7.4.9"))
    assert other_product.state == "UNKNOWN"

    other = copy.deepcopy(entry)
    other["product_status"] = {
        "known_affected": ["FortiManager 7.6.1"],
    }
    document["vulnerabilities"].append(other)
    mixed = json.dumps(document).encode()
    monkeypatch.setitem(matching.REVIEWED_FIRMWARE_STATUS, (
        review[0], hashlib.sha256(mixed).hexdigest(), review[2],
    ), None)
    assert evaluate_csaf(mixed, URL, AssetSoftware("fortimanager", "7.4.9")).state == "UNKNOWN"


def test_redundant_fortianalyzer_label_is_not_an_edition_or_platform():
    document = json.loads(RAW)
    entry = document["vulnerabilities"][0]
    entry["product_status"] = {"known_affected": ["FortiAnalyzer 7.4.7"]}
    entry["notes"] = [{"category": "summary", "text": "Synthetic software status."}]
    document["vulnerabilities"] = [entry]
    raw = json.dumps(document).encode()
    build = "v7.4.7-build2685"
    matching_build = AssetSoftware("FortiAnalyzer", build, platform=" FortiAnalyzer ")
    assert evaluate_csaf(raw, URL, matching_build).state == "AFFECTED"
    for asset in (
        AssetSoftware("FortiAnalyzer", build, platform="FortiAnalyzer", edition="cloud"),
        AssetSoftware("FortiAnalyzer", build, platform="FortiAnalyzer", model="Unknown model"),
        AssetSoftware("FortiAnalyzer", build, platform="VM"),
        AssetSoftware("FortiAnalyzer", "v7.4.7-build1", platform="FortiAnalyzer"),
        AssetSoftware("FortiAnalyzer Cloud", build, platform="FortiAnalyzer"),
    ):
        assert evaluate_csaf(raw, URL, asset).state == "UNKNOWN"


def test_reviewed_fixed_floor_only_applies_with_same_branch_and_byte_revision(monkeypatch):
    from fortiwatch.fortinet import Version

    document = json.loads(RAW)
    entry = document["vulnerabilities"][0]
    entry["product_status"] = {
        "known_affected": ["FortiOS >=7.6.0|<=7.6.6"],
        "known_not_affected": ["FortiOS-7.6.7", "FortiOS-upcoming  7.4.19"],
    }
    entry["notes"] = [{"category": "summary", "text": "Synthetic software status."}]
    document["vulnerabilities"] = [entry]
    raw = json.dumps(document).encode()
    digest = hashlib.sha256(raw).hexdigest()
    monkeypatch.setitem(matching.REVIEWED_FORTIOS_RELEASE_FLOORS,
                        ("FG-IR-26-247", digest), (Version(7, 6, 7),))
    for release, status in (
        ("7.6.6", "AFFECTED"), ("7.6.7", "NOT_AFFECTED"),
        ("7.6.8", "NOT_AFFECTED"), ("7.4.19", "UNKNOWN"), ("8.0.0", "UNKNOWN"),
    ):
        result = evaluate_csaf(raw, URL, AssetSoftware("FortiOS", release))
        assert (result.state, result.exposure) == (status, "UNKNOWN")
    assert evaluate_csaf(raw + b" ", URL, AssetSoftware("FortiOS", "7.6.8")).state == "UNKNOWN"
    assert not matching.reviewed_release_floor_applies("FG-IR-26-247", digest, "fortios", "7.6.7")
    assert matching.reviewed_release_floor_applies("FG-IR-26-247", digest, "fortios", "7.6.8")
    for installed in ("7.6.7", "v7.6.8M-build3744"):
        assert matching.reviewed_fixed_release_floor(
            "FG-IR-26-247", digest, "fortios", installed,
        ) == Version(7, 6, 7)
    for installed in ("7.6.6", "7.4.20", "8.0.0", "unknown"):
        assert matching.reviewed_fixed_release_floor("FG-IR-26-247", digest, "fortios", installed) is None
    assert matching.reviewed_fixed_release_floor("FG-IR-26-247", digest, "fortiproxy", "7.6.8") is None
    assert matching.reviewed_fixed_release_floor("FG-IR-26-247", "f" * 64, "fortios", "7.6.8") is None


def test_reviewed_branch_exclusion_is_pinned_and_does_not_override_affected(monkeypatch):
    document = json.loads(RAW)
    entry = document["vulnerabilities"][0]
    document["vulnerabilities"] = [entry]
    entry["notes"] = [{"category": "summary", "text": "Synthetic branch scope"}]
    entry["product_status"] = {
        "known_affected": ["FortiOS >=7.2.0|<=7.2.4", "FortiOS >=7.6.0|<=7.6.1"],
        "known_not_affected": ["FortiOS/ 7.4 all versions"],
    }
    raw = json.dumps(document).encode()
    revision = hashlib.sha256(raw).hexdigest()

    asset = dict(vendor="fortinet", product="fortios", version="7.6.8",
                 platform=None, edition=None, model="FGTVM")
    baseline = _assessment_fingerprint(asset, "FG-IR-26-247", revision)
    monkeypatch.setattr(matching, "REVIEWED_BRANCH_EXCLUSIONS", {
        ("FG-IR-26-247", revision, "fortios"): {
            (7, 4): "/vulnerabilities/0/product_status/known_not_affected/0",
            (7, 6): "/vulnerabilities/0",
        },
    })
    for version, state in (
        ("7.2.2", "AFFECTED"), ("7.6.1", "AFFECTED"), ("7.6.8", "NOT_AFFECTED"),
        ("7.4.12", "NOT_AFFECTED"), ("8.0.0", "UNKNOWN"), ("7.6.8-build1", "UNKNOWN"),
    ):
        result = evaluate_csaf(raw, URL, AssetSoftware("fortios", version, model="FGTVM"))
        assert (result.state, result.exposure) == (state, "UNKNOWN"), version
    assert evaluate_csaf(raw + b"\n", URL, AssetSoftware("fortios", "7.6.8")).state == "UNKNOWN"
    for other in (AssetSoftware("fortiproxy", "7.6.8"),
                  AssetSoftware("fortios", "7.6.8", model="FG-6000F"),
                  AssetSoftware("fortios", "7.6.8", edition="custom")):
        assert evaluate_csaf(raw, URL, other).state == "UNKNOWN"
    assert _assessment_fingerprint(asset, "FG-IR-26-247", revision) != baseline
    assert _assessment_fingerprint(asset, "FG-IR-26-247", "0" * 64) == baseline


def test_reviewed_floor_covers_only_the_pinned_product_in_a_multi_product_advisory(monkeypatch):
    from fortiwatch.fortinet import Version

    advisory = "FG-IR-26-060"
    url = URL.replace("fg-ir-26-247", "fg-ir-26-060")
    document = json.loads(RAW)
    document["document"]["tracking"]["id"] = advisory
    entry = copy.deepcopy(document["vulnerabilities"][0])
    entry["notes"] = [{"category": "description", "text": "Synthetic configuration note."}]
    entry["product_status"] = {
        "known_affected": ["FortiOS >=7.4.0|<=7.4.10"],
        "known_not_affected": ["FortiOS-7.4.11"],
    }
    other = copy.deepcopy(entry)
    other["product_status"] = {"known_affected": ["FortiManager >=7.4.0|<=7.4.15"]}
    document["vulnerabilities"] = [entry, other]
    raw = json.dumps(document).encode()
    digest = hashlib.sha256(raw).hexdigest()
    asset = dict(vendor="fortinet", product="fortios", version="7.4.11",
                 platform=None, edition=None, model=None)
    baseline = _assessment_fingerprint(asset, advisory, digest)
    monkeypatch.setitem(matching.REVIEWED_FORTIOS_RELEASE_FLOORS, (advisory, digest), (Version(7, 4, 11),))
    for release in ("7.4.11", "7.4.13"):
        result = evaluate_csaf(raw, url, AssetSoftware("FortiOS", release))
        assert (result.state, result.exposure) == ("NOT_AFFECTED", "UNKNOWN")
        assert result.evidence_pointers == ("/vulnerabilities/0/product_status/known_not_affected/0",)
    assert _assessment_fingerprint(asset, advisory, digest) != baseline
    for release in ("7.4.10", "7.6.8", "unknown"):
        assert evaluate_csaf(raw, url, AssetSoftware("FortiOS", release)).state == "UNKNOWN"
    assert evaluate_csaf(raw + b" ", url, AssetSoftware("FortiOS", "7.4.13")).state == "UNKNOWN"


def test_explicit_vendor_fix_in_csaf_covers_later_fortios_releases_without_a_pin():
    document = json.loads(RAW)
    entry = copy.deepcopy(document["vulnerabilities"][0])
    entry["notes"] = [{"category": "summary", "text": "Synthetic status."}]
    entry["product_status"] = {
        "known_affected": ["FortiOS >=7.4.0|<=7.4.10"],
        "known_not_affected": ["FortiOS-7.4.11"],
    }
    entry["remediations"] = [{
        "category": "vendor_fix", "product_ids": ["FortiOS"],
        "details": "FortiOS 7.4: Upgrade to 7.4.11 or above",
    }]
    unrelated = copy.deepcopy(entry)
    unrelated["product_status"] = {"known_affected": ["FortiManager >=7.4.0|<=7.4.15"]}
    unrelated["remediations"] = []
    document["vulnerabilities"] = [unrelated, entry]

    def evaluate(release, **qualifiers):
        raw = json.dumps(document).encode()
        return evaluate_csaf(raw, URL, AssetSoftware("FortiOS", release, **qualifiers))

    assert evaluate("7.4.10").state == "AFFECTED"
    for release in ("7.4.11", "7.4.13", "7.4.15"):
        result = evaluate(release)
        assert (result.state, result.exposure, result.reason) == (
            "NOT_AFFECTED", "UNKNOWN", matching.DOCUMENTED_FORTIOS_FIX,
        )
        assert result.evidence_pointers == ("/vulnerabilities/1/product_status/known_not_affected/0",)
    assert evaluate("7.6.13").state == "UNKNOWN"
    assert evaluate("unknown").state == "UNKNOWN"
    remedy = entry["remediations"][0]
    original = remedy["details"]
    remedy["details"] = "FortiOS 7.4: Upgrade to 7.4.11 build 0007 or above"
    assert evaluate("7.4.11").state == "UNKNOWN"
    assert evaluate("7.4.10").state == "AFFECTED"
    remedy["details"] = original
    assert evaluate("7.4.13", platform="FGT_VM64").state == "UNKNOWN"
    note = entry["notes"][0]
    note["category"] = "description"
    assert evaluate("7.4.13").state == "UNKNOWN"
    note["category"] = "summary"
    for text in ("FortiOS 7.4: Upgrade to 7.4.11", "FortiOS 7.4: Upgrade to 7.4.11 and later"):
        entry["remediations"][0]["details"] = text
        for release in ("7.4.11", "7.4.13"):
            assert evaluate(release).reason == matching.DOCUMENTED_FORTIOS_FIX
        assert evaluate("7.4.10").state == "AFFECTED"
        assert evaluate("7.6.13").state == "UNKNOWN"
    for text in ("FortiOS 7.4: Upgrade to upcoming 7.4.11",
                 "FortiOS 7.4: Upgrade to 7.4.11 or above only on hardware",
                 "FortiOS 7.4: Upgrade to 7.4.12 or above"):
        entry["remediations"][0]["details"] = text
        assert evaluate("7.4.13").state == "UNKNOWN"
    entry["remediations"][0]["details"] = "FortiOS 7.4: Upgrade to 7.4.11 or above"
    positive = entry["product_status"]["known_affected"]
    positive.append("FortiOS >=7.4.13|<=7.4.14")
    assert evaluate("7.4.13").state == "AFFECTED"
    assert evaluate("7.4.15").state == "UNKNOWN"
    positive.pop()
    document["vulnerabilities"].append(copy.deepcopy(entry))
    assert evaluate("7.4.13").state == "UNKNOWN"


def test_documented_fix_can_replace_only_its_prior_assessment_inputs():
    asset = dict(vendor="fortinet", product="fortios", version="7.4.13", model=None,
                 platform=None, edition=None)
    aid, revision = "FG-IR-26-247", hashlib.sha256(RAW).hexdigest()
    baseline = _assessment_fingerprint(asset, aid, revision)
    assert _assessment_fingerprint(asset, aid, revision, reason="unmapped") == baseline
    fixed = _assessment_fingerprint(asset, aid, revision, reason=matching.DOCUMENTED_FORTIOS_FIX)
    assert fixed != baseline
    assert _assessment_fingerprint(asset, aid, revision, reason=matching.DOCUMENTED_FORTIOS_FIX) == fixed
    assert _assessment_fingerprint({**asset, "version": "7.4.14"}, aid, revision,
                                   reason=matching.DOCUMENTED_FORTIOS_FIX) != fixed


def test_fortinet_first_fixed_requires_current_explicit_upgrade_and_whole_source():
    from fortiwatch.csaf import normalize_csaf

    document = json.loads(RAW)
    entry = copy.deepcopy(document["vulnerabilities"][0])
    entry["notes"] = [{"category": "summary", "text": "Synthetic status."}]
    entry["product_status"] = {
        "known_affected": ["FortiOS >=7.4.0|<=7.4.12"],
        "known_not_affected": ["FortiOS-7.4.13"],
    }
    entry["remediations"] = [{
        "category": "vendor_fix", "product_ids": ["FortiOS"],
        "details": "FortiOS 7.4: Upgrade to 7.4.13 or above",
    }]
    document["vulnerabilities"] = [entry]
    asset = AssetSoftware("fortios", "v7.4.11.M-build2878")

    def candidate(doc, device=asset, *, digest=None, pointers=None):
        raw = json.dumps(doc).encode()
        parsed = normalize_csaf(raw, URL)
        result = evaluate_csaf(raw, URL, device)
        return matching.fortinet_first_fixed(
            parsed["entries"], device, list(result.evidence_pointers) if pointers is None else pointers,
            raw, URL, result.advisory_id, digest or result.revision_sha256,
        )

    assert candidate(document) == "7.4.13"
    assert candidate(document, digest="f" * 64) is None
    assert candidate(document, pointers=["/unverified"]) is None
    assert candidate(document, AssetSoftware("fortios", "7.6.1")) is None
    assert candidate(document, AssetSoftware("fortios", "v7.4.11.M-build9999")) is None
    assert candidate(document, AssetSoftware("fortios", "7.4.11", platform="unverified")) is None
    for copy_text in ("", "FortiOS 7.4: Upgrade to upcoming 7.4.13",
                      "FortiOS 7.4: Upgrade to 7.4.13 build 9999 or above",
                      "FortiOS 7.4: Upgrade to 7.4.13 or above only on hardware",
                      "FortiOS 7.6: Upgrade to 7.6.13 or above"):
        changed = copy.deepcopy(document)
        changed["vulnerabilities"][0]["remediations"][0]["details"] = copy_text
        assert candidate(changed) is None
    changed = copy.deepcopy(document)
    changed["vulnerabilities"][0]["product_status"].pop("known_not_affected")
    assert candidate(changed) is None
    changed = copy.deepcopy(document)
    conflict = copy.deepcopy(entry)
    conflict["product_status"] = {"known_affected": ["FortiOS >=7.4.13|<=7.4.14"]}
    conflict["remediations"] = []
    changed["vulnerabilities"].append(conflict)
    assert candidate(changed) is None
