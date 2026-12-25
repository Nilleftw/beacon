"""Cisco exact product IDs must never produce a false-safe outcome."""

import hashlib
import json
from pathlib import Path
from uuid import UUID

import pytest

from fortiwatch import cisco_matching
from fortiwatch.cisco_firewall import (
    FIREWALL_DEMO_PATHS,
    FIREWALL_DEMO_REVISIONS,
    REVIEWED_FIREWALL_REVISIONS,
    canonical_firewall_release,
    firewall_hardware,
)
from fortiwatch.cisco_matching import (
    cisco_affected_version_groups,
    cisco_catalog_metadata,
    cisco_finding_metadata,
    cisco_matched_cve_indices,
    cisco_matched_cvss,
    evaluate_cisco,
)
from fortiwatch.csv_import import CSVProblem, assessment_warnings
from fortiwatch.inventory import AssetInput
from fortiwatch.matching import AssetSoftware

FIREWALL_FIXTURE = Path(__file__).parent / "fixtures/cisco/synthetic-cisco-firewall.json"
FIREWALL_ID = "cisco-sa-synthetic-firewall"


def test_affected_release_display_keeps_firewall_platform_and_rejects_conflict():
    document = json.loads(FIREWALL_FIXTURE.read_bytes())
    metadata = cisco_finding_metadata(json.dumps(document).encode(), FIREWALL_ID)
    expected = [
        {"product": cisco_matching.FIREWALL_PRODUCTS["asa"], "platform": "Cisco Firepower 1000 Series",
         "versions": ["9.20.3.4"]},
        {"product": cisco_matching.FIREWALL_PRODUCTS["ftd"], "platform": "Cisco Firepower 2100 Series",
         "versions": ["7.4.2"]},
    ]
    assert cisco_affected_version_groups(metadata) == expected
    document["vulnerabilities"][0]["product_status"]["fixed"] = ["asa-on-1000"]
    metadata = cisco_finding_metadata(json.dumps(document).encode(), FIREWALL_ID)
    assert cisco_affected_version_groups(metadata) == expected[1:]


def test_affected_release_display_accepts_only_unambiguous_exact_vendor_releases():
    document = json.loads(FIREWALL_FIXTURE.read_bytes())
    family = {"name": cisco_matching.IOS_XE_FAMILY, "category": "product_family", "branches": [{
        "name": "17.9", "category": "product_version", "branches": [
            {"name": version, "category": "service_pack", "product": {"name": version, "product_id": pid}}
            for pid, version in (("x2", "17.9.2"), ("x10", "17.9.10"), ("fixed", "17.9.3"),
                                 ("duplicate", "17.9.7"), ("range", "17.9.1–17.9.4"))
        ],
    }]}
    document["product_tree"]["branches"][0]["branches"].append(family)
    document["product_tree"]["full_product_names"] = [{"name": "Another product", "product_id": "duplicate"}]
    document["vulnerabilities"] = [{"product_status": {
        "known_affected": ["x10", "x2", "duplicate", "range"], "fixed": ["fixed"],
    }}]
    metadata = cisco_finding_metadata(json.dumps(document).encode(), FIREWALL_ID)
    assert cisco_affected_version_groups(metadata) == [
        {"product": cisco_matching.IOS_XE_FAMILY, "versions": ["17.9.2", "17.9.10"]},
    ]



def test_cisco_firewall_review_requires_exact_software_model_and_cve_evidence(monkeypatch):
    raw = FIREWALL_FIXTURE.read_bytes()
    monkeypatch.setattr(cisco_matching, "REVIEWED_FIREWALL_REVISIONS",
                        {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
    metadata = cisco_finding_metadata(raw, FIREWALL_ID)
    assert cisco_catalog_metadata(metadata) == (sorted(cisco_matching.FIREWALL_PRODUCTS.values()), "HIGH")
    for index, asset in enumerate((
        AssetSoftware("asa", "9.20.3.4", model="FPR-1010"),
        AssetSoftware("ftd", "7.4.2", model="FPR-2110"),
    )):
        result = evaluate_cisco(raw, asset)
        assert (result.state, result.exposure) == ("AFFECTED", "UNKNOWN")
        assert result.evidence_pointers == (
            f"/product_tree/relationships/{index}",
            f"/vulnerabilities/0/product_status/known_affected/{index}",
        )
        scores = cisco_matched_cvss(metadata.entries, metadata.cves, list(result.evidence_pointers))
        assert scores[0]["severity"] == "HIGH"
        assert evaluate_cisco(raw + b"\n", asset).state == "UNKNOWN"
    for asset in (
        AssetSoftware("asa", "9.20.3.4"),
        AssetSoftware("asa", "9.20.3.4", model="FPR-2110"),
        AssetSoftware("asa", "9.20.3.5", model="FPR-1010"),
        AssetSoftware("ftd", "9.20.3.4", model="FPR-1010"),
        AssetSoftware("ftd", "7.4.2", model="FPR-2110", edition="unknown"),
    ):
        assert evaluate_cisco(raw, asset).state == "UNKNOWN"


def test_cisco_firewall_attributes_only_cves_for_the_installed_relationship(monkeypatch):
    document = json.loads(FIREWALL_FIXTURE.read_bytes())
    original = document["vulnerabilities"][0]
    ftd_id = original["product_status"]["known_affected"][1]
    document["vulnerabilities"].append({
        **original,
        "cve": "CVE-2026-99999",
        "product_status": {"known_affected": [ftd_id]},
    })
    raw = json.dumps(document).encode()
    monkeypatch.setattr(cisco_matching, "REVIEWED_FIREWALL_REVISIONS",
                        {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
    metadata = cisco_finding_metadata(raw, FIREWALL_ID)
    assert metadata.cves[1] == "CVE-2026-99999"
    for asset, expected in (
        (AssetSoftware("asa", "9.20.3.4", model="FPR-1010"), {0}),
        (AssetSoftware("ftd", "7.4.2", model="FPR-2110"), {0, 1}),
    ):
        result = evaluate_cisco(raw, asset)
        assert (result.state, result.exposure) == ("AFFECTED", "UNKNOWN")
        assert cisco_matched_cve_indices(
            metadata, asset.product, list(result.evidence_pointers),
        ) == expected
        assert evaluate_cisco(raw + b"\n", asset).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("asa", "9.20.3.4", model="FPR-2110")).state == "UNKNOWN"


def test_cisco_firewall_unresolved_relationships_and_conflicting_status_stay_unknown(monkeypatch):
    document = json.loads(FIREWALL_FIXTURE.read_bytes())
    tree = document["product_tree"]
    relation = tree["relationships"][0]
    asset = AssetSoftware("asa", "9.20.3.4", model="FPR-1010")

    def match_state():
        raw = json.dumps(document).encode()
        monkeypatch.setattr(cisco_matching, "REVIEWED_FIREWALL_REVISIONS",
                            {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
        return evaluate_cisco(raw, asset).state

    tree["relationships"].append(relation)
    assert match_state() == "UNKNOWN"
    tree["relationships"].pop()
    status = document["vulnerabilities"][0]["product_status"]
    status["known_not_affected"] = ["asa-version"]
    assert match_state() == "UNKNOWN"
    del status["known_not_affected"]
    relation["category"] = "default_component_of"
    assert match_state() == "UNKNOWN"


def document(status=None, version="17.9.4a"):
    return json.dumps({
        "document": {"tracking": {"id": "cisco-sa-synthetic", "status": "final"}},
        "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
            "branches": [{"category": "product_family", "name": "Cisco IOS XE Software",
                "branches": [{"category": "product_version", "name": "17.9",
                    "branches": [{"category": "service_pack", "name": version,
                        "product": {"name": version, "product_id": "CSAFPID-1"}}]}]}]}]},
        "vulnerabilities": [{"product_status": status or {"known_affected": ["CSAFPID-1"]}}],
    }).encode()


def test_exact_ios_xe_positive_and_evidence():
    result = evaluate_cisco(document(version="17.9.4"), AssetSoftware("ios_xe", "17.9.4"))
    assert result.state == "AFFECTED"
    assert result.exposure == "UNKNOWN"
    assert "/vulnerabilities/0/product_status/known_affected/0" in result.evidence_pointers


def test_cisco_score_requires_exact_affected_id_and_unambiguous_severity():
    entry = {"product_status": {"known_affected": ["other-id", "asset-id"]}, "scores": [
        {"products": ["other-id"], "cvss_v3": {"version": "3.1", "baseSeverity": "CRITICAL"}},
        {"products": ["asset-id"], "cvss_v3": {"version": "3.1", "baseSeverity": "HIGH"}},
    ]}
    pointer = "/vulnerabilities/0/product_status/known_affected/1"
    assert cisco_matched_cvss([entry], {}, [pointer]) == [{
        "cve": None, "severity": "HIGH", "cvss_version": "3.1",
        "source_pointer": "/vulnerabilities/0/scores/1",
    }]
    assert cisco_matched_cvss([entry], {}, [pointer.rsplit("/", 1)[0]]) == []
    entry["scores"].append(
        {"products": ["asset-id"], "cvss_v3": {"version": "3.1", "baseSeverity": "MEDIUM"}},
    )
    assert cisco_matched_cvss([entry], {}, [pointer]) == []


def test_catalog_resolves_affected_families_independently_of_asset_score():
    raw = json.loads(document())
    raw["document"]["csaf_version"] = "2.0"
    raw["product_tree"]["full_product_names"] = [
        {"product_id": "other", "name": "Other affected product"},
        {"product_id": "unaffected", "name": "Unaffected product"},
    ]
    entry = raw["vulnerabilities"][0]
    entry["product_status"]["known_affected"].append("other")
    entry["scores"] = [
        {"products": ["CSAFPID-1"], "cvss_v3": {"version": "3.1", "baseSeverity": "LOW"}},
        {"products": ["other"], "cvss_v3": {"version": "3.1", "baseSeverity": "HIGH"}},
        {"products": ["unaffected"], "cvss_v3": {"version": "3.1", "baseSeverity": "CRITICAL"}},
    ]
    metadata = cisco_finding_metadata(json.dumps(raw).encode(), "cisco-sa-synthetic")
    assert cisco_catalog_metadata(metadata) == (["Cisco IOS XE Software", "Other affected product"], "HIGH")
    scores = cisco_matched_cvss(metadata.entries, metadata.cves, [
        "/vulnerabilities/0/product_status/known_affected/0",
    ])
    assert scores[0]["severity"] == "LOW"


@pytest.mark.parametrize("version", ["17.9.4a", "17.9.4x1"])
def test_exact_suffixed_service_pack_matches(version):
    assert evaluate_cisco(document(version=version), AssetSoftware("ios_xe", version)).state == "AFFECTED"
    assert evaluate_cisco(document(version=version), AssetSoftware("ios_xe", "17.9.4")).state == "UNKNOWN"
    assert evaluate_cisco(document(version="17.9.4"), AssetSoftware("ios_xe", version)).state == "UNKNOWN"


def test_unsupported_suffix_and_meraki_stay_unknown():
    result = evaluate_cisco(document(version="17.9.4aa"), AssetSoftware("ios_xe", "17.9.4aa"))
    assert result.state == "UNKNOWN"
    assert evaluate_cisco(document(), AssetSoftware("meraki_mx", "17.9.4a")).state == "UNKNOWN"


def test_ios_xe_zero_padding_keeps_suffix_and_release_boundaries():
    raw = document(version="17.9.4a")
    assert evaluate_cisco(raw, AssetSoftware("ios_xe", "17.09.04a")).state == "AFFECTED"
    for version in ("17.09.04", "17.09.04b", "17.09.04.56"):
        assert evaluate_cisco(raw, AssetSoftware("ios_xe", version)).state == "UNKNOWN"


@pytest.mark.parametrize(("status", "expected"), [
    ("interim", "AFFECTED"), ("draft", "UNKNOWN"), (None, "UNKNOWN"), (["final"], "UNKNOWN"),
])
def test_only_published_revisions_are_eligible(status, expected):
    payload = json.loads(document())
    tracking = payload["document"]["tracking"]
    if status is None:
        del tracking["status"]
    else:
        tracking["status"] = status
    result = evaluate_cisco(json.dumps(payload).encode(), AssetSoftware("ios_xe", "17.9.4a"))
    assert result.state == expected


def test_no_negative_inference_or_conflicting_status():
    assert evaluate_cisco(document({"known_not_affected": ["CSAFPID-1"]}, "17.9.4"),
                          AssetSoftware("ios_xe", "17.9.4")).state == "UNKNOWN"
    assert evaluate_cisco(document({"known_affected": ["CSAFPID-1"],
                                   "known_not_affected": ["CSAFPID-1"]}, "17.9.4"),
                          AssetSoftware("ios_xe", "17.9.4")).state == "UNKNOWN"
    assert evaluate_cisco(document(version="17.9.4"),
                          AssetSoftware("ios_xe", "17.9.5")).state == "UNKNOWN"


def test_asset_qualifier_blocks_match():
    assert evaluate_cisco(document(version="17.9.4"),
                          AssetSoftware("ios_xe", "17.9.4", model="C9300")).state == "UNKNOWN"


def test_model_is_preserved_only_for_exact_reviewed_source_bytes(monkeypatch):
    raw = document()
    monkeypatch.setattr(cisco_matching, "REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS", {
        ("cisco-sa-synthetic", hashlib.sha256(raw).hexdigest()),
    })
    asset = AssetSoftware("ios_xe", "17.9.4a", model="C9300")
    reviewed = evaluate_cisco(raw, asset)
    assert (reviewed.state, reviewed.exposure) == ("AFFECTED", "UNKNOWN")
    assert evaluate_cisco(raw + b"\n", asset).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ios_xe", "17.9.4", model="C9300")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ios_xe", "17.9.4a", edition="special",
                                             model="C9300")).state == "UNKNOWN"


def test_unexpected_tree_depth_is_unknown():
    payload = json.loads(document(version="17.9.4"))
    extra = {"category": "service_pack", "name": "17.9.4",
             "product": {"name": "17.9.4", "product_id": "CSAFPID-1"}}
    for _ in range(8):
        extra = {"category": "other", "name": "nested", "branches": [extra]}
    payload["product_tree"]["branches"] = [extra]
    assert evaluate_cisco(json.dumps(payload).encode(),
                          AssetSoftware("ios_xe", "17.9.4")).state == "UNKNOWN"


@pytest.mark.parametrize(("version", "expected"), [
    ("9.17(1)", "9.17.1"),
    ("9.20(3)4", "9.20.3.4"),
    ("9.20(3)13", "9.20.3.13"),
    ("9.20.3.4", "9.20.3.4"),
    ("9.20(3)", "9.20.3"),
    ("9.20(3)4-hotfix", None),
    ("9.20(3)(4)", None),
    ("9.20(3.4)", None),
    ("9.20", None),
    ("9.20(3)4 (Build 1)", None),
])
def test_asa_release_notation_keeps_exact_components(version, expected):
    assert canonical_firewall_release("asa", version) == expected
    assert canonical_firewall_release("ftd", "9.20(3)4") is None


def test_asa_cli_version_matches_exact_reviewed_release_only(monkeypatch):
    raw = FIREWALL_FIXTURE.read_bytes()
    monkeypatch.setattr(cisco_matching, "REVIEWED_FIREWALL_REVISIONS",
                        {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
    result = evaluate_cisco(raw, AssetSoftware("asa", "9.20(3)4", model="FPR-1010"))
    assert (result.state, result.exposure) == ("AFFECTED", "UNKNOWN")
    assert result.evidence_pointers == (
        "/product_tree/relationships/0", "/vulnerabilities/0/product_status/known_affected/0",
    )
    for version in ("9.20(3)", "9.20(3)5", "9.20(3)4-hotfix"):
        assert evaluate_cisco(raw, AssetSoftware("asa", version, model="FPR-1010")).state == "UNKNOWN"
    assert evaluate_cisco(raw + b"\n", AssetSoftware("asa", "9.20(3)4", model="FPR-1010")).state == "UNKNOWN"


@pytest.mark.parametrize("location", ["branch", "full_product_names", "relationships"])
def test_ios_xe_duplicate_product_id_in_other_scope_is_unknown(location):
    payload = json.loads(document())
    tree = payload["product_tree"]
    duplicate = {"name": "Unrelated software", "product_id": "CSAFPID-1"}
    if location == "branch":
        tree["branches"].append({"category": "product_name", "name": duplicate["name"], "product": duplicate})
    elif location == "full_product_names":
        tree[location] = [duplicate]
    else:
        tree[location] = [{"category": "installed_on", "full_product_name": duplicate}]
    result = evaluate_cisco(json.dumps(payload).encode(), AssetSoftware("ios_xe", "17.9.4a"))
    assert result.state == "UNKNOWN"


def test_ios_xe_evidence_identifies_exact_leaf():
    raw = document()
    result = evaluate_cisco(raw, AssetSoftware("ios_xe", "17.9.4a"))
    assert result.state == "AFFECTED"
    assert result.evidence_pointers[0] == "/product_tree/branches/0/branches/0/branches/0/branches/0/product"


def test_firewall_demo_inputs_stay_fixed_when_review_registry_expands():
    assert len(FIREWALL_DEMO_PATHS) == len(FIREWALL_DEMO_REVISIONS) == 2
    assert FIREWALL_DEMO_REVISIONS < REVIEWED_FIREWALL_REVISIONS
    assert FIREWALL_DEMO_PATHS == (
        "2026/cisco-sa-asa-ftd-logging-dos-zxxnesfn.json",
        "2026/cisco-sa-asaftd-tcpdns-dos-p6dunjr5.json",
    )
    assert all(advisory_id.casefold() != "cisco-sa-asaftd-vpn-dos-dzv4mqff"
               for advisory_id, _ in REVIEWED_FIREWALL_REVISIONS)


@pytest.mark.parametrize(("model", "series", "release"), [
    ("FPR-1010", "Cisco Firepower 1000 Series", "7.0.0.1"),
    ("FPR-2110", "Cisco Firepower 2100 Series", "7.0.0.1"),
    ("FPR-3110", "Cisco Secure Firewall 3100 Series", "7.2.0.1"),
    ("FPR-4215", "Cisco Secure Firewall 4200 Series", "7.4.1.1"),
    ("FPR-4115", "Cisco Firepower 4100 Series", "7.4.2.1"),
    ("CSF-1230", "Cisco Secure Firewall 1200 Series", "7.6.1.1"),
    ("FTDv", "Cisco Secure Firewall Threat Defense Virtual", "7.4.2.1"),
])
def test_exact_ftd_hotfix_and_model_series(monkeypatch, model, series, release):
    # Synthetic relationship with the observed release/series shape.
    payload = json.loads(FIREWALL_FIXTURE.read_bytes())
    branches = payload["product_tree"]["branches"][0]["branches"]
    ftd = branches[1]["branches"][0]
    ftd["name"] = ".".join(release.split(".")[:2])
    ftd["branches"][0]["name"] = release
    ftd["branches"][0]["product"]["name"] = release
    branches[3]["name"] = series
    branches[3]["product"]["name"] = series
    if series == branches[2]["name"]:
        # Keep distinct software/hardware IDs; duplicate series nodes are not needed.
        branches[2]["name"] = "Synthetic unrelated hardware"
        branches[2]["product"]["name"] = branches[2]["name"]
    raw = json.dumps(payload).encode()
    monkeypatch.setattr(cisco_matching, "REVIEWED_FIREWALL_REVISIONS",
                        {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
    result = evaluate_cisco(raw, AssetSoftware("ftd", release, model=model))
    assert (result.state, result.exposure) == ("AFFECTED", "UNKNOWN")
    assert result.evidence_pointers[-1] == "/vulnerabilities/0/product_status/known_affected/1"
    for version in (release.rsplit(".", 1)[0], release + ".1", release + " (build 1)"):
        assert evaluate_cisco(raw, AssetSoftware("ftd", version, model=model)).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ftd", release, model="FPR-9999")).state == "UNKNOWN"
    assert evaluate_cisco(raw + b"\n", AssetSoftware("ftd", release, model=model)).state == "UNKNOWN"


@pytest.mark.parametrize(("product", "model", "series"), [
    ("asa", "FPR-4110", "Cisco Firepower 4100 Series"),
    ("ftd", "FPR-4112", "Cisco Firepower 4100 Series"),
    ("asa", "FPR-4115", "Cisco Firepower 4100 Series"),
    ("ftd", "FPR-4120", "Cisco Firepower 4100 Series"),
    ("asa", "FPR-4125", "Cisco Firepower 4100 Series"),
    ("ftd", "FPR-4140", "Cisco Firepower 4100 Series"),
    ("asa", "FPR-4145", "Cisco Firepower 4100 Series"),
    ("ftd", "FPR-4150", "Cisco Firepower 4100 Series"),
    ("asa", "CSF-1210CE", "Cisco Secure Firewall 1200 Series"),
    ("ftd", "CSF1210CP", "Cisco Secure Firewall 1200 Series"),
    ("asa", "CSF-1220CX", "Cisco Secure Firewall 1200 Series"),
    ("ftd", "CSF1230", "Cisco Secure Firewall 1200 Series"),
    ("asa", "CSF-1240", "Cisco Secure Firewall 1200 Series"),
    ("ftd", "CSF1250", "Cisco Secure Firewall 1200 Series"),
    ("asa", "ASAv", "Cisco Adaptive Security Virtual Appliance (ASAv)"),
    ("ftd", "FTDv", "Cisco Secure Firewall Threat Defense Virtual"),
    ("ftd", "vFTD", "Cisco Secure Firewall Threat Defense Virtual"),
    ("asa", "FTDv", None),
    ("ftd", "ASAv", None),
    ("asa", "FPR-4199", None),
    ("ftd", "CSF-1200", None),
    ("ios", "FPR-4110", None),
])
def test_reviewed_firewall_model_registry(product, model, series):
    assert firewall_hardware(product, model) == series


@pytest.mark.parametrize("pid, supported", [
    ("FPR1010-ASA-K9", True),
    ("fpr1010-ngfw-k9", True),
    ("FPR1120-NGFW-K9", True),
    ("FPR1140-NGFW-K9", True),
    ("FPR1150-NGFW-K9", True),
    ("FPR1010E-ASA-K9", False),
    ("FPR1K-RM-SSD200", False),
    ("FPR1199-NGFW-K9", False),
    ("FPR1010-NGFW-K9-extra", False),
    ("FPR1010-ASA-K9=", False),
])
def test_firepower_chassis_pid_used_by_matcher_and_csv_warnings(monkeypatch, pid, supported):
    raw = FIREWALL_FIXTURE.read_bytes()
    monkeypatch.setattr(cisco_matching, "REVIEWED_FIREWALL_REVISIONS",
                        {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
    asset = AssetInput(UUID(int=1), "example.test", "cisco", "asa", "9.20(3)4", model=pid)
    assert assessment_warnings([(2, asset)]) == (
        () if supported else (CSVProblem(2, "UNSUPPORTED_CISCO_FIREWALL_MODEL"),)
    )
    result = evaluate_cisco(raw, AssetSoftware("asa", asset.version, model=asset.model))
    assert (result.state, result.exposure) == ("AFFECTED" if supported else "UNKNOWN", "UNKNOWN")
    # The hardware identity must not choose the running software or version.
    assert evaluate_cisco(raw, AssetSoftware("ftd", asset.version, model=pid)).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("asa", "9.20(3)5", model=pid)).state == "UNKNOWN"
    assert asset.model == pid


def test_asav_requires_virtual_relationship(monkeypatch):
    payload = json.loads(FIREWALL_FIXTURE.read_bytes())
    branches = payload["product_tree"]["branches"][0]["branches"]
    branches[2]["name"] = "Cisco Adaptive Security Virtual Appliance (ASAv)"
    branches[2]["product"]["name"] = branches[2]["name"]
    raw = json.dumps(payload).encode()
    monkeypatch.setattr(cisco_matching, "REVIEWED_FIREWALL_REVISIONS",
                        {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
    result = evaluate_cisco(raw, AssetSoftware("asa", "9.20(3)4", model="ASAv"))
    assert (result.state, result.exposure) == ("AFFECTED", "UNKNOWN")
    assert result.evidence_pointers == (
        "/product_tree/relationships/0", "/vulnerabilities/0/product_status/known_affected/0",
    )
    for model in ("FTDv", "FPR-1010", "FPR-4110", None):
        assert evaluate_cisco(raw, AssetSoftware("asa", "9.20(3)4", model=model)).state == "UNKNOWN"


@pytest.mark.parametrize("advisory_id", [
    "cisco-sa-ios-lpwa-access-cXsD7PRA",
    "cisco-sa-ios-lua-rce-7VeJX4f",
    "cisco-sa-ios-invalid-url-dos-Nvxszf6u",
    "CISCO-SA-IOS-LUA-RCE-7VEJX4F",
    "cisco-sa-asr903-rsp3-arp-dos-WmfzdvJZ",
    "cisco-sa-9800cl-openscep-SB4xtxzP",
    "cisco-sa-xe-secureboot-bypass-B6uYxYSZ",
    "cisco-sa-cat9k-acl-L4K7VXgD",
])
def test_known_restricted_ios_source_cannot_match_without_reviewed_scope(advisory_id):
    payload = json.loads(document())
    payload["document"]["tracking"]["id"] = advisory_id
    raw = json.dumps(payload).encode()
    for model in (None, "ASR1001-X", "C9300"):
        result = evaluate_cisco(raw, AssetSoftware("ios_xe", "17.9.4a", model=model))
        assert result.state == "UNKNOWN"


def test_model_scoped_ios_xe_requires_matching_model_release_revision_and_scope_note(monkeypatch):
    payload = json.loads(document(version="17.9.1"))
    payload["document"]["notes"] = [
        {"title": "Summary", "text": "Synthetic product scope"},
        {"title": "Vulnerable Products", "text": "Synthetic Catalyst 9300 Series applicability."},
    ]
    raw = json.dumps(payload).encode()
    review = ("cisco-sa-synthetic", hashlib.sha256(raw).hexdigest())
    monkeypatch.setattr(cisco_matching, "REVIEWED_IOS_MODEL_SCOPES", {
        review: frozenset({("ios_xe", "C9300-48P", "17.9.1")}),
    })
    asset = AssetSoftware("ios_xe", "17.9.1", model="C9300-48P")
    result = evaluate_cisco(raw, asset)
    assert (result.state, result.exposure) == ("AFFECTED", "UNKNOWN")
    assert "/document/notes/1/text" in result.evidence_pointers
    equivalent = AssetSoftware("Cisco IOS XE", "17.09.01", model="c9300-48p")
    assert evaluate_cisco(raw, equivalent) == result
    assert evaluate_cisco(raw, AssetSoftware("Cisco IOS", "17.09.01", model="C9300-48P")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("IOS XE", "17.09.01", model="C9300L-48P-4G")).state == "UNKNOWN"
    assert evaluate_cisco(raw + b" ", asset).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ios_xe", "17.9.1")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ios_xe", "17.9.1", model="C9300L-48P-4G")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ios_xe", "17.9.1a", model="C9300-48P")).state == "UNKNOWN"


def test_cisco_ios_family_scope_requires_closed_supported_status_tree():
    from fortiwatch.cisco_product_scope import derive_cisco_scope

    original = json.loads(document())
    original["document"]["csaf_version"] = "2.0"
    raw = json.dumps(original).encode()
    assert derive_cisco_scope("cisco-sa-synthetic", raw) == ["ios_xe"]
    assert derive_cisco_scope("different-id", raw) is None
    changed_status = json.loads(raw)
    changed_status["vulnerabilities"][0]["product_status"]["known_affected"] = ["unresolved"]
    assert derive_cisco_scope("cisco-sa-synthetic", json.dumps(changed_status).encode()) is None
    for key in ("relationships", "full_product_names"):
        changed = json.loads(raw)
        changed["product_tree"][key] = [{"product_id": "extra"}]
        assert derive_cisco_scope("cisco-sa-synthetic", json.dumps(changed).encode()) is None
    changed = json.loads(raw)
    changed["document"]["notes"] = [{"text": "Also applies to Meraki appliances"}]
    assert derive_cisco_scope("cisco-sa-synthetic", json.dumps(changed).encode()) is None
    changed = json.loads(raw)
    tree = changed["product_tree"]
    tree["branches"].append(tree["branches"][0])
    assert derive_cisco_scope("cisco-sa-synthetic", json.dumps(changed).encode()) is None


def test_firewall_routing_only_indexes_exact_reviewed_and_closed_relationships(monkeypatch):
    from fortiwatch import cisco_product_scope

    path = Path(__file__).parent / "fixtures/cisco/synthetic-cisco-firewall.json"
    raw = path.read_bytes()
    id = "cisco-sa-synthetic-firewall"
    assert cisco_product_scope.derive_cisco_scope(id, raw) is None
    reviewed = {(id, hashlib.sha256(raw).hexdigest())}
    monkeypatch.setattr(cisco_product_scope, "REVIEWED_FIREWALL_REVISIONS", reviewed)
    assert cisco_product_scope.derive_cisco_scope(id, raw) == ["asa", "ftd"]
    assert cisco_product_scope.derive_cisco_scope(id, raw + b" ") is None
    d = json.loads(raw)
    d["vulnerabilities"][0]["product_status"]["known_affected"].append("unresolved")
    changed = json.dumps(d).encode()
    reviewed.add((id, hashlib.sha256(changed).hexdigest()))
    assert cisco_product_scope.derive_cisco_scope(id, changed) is None


def test_pinned_mixed_firewall_ios_routing_requires_all_status_ids_and_families(monkeypatch):
    from fortiwatch import cisco_product_scope

    d = json.loads(FIREWALL_FIXTURE.read_bytes())
    branches = d["product_tree"]["branches"][0]["branches"]
    for family, branch, version, pid in (
        ("IOS", "15.2M", "15.2(4)M", "synthetic-ios"),
        ("Cisco IOS XE Software", "17.9", "17.9.1", "synthetic-ios-xe"),
    ):
        branches.append({"category": "product_family", "name": family, "branches": [{
            "category": "product_version", "name": branch, "branches": [{
                "category": "service_pack", "name": version,
                "product": {"name": version, "product_id": pid},
            }],
        }]})
    status = d["vulnerabilities"][0]["product_status"]["known_affected"]
    status.extend(("synthetic-ios", "synthetic-ios-xe"))
    firewall = set()
    mixed = set()
    monkeypatch.setattr(cisco_product_scope, "REVIEWED_FIREWALL_REVISIONS", firewall)
    monkeypatch.setattr(cisco_product_scope, "_MIXED_FIREWALL_IOS", mixed)

    def pin(payload):
        raw = json.dumps(payload).encode()
        key = (FIREWALL_ID, hashlib.sha256(raw).hexdigest())
        firewall.add(key)
        mixed.add(key)
        return raw

    raw = json.dumps(d).encode()
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, raw) is None
    raw = pin(d)
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, raw) == ["asa", "ftd", "ios", "ios_xe"]
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, raw + b" ") is None
    status.append("unresolved")
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, pin(d)) is None
    status.pop()
    d["document"]["notes"] = [{"text": "Also applies to Meraki appliances"}]
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, pin(d)) is None
    d["document"].pop("notes")
    leaf = branches[-1]["branches"][0]["branches"][0]["product"]
    leaf["product_id"] = "ftd-on-2100"
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, pin(d)) is None
    leaf["product_id"] = "synthetic-ios-xe"
    branches[-1]["name"] = "Cisco IOS XR Software"
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, pin(d)) is None


def test_reviewed_ftd_negative_meraki_note_is_not_a_positive_family(monkeypatch):
    from fortiwatch import cisco_product_scope

    d = json.loads(FIREWALL_FIXTURE.read_bytes())
    d["document"]["notes"] = [
        {"title": "Summary", "text": "Synthetic source"},
        {"title": "Vulnerable Products", "text": "Only FTD software"},
        {
            "category": "general",
            "title": "Products Confirmed Not Vulnerable",
            "text": "Cisco confirmed this does not affect the following products: Cisco Meraki products.",
        },
    ]
    reviewed_routing = set()
    reviewed_firewall = set()
    monkeypatch.setattr(cisco_product_scope, "_FTD_NEGATIVE_MERAKI", reviewed_routing)
    monkeypatch.setattr(cisco_product_scope, "REVIEWED_FIREWALL_REVISIONS", reviewed_firewall)

    def pin(payload):
        raw = json.dumps(payload).encode()
        key = (FIREWALL_ID, hashlib.sha256(raw).hexdigest())
        reviewed_routing.add(key)
        reviewed_firewall.add(key)
        return raw

    # A mixed tree must fail even with an explicit negative note and a pin.
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, pin(d)) is None
    d["product_tree"]["relationships"] = d["product_tree"]["relationships"][1:]
    branches = d["product_tree"]["branches"][0]["branches"]
    d["product_tree"]["branches"][0]["branches"] = branches[1:]
    status = d["vulnerabilities"][0]["product_status"]
    status["known_affected"] = ["ftd-on-2100"]
    d["vulnerabilities"][0]["scores"][0]["products"] = ["ftd-on-2100"]
    raw = pin(d)
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, raw) == ["ftd"]
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, raw + b" ") is None

    # Moving Meraki to a different decoded note cannot be routed even if pinned.
    d["document"]["notes"][1]["text"] = "Also applies to Meraki appliances"
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, pin(d)) is None
    d["document"]["notes"][1]["text"] = "Only FTD software"
    d["document"]["notes"][2]["text"] = "Meraki also affected"
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, pin(d)) is None
    d["document"]["notes"][2]["text"] = "This does not affect the following products: Meraki."
    status["known_affected"].append("ambiguous-product")
    assert cisco_product_scope.derive_cisco_scope(FIREWALL_ID, pin(d)) is None


def test_meraki_mx_routing_keeps_reviewed_z_and_rejects_changed_or_mixed_sources(monkeypatch):
    from dataclasses import replace

    from fortiwatch import cisco_product_scope
    from fortiwatch.meraki_matching import REVIEWED_MX_REVISIONS, REVIEWED_MX_TREE

    source = json.loads(document())
    source["document"]["csaf_version"] = "2.0"
    source["product_tree"] = REVIEWED_MX_TREE
    source["vulnerabilities"][0]["product_status"] = {"known_affected": ["CSAFPID-204724"]}
    raw = json.dumps(source).encode()
    id = "cisco-sa-synthetic"
    key = (id, hashlib.sha256(raw).hexdigest())
    rule = next(iter(REVIEWED_MX_REVISIONS.values()))
    review = {key: rule}
    monkeypatch.setattr(cisco_product_scope, "REVIEWED_MX_REVISIONS", review)
    assert cisco_product_scope.derive_cisco_scope(id, raw) == ["meraki_mx", "meraki_z"]
    assert cisco_product_scope.derive_cisco_scope(id, raw + b" ") is None
    review[key] = replace(rule, reviewed_models=frozenset({"MX67"}))
    assert cisco_product_scope.derive_cisco_scope(id, raw) == ["meraki_mx"]
    source["vulnerabilities"][0]["product_status"]["known_affected"].append("different-scope")
    changed = json.dumps(source).encode()
    review[(id, hashlib.sha256(changed).hexdigest())] = rule
    assert cisco_product_scope.derive_cisco_scope(id, changed) is None


def test_reviewed_ios_xe_accepts_first_fixed_and_later_within_one_train(monkeypatch):
    document = json.loads(FIREWALL_FIXTURE.read_bytes())
    branches = document["product_tree"]["branches"][0]["branches"]
    branches.append({"name": cisco_matching.IOS_XE_FAMILY, "category": "product_family", "branches": [{
        "name": "17.9", "category": "product_version", "branches": [
            {"name": name, "category": "service_pack", "product": {"name": name, "product_id": pid}}
            for pid, name in (("x2", "17.9.2"), ("x4", "17.9.4"), ("x6", "17.9.6"))
        ],
    }]})
    entry = document["vulnerabilities"][0]
    entry["product_status"] = {"known_affected": ["x2"], "first_fixed": ["x4"]}

    def evaluate(version):
        raw = json.dumps(document).encode()
        monkeypatch.setattr(cisco_matching, "REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS",
                            {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
        return evaluate_cisco(raw, AssetSoftware("ios_xe", version, model="C9200L"))

    assert evaluate("17.9.2").state == "AFFECTED"
    for version in ("17.9.4", "17.9.5", "17.9.6", "17.9.12"):
        result = evaluate(version)
        assert (result.state, result.fixed_version, result.exposure) == ("NOT_AFFECTED", "17.9.4", "UNKNOWN")
    for version in ("17.9.3", "17.10.1", "17.9.5a", "unknown"):
        assert evaluate(version).state == "UNKNOWN"
    entry["product_status"]["known_affected"].append("x6")
    assert evaluate("17.9.6").state == "AFFECTED"
    assert evaluate("17.9.12").state == "UNKNOWN"
    entry["product_status"]["known_affected"].pop()
    document["vulnerabilities"].append({"product_status": {"known_affected": ["x2"]}})
    assert evaluate("17.9.12").state == "UNKNOWN"


def test_reviewed_cisco_firewall_fix_never_crosses_model_or_family(monkeypatch):
    document = json.loads(FIREWALL_FIXTURE.read_bytes())
    branches = document["product_tree"]["branches"][0]["branches"]
    relations = document["product_tree"]["relationships"]
    statuses = document["vulnerabilities"][0]["product_status"]
    statuses["fixed"] = ["asa-fixed-on-1000", "ftd-fixed-on-2100"]
    for index, variant, name, model, old, newer, other in (
        (0, "asa", "9.20.3.5", "FPR-1010", "9.20.3.4", "9.20.3.8", "FPR-2110"),
        (1, "ftd", "7.4.3", "FPR-2110", "7.4.2", "7.4.7", "FPR-1010"),
    ):
        hardware_id = "1000" if index == 0 else "2100"
        branches[index]["branches"][0]["branches"].append(
            {
                "category": "service_pack",
                "name": name,
                "product": {"name": name, "product_id": variant + "-fixed"},
            }
        )
        relations.append({
            "category": "installed_on",
            "full_product_name": {"name": "Synthetic fixed release",
                                  "product_id": f"{variant}-fixed-on-{hardware_id}"},
            "product_reference": variant+"-fixed",
            "relates_to_product_reference": "hardware-"+hardware_id,
        })
        raw = json.dumps(document).encode()
        monkeypatch.setattr(cisco_matching, "REVIEWED_FIREWALL_REVISIONS",
                            {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
        assert evaluate_cisco(raw, AssetSoftware(variant, old, model=model)).state == "AFFECTED"
        result = evaluate_cisco(raw, AssetSoftware(variant, newer, model=model))
        assert (result.state,result.fixed_version) == ("NOT_AFFECTED", name)
        assert evaluate_cisco(raw, AssetSoftware(variant, newer, model=other)).state == "UNKNOWN"


def test_reviewed_classic_ios_fix_is_ordered_only_within_same_train(monkeypatch):
    document = json.loads(FIREWALL_FIXTURE.read_bytes())
    branches = document["product_tree"]["branches"][0]["branches"]
    branches.append({"name": cisco_matching.IOS_FAMILY, "category": "product_family", "branches": [{
        "name": "15.2E", "category": "product_version", "branches": [
            {"name": name, "category": "service_pack", "product": {"name": name, "product_id": pid}}
            for pid, name in (("x2", "15.2(7)E2"), ("x4", "15.2(7)E4"))
        ],
    }]})
    document["vulnerabilities"][0]["product_status"] = {"known_affected": ["x2"], "fixed": ["x4"]}
    raw = json.dumps(document).encode()
    monkeypatch.setattr(cisco_matching, "REVIEWED_IOS_REVISIONS",
                        {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
    result = evaluate_cisco(raw, AssetSoftware("ios", "15.2(7)E9"))
    assert (result.state, result.fixed_version) == ("NOT_AFFECTED", "15.2(7)E4")
    assert evaluate_cisco(raw, AssetSoftware("ios", "15.2(7)E2")).state == "AFFECTED"
    assert evaluate_cisco(raw, AssetSoftware("ios", "15.2(7)S9")).state == "UNKNOWN"


def test_recent_asaftd_vpn_rce_requires_exact_affected_pair(monkeypatch):
    raw = FIREWALL_FIXTURE.read_bytes()
    monkeypatch.setattr(cisco_matching, "_CISCO_ASAFTD_VPN_RCE_REVISION",
                        (FIREWALL_ID, hashlib.sha256(raw).hexdigest()))
    affected = evaluate_cisco(raw, AssetSoftware("asa", "9.20(3)4", model="FPR1010"))
    assert (affected.state, affected.exposure) == ("AFFECTED", "UNKNOWN")
    assert len(affected.evidence_pointers) == 2

    for source, version, model in (
        (raw + b"\n", "9.20(3)4", "FPR1010"),
        (raw, "9.20(3)4", "ASA5585-X"),
        (raw, "9.20(3)4", None),
        (raw, "9.20(3)5", "FPR1010"),
        (raw, "UNKNOWN", "FPR1010"),
    ):
        result = evaluate_cisco(source, AssetSoftware("asa", version, model=model))
        assert (result.state, result.exposure) == ("UNKNOWN", "UNKNOWN")

def test_linked_cisco_branch_floor_clears_supported_asa_without_exact_fixed_status(monkeypatch):
    from dataclasses import replace
    from datetime import UTC, datetime

    from fortiwatch.cisco_branch_fixes import BranchFix

    document = json.loads(FIREWALL_FIXTURE.read_bytes())
    raw = json.dumps(document).encode()
    metadata = cisco_finding_metadata(raw, FIREWALL_ID)
    reference_id = "cisco-sa-synthetic-linked-fixes"
    published = datetime(2026, 12, 1, tzinfo=UTC)
    source = replace(metadata, first_fixed_reference=reference_id, release_at=published)
    reference = replace(metadata, advisory=reference_id, release_at=published, branch_fixes={
        ("asa", "9.20"): BranchFix("9.20.3.6", frozenset({"9.20.3.135"})),
    })
    monkeypatch.setattr(cisco_matching, "REVIEWED_FIREWALL_REVISIONS",
                        {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
    monkeypatch.setattr(cisco_matching, "cisco_finding_metadata", lambda *_: source)
    for installed in ("9.20(3)6", "9.20.3.7"):
        result = evaluate_cisco(raw, AssetSoftware("asa", installed, model="FPR1140"), reference=reference)
        assert (result.state, result.fixed_version) == ("NOT_AFFECTED", "9.20.3.6")
    assert evaluate_cisco(
        raw, AssetSoftware("asa", "9.20.3.4", model="FPR1140"), reference=reference,
    ).state == "AFFECTED"
    for installed, model, proof in (
        ("9.20.3.5", "FPR1140", reference), ("9.20.3.135", "FPR1140", reference),
        ("9.20.3.7", "FPR-4110", reference), ("9.22.1.1", "FPR1140", reference),
        ("9.20.3.7", "FPR1140", replace(reference, advisory="cisco-sa-incorrect-link")),
        ("9.20.3.7", "FPR1140", None),
    ):
        result = evaluate_cisco(raw, AssetSoftware("asa", installed, model=model), reference=proof)
        assert result.state == "UNKNOWN"


def test_reviewed_cisco_asa_positive_only_does_not_infer_fixed_or_extend_to_ftd(monkeypatch):
    raw = FIREWALL_FIXTURE.read_bytes()
    monkeypatch.setattr(cisco_matching, "REVIEWED_ASA_POSITIVES",
                        {(FIREWALL_ID, hashlib.sha256(raw).hexdigest())})
    asa = AssetSoftware("asa", "9.20.3.4", model="FPR-1010")
    result = evaluate_cisco(raw, asa)
    assert (result.state, result.exposure, result.fixed_version) == ("AFFECTED", "UNKNOWN", None)
    assert evaluate_cisco(raw + b" ", asa).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("asa", "9.20.3.99", model="FPR-1010")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("asa", "9.20.3.4", model="FPR-2110")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ftd", "7.4.2", model="FPR-2110")).state == "UNKNOWN"


def test_controller_and_switch_notes_limit_generic_xe(monkeypatch):
    from fortiwatch.cisco_ios import CATALYST_PORT_ADVISORY, WLC_DOS_ADVISORY

    for advisory, release, model in (
        (WLC_DOS_ADVISORY, "17.15.1", "CW9800H"),
        (CATALYST_PORT_ADVISORY, "17.9.1", "C9300-48P"),
    ):
        payload = json.loads(document(version=release))
        payload["document"]["tracking"]["id"] = advisory
        payload["document"]["notes"] = [{}, {"title": "Vulnerable Products", "text": model}]
        family = payload["product_tree"]["branches"][0]["branches"][0]
        family["branches"][0]["name"] = release.rsplit(".", 1)[0]
        raw = json.dumps(payload).encode()
        scopes = cisco_matching.REVIEWED_IOS_MODEL_SCOPES
        approved = next(scope for (name, _), scope in scopes.items() if name == advisory)
        monkeypatch.setitem(scopes, (advisory, hashlib.sha256(raw).hexdigest()), approved)
        result = evaluate_cisco(raw, AssetSoftware("ios_xe", release, model=model))
        assert "/document/notes/1/text" in result.evidence_pointers
        if advisory == WLC_DOS_ADVISORY:
            assert result.state == "AFFECTED"
            assert evaluate_cisco(raw, AssetSoftware("ios_xe", release, model="CW9800M")).state == "AFFECTED"
            assert evaluate_cisco(raw, AssetSoftware("ios_xe", release, model="C9300-48P")).state == "UNKNOWN"
        else:
            assert result.state == "UNKNOWN" and "TrustSec" in result.reason
        for other in (None, "C9120AXI", "ASR1001-X", "Catalyst Center", "DNAC"):
            assert evaluate_cisco(raw, AssetSoftware("ios_xe", release, model=other)).state == "UNKNOWN"
        assert evaluate_cisco(raw, AssetSoftware("aireos", release, model=model)).state == "UNKNOWN"
        assert evaluate_cisco(raw + b" ", AssetSoftware("ios_xe", release, model=model)).state == "UNKNOWN"


@pytest.mark.parametrize("pack", ["APSP", "AP Service Pack", "Access Point Service Pack"])
def test_controller_release_cannot_prove_ap_fix_without_pack(monkeypatch, pack):
    payload = json.loads(document(status={"first_fixed": ["CSAFPID-1"]}, version="17.9.4"))
    payload["document"]["notes"] = [{"title": "Fixed Software", "text": f"AP fix requires {pack} 1"}]
    raw = json.dumps(payload).encode()
    monkeypatch.setattr(cisco_matching, "REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS",
                        {("cisco-sa-synthetic", hashlib.sha256(raw).hexdigest())})
    for model in ("CW9800H", "C9120AXI", None):
        result = evaluate_cisco(raw, AssetSoftware("ios_xe", "17.9.4", model=model))
        assert (result.state, result.fixed_version) == ("UNKNOWN", None)
        assert result.evidence_pointers == ("/document/notes/0/text",)
