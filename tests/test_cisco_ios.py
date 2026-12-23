"""Traditional IOS identity and reviewed exact status matching."""

import hashlib
import json

import pytest

from fortiwatch import cisco_matching
from fortiwatch.cisco_ios import (
    RESTRICTED_IOS_ADVISORY_IDS,
    REVIEWED_IOS_REVISIONS,
    REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS,
    ios_release,
)
from fortiwatch.cisco_matching import evaluate_cisco
from fortiwatch.matching import AssetSoftware


@pytest.mark.parametrize(("version", "train"), [
    ("12.2(33)CY", "12.2CY"),
    ("12.2(33)CY1", "12.2CY"),
    ("15.2(5)E2c", "15.2E"),
    ("15.2(7a)E0b", "15.2E"),
    ("12.4(25d)JAX", "12.4JAX"),
    ("15.3(3)S10", "15.3S"),
])
def test_ios_preserves_exact_release_and_train(version, train):
    assert ios_release(version) == (train, version)


@pytest.mark.parametrize("version", [
    "17.9.4a", "9.20(3)4", "15.2(5)e2c", "15.2(5)", "15.2(5)E*", "15.2(5)E2c (build 1)",
])
def test_unknown_ios_grammar(version):
    assert ios_release(version) is None


def payload():
    return {
        "document": {"tracking": {"id": "cisco-sa-synthetic-ios", "status": "final"}},
        "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
            "branches": [{"category": "product_family", "name": "IOS",
                "branches": [{"category": "product_version", "name": "15.2E",
                    "branches": [{"category": "service_pack", "name": "15.2(5)E2c",
                        "product": {"name": "15.2(5)E2c", "product_id": "ios-release"}}]}]}]}]},
        "vulnerabilities": [{"product_status": {"known_affected": ["ios-release"]}}],
    }


def reviewed(document, monkeypatch):
    raw = json.dumps(document).encode()
    monkeypatch.setattr(cisco_matching, "REVIEWED_IOS_REVISIONS",
                        {("cisco-sa-synthetic-ios", hashlib.sha256(raw).hexdigest())})
    return raw


def test_ios_matches_only_reviewed_exact_identity(monkeypatch):
    document = payload()
    raw = reviewed(document, monkeypatch)
    asset = AssetSoftware("ios", "15.2(5)E2c", model="WS-C2960X")
    result = evaluate_cisco(raw, asset)
    assert (result.state, result.exposure) == ("AFFECTED", "UNKNOWN")
    assert result.evidence_pointers == (
        "/product_tree/branches/0/branches/0/branches/0/branches/0/product",
        "/vulnerabilities/0/product_status/known_affected/0",
    )
    for version in ("15.2(5)E2", "15.2(5)E2d", "15.2(5)S2c", "15.2(5)E02c", "17.9.4"):
        assert evaluate_cisco(raw, AssetSoftware("ios", version, model="WS-C2960X")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ios_xe", "15.2(5)E2c")).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ios", asset.version, edition="special")).state == "UNKNOWN"
    assert evaluate_cisco(raw + b"\n", asset).state == "UNKNOWN"
    assert evaluate_cisco(raw + b"\n", AssetSoftware("ios", asset.version)).state == "UNKNOWN"


@pytest.mark.parametrize("change", ["train", "family", "duplicate", "contradiction", "no_status"])
def test_review_does_not_override_invalid_or_conflicting_product_evidence(change, monkeypatch):
    document = payload()
    tree = document["product_tree"]
    family = tree["branches"][0]["branches"][0]
    if change == "train":
        family["branches"][0]["name"] = "15.2S"
    elif change == "family":
        family["name"] = "Cisco IOS XE Software"
    elif change == "duplicate":
        tree["full_product_names"] = [{"name": "Other", "product_id": "ios-release"}]
    elif change == "contradiction":
        document["vulnerabilities"][0]["product_status"]["fixed"] = ["ios-release"]
    else:
        document["vulnerabilities"][0]["product_status"] = {}
    raw = reviewed(document, monkeypatch)
    assert evaluate_cisco(raw, AssetSoftware("ios", "15.2(5)E2c")).state == "UNKNOWN"


def test_hardware_restricted_ios_revision_requires_exact_model_and_release(monkeypatch):
    document = payload()
    document["document"]["notes"] = [
        {},
        {"title": "Vulnerable Products", "text": "Synthetic explicitly restricted industrial switch scope."},
    ]
    raw = json.dumps(document).encode()
    monkeypatch.setattr(cisco_matching, "REVIEWED_IOS_MODEL_SCOPES", {
        ("cisco-sa-synthetic-ios", hashlib.sha256(raw).hexdigest()):
            frozenset({("ios", "IE-4000-4GC4GP4G-E", "15.2(5)E2c")}),
    })
    asset = AssetSoftware("ios", "15.2(5)E2c", model="IE-4000-4GC4GP4G-E")
    result = evaluate_cisco(raw, asset)
    assert (result.state, result.exposure) == ("AFFECTED", "UNKNOWN")
    assert result.evidence_pointers == (
        "/product_tree/branches/0/branches/0/branches/0/branches/0/product",
        "/document/notes/1/text",
        "/vulnerabilities/0/product_status/known_affected/0",
    )
    for model in (None, "IE-4000", "WS-C2960X", "IE-2000-16TC-G-E"):
        assert evaluate_cisco(raw, AssetSoftware("ios", asset.version, model=model)).state == "UNKNOWN"
    assert evaluate_cisco(raw, AssetSoftware("ios", "15.2(5)E2", model=asset.model)).state == "UNKNOWN"
    assert evaluate_cisco(raw + b"\n", asset).state == "UNKNOWN"

    family = document["product_tree"]["branches"][0]["branches"][0]
    family["name"] = "Cisco IOS XE Software"
    family["branches"][0]["name"] = "17.1"
    leaf = family["branches"][0]["branches"][0]
    leaf["name"] = leaf["product"]["name"] = "17.1.1"
    updated = json.dumps(document).encode()
    assert evaluate_cisco(updated, AssetSoftware("ios_xe", "17.1.1")).state == "UNKNOWN"
    document["document"]["tracking"]["id"] = "CISCO-SA-SYNTHETIC-IOS"
    assert evaluate_cisco(json.dumps(document).encode(), AssetSoftware("ios_xe", "17.1.1")).state == "UNKNOWN"


def test_restricted_ios_requires_scope_note_and_exact_status(monkeypatch):
    document = payload()
    asset = AssetSoftware("ios", "15.2(5)E2c", model="IE-4000-4GC4GP4G-E")
    document["document"]["notes"] = [{}, {"title": "Vulnerable Products", "text": ""}]
    for missing_scope in (True, False):
        if not missing_scope:
            document["document"]["notes"][1]["text"] = "Synthetic scope"
            document["vulnerabilities"][0]["product_status"]["fixed"] = ["ios-release"]
        raw = json.dumps(document).encode()
        monkeypatch.setattr(cisco_matching, "REVIEWED_IOS_MODEL_SCOPES", {
            ("cisco-sa-synthetic-ios", hashlib.sha256(raw).hexdigest()):
                frozenset({("ios", asset.model, asset.version)}),
        })
        assert evaluate_cisco(raw, asset).state == "UNKNOWN"


def test_reviewed_ios_registries_preserve_product_scope():
    assert len(REVIEWED_IOS_REVISIONS) == 7
    webui = ("cisco-sa-ios-webui-HfwnRgk",
             "3827ee335457fee6f555d9a49a9fa7c51d22cd945d25d2c11bde8f0374a40c39")
    assert webui in REVIEWED_IOS_REVISIONS
    # Reconciliation separately confirmed the same revision and exact IOS XE release.
    assert webui in REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS
    ios_only = "cisco-sa-ios-dhcpv6-dos-44cMvdDK"
    assert ios_only in {advisory_id for advisory_id, _ in REVIEWED_IOS_REVISIONS}
    assert ios_only not in {advisory_id for advisory_id, _ in REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS}
    assert len(REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS) == 10
    for reviewed in (REVIEWED_IOS_REVISIONS, REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS):
        assert not {advisory_id.casefold() for advisory_id, _ in reviewed} & RESTRICTED_IOS_ADVISORY_IDS
    assert not any("ios-xe-webui-multi" in advisory_id for advisory_id, _ in REVIEWED_IOS_REVISIONS)
    assert not any("ios-http-dos" in advisory_id
                   for advisory_id, _ in REVIEWED_IOS_XE_MODEL_INDEPENDENT_REVISIONS)
