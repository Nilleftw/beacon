"""Remediation text is display evidence, never a computed upgrade route."""

from copy import deepcopy
from pathlib import Path

from fortiwatch.csaf import normalize_csaf
from fortiwatch.remediation import matched_vendor_guidance_changed, vendor_remediations

RAW = (Path(__file__).resolve().parent / "fixtures/live-csaf/fg-ir-26-247.csaf.json").read_bytes()
URL = ("https://filestore.fortinet.com/fortiguard/psirt/"
       "csaf_improper-certificate-validation-in-radius-protocol_fg-ir-26-247.json")


def test_official_vendor_text_retains_entry_and_product_ids():
    result = vendor_remediations(normalize_csaf(RAW, URL))
    items = result["items"]
    assert isinstance(items, list)
    manager = next(item for item in items if item["vulnerability_index"] == 2)
    assert manager["pointer"] == "/vulnerabilities/2/remediations/0"
    assert manager["product_ids"] == ["FortiManager"]
    assert manager["cve"] == "CVE-2026-126232"
    assert "FortiManager 7.4: Upgrade to 7.4.12 or above" in manager["details"]
    assert result["incomplete"] is False


def test_oversized_or_malformed_vendor_text_is_not_displayed():
    result = vendor_remediations({"entries": [{"remediations": [
        {"category": "vendor_fix", "details": "x" * 4_001,
         "product_ids": ["FortiManager"]},
        {"category": "vendor_fix", "details": "synthetic", "product_ids": []},
    ]}]})
    assert result == {"items": [], "incomplete": True}


def test_guidance_change_requires_shared_matched_cve_and_exact_product():
    original = normalize_csaf(RAW, URL)
    changed = deepcopy(original)
    entries = changed["entries"]
    entries[2]["remediations"][0]["details"] += " Synthetic revised guidance."
    pointers = ["/vulnerabilities/2/product_status/known_affected/0"]
    assert matched_vendor_guidance_changed(original, pointers, changed, pointers,
                                           "fortimanager", None)
    assert not matched_vendor_guidance_changed(original, pointers, changed, pointers,
                                               "fortianalyzer", None)
    assert not matched_vendor_guidance_changed(original, pointers, changed, pointers,
                                               "fortimanager", "windows")
    assert not matched_vendor_guidance_changed(original, pointers, changed,
                                               [],
                                               "fortimanager", None)
    changed["entries"][2]["cve"] = "CVE-2026-999999"
    assert not matched_vendor_guidance_changed(original, pointers, changed, pointers,
                                               "fortimanager", None)


def test_guidance_change_ignores_formatting_and_incomplete_evidence():
    original = normalize_csaf(RAW, URL)
    changed = deepcopy(original)
    changed["entries"][2]["remediations"][0]["details"] += "  \n"
    pointers = ["/vulnerabilities/2/product_status/known_affected/0"]
    assert not matched_vendor_guidance_changed(original, pointers, changed, pointers,
                                               "fortimanager", None)
    changed["entries"][2]["remediations"][0]["details"] = "x" * 4_001
    assert not matched_vendor_guidance_changed(original, pointers, changed, pointers,
                                               "fortimanager", None)


def test_action_minimum_requires_exact_branch_and_current_evidence():
    from fortiwatch.matching import AssetSoftware, evaluate_csaf
    from fortiwatch.remediation_actions import vendor_minimum

    def minimum(version: str) -> str | None:
        source = normalize_csaf(RAW, URL)
        evaluation = evaluate_csaf(RAW, URL, AssetSoftware("fortimanager", version))
        return vendor_minimum(source, "fortimanager", version, None, None,
                              list(evaluation.evidence_pointers), vendor_remediations(source))

    assert minimum("7.4.9") == "7.4.12"
    assert minimum("7.6.1") == "7.6.8"
    assert minimum("7.2.3") is None  # The vendor says upcoming.
    assert minimum("7.4.12") is None


def test_action_minimum_rejects_mixed_branch_guidance_and_unknown_pointers():
    from fortiwatch.matching import AssetSoftware, evaluate_csaf
    from fortiwatch.remediation_actions import vendor_minimum

    source = normalize_csaf(RAW, URL)
    evaluation = evaluate_csaf(RAW, URL, AssetSoftware("fortimanager", "7.4.9"))
    pointers = list(evaluation.evidence_pointers)

    def minimum(candidate, evidence):
        return vendor_minimum(candidate, "fortimanager", "7.4.9", None, None,
                              evidence, vendor_remediations(candidate))

    assert minimum(source, pointers + ["/unverified"]) is None
    modified = deepcopy(source)
    entry = modified["entries"][2]
    entry["remediations"][0]["details"] += "\nFortiManager 7.4: Upgrade to 7.4.13 or above"
    assert minimum(modified, pointers) is None
    modified = deepcopy(source)
    entry = modified["entries"][2]
    entry["rules"] = [rule for rule in entry["rules"]
                      if rule["product_id"] != "FortiManager-7.4.12"]
    assert minimum(modified, pointers) is None


def test_supplemental_advice_does_not_change_default_vendor_fix_contract():
    source = {"entries": [{"cve": None, "remediations": [
        {"category": "vendor_fix", "details": "Upgrade to the fixed version.", "product_ids": ["Product"]},
        {"category": "workaround", "details": "Disable the affected feature.", "product_ids": ["Product"]},
        {"category": "mitigation", "details": "Limit access.", "product_ids": ["Product"]},
    ]}]}
    fixes = vendor_remediations(source)
    additional = vendor_remediations(source, categories=("workaround", "mitigation"))
    assert [row["details"] for row in fixes["items"]] == ["Upgrade to the fixed version."]
    assert [row["category"] for row in additional["items"]] == ["workaround", "mitigation"]
