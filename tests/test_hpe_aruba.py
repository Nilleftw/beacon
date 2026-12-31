"""Synthetic documents retain exact CSAF product and version scope."""
import json
from copy import deepcopy

import pytest

from beacon import hpe_aruba
from beacon.matching import AssetSoftware

URL = "https://csaf.arubanetworking.hpe.com/2026/hpe_networking_-_hpesbnw09999.json"


def document():
    rules = [
        {"category": "product_version_range", "name": "vers:semver/>=10.17.0000|<=10.17.1021",
         "product": {"name": "HPE Networking AOS-CX", "product_id": ">=10.17.0000|<=10.17.1021"}},
        {"category": "product_version", "name": "AOS-CX 10.17.1030",
         "product": {"name": "HPE Networking AOS-CX", "product_id": "10.17.1030"}},
    ]
    return {"document": {"csaf_version": "2.0", "title": "Synthetic HPE bulletin",
                         "publisher": {"name": "HPE Networking", "category": "vendor",
                                       "namespace": "https://www.hpe.com/support/security-response-policy"},
                         "tracking": {"id": "HPESBNW09999", "status": "final",
                                      "initial_release_date": "2026-09-01T16:00:00Z",
                                      "current_release_date": "2026-09-01T16:00:00Z"}},
            "product_tree": {"branches": [{"name": "HPE Networking", "category": "vendor",
                 "branches": [{"name": "AOS-CX", "category": "product_name", "branches": rules}]}]},
            "vulnerabilities": [{"cve": "CVE-2026-999999", "product_status": {
                "known_affected": [">=10.17.0000|<=10.17.1021"], "fixed": ["10.17.1030"]}}]}


def verdict(raw, version, *, model=None):
    return hpe_aruba.evaluate(hpe_aruba.parse(json.dumps(raw).encode(), URL),
                              AssetSoftware("AOS-CX", version, model=model))


@pytest.mark.parametrize(("installed", "state", "fixed"), [
    ("10.17.1021", "AFFECTED", "10.17.1030"),
    ("ML.10.17.1021", "AFFECTED", "10.17.1030"),
    ("10.17.1030", "NOT_AFFECTED", None),
    ("10.17.1022", "UNKNOWN", None),
    ("10.17.1031", "UNKNOWN", None),
    ("10.18.1021", "UNKNOWN", None),
    ("10.17.1021beta", "UNKNOWN", None),
])
def test_exact_affected_fixed_and_unknown(installed, state, fixed):
    result = verdict(document(), installed)
    assert (result.state, result.fixed_version, result.exposure) == (state, fixed, "UNKNOWN")


def test_model_qualifier_and_conflicting_fix_remain_unknown():
    raw = document()
    rules = raw["product_tree"]["branches"][0]["branches"][0]["branches"]
    rules[0]["product"]["product_identification_helper"] = {"model_numbers": ["CX 10000 Switch Series"]}
    assert verdict(raw, "10.17.1021", model="CX 6300").state == "UNKNOWN"
    raw = document()
    status = raw["vulnerabilities"][0]["product_status"]
    status["known_affected"].append("10.17.1030")
    assert verdict(raw, "10.17.1021").fixed_version is None
    assert verdict(raw, "10.17.1030").state == "UNKNOWN"


def test_multi_cve_conflict_never_attributed_to_confirmed_positive():
    raw = document()
    other = deepcopy(raw["vulnerabilities"][0])
    other["cve"] = "CVE-2026-999998"
    other["product_status"]["known_not_affected"] = [">=10.17.0000|<=10.17.1021"]
    raw["vulnerabilities"].append(other)
    result = verdict(raw, "10.17.1021")
    assert result.state == "AFFECTED" and result.fixed_version is None
    assert result.evidence_pointers == ("/vulnerabilities/0/product_status/known_affected/0",)


def test_explicit_foreign_product_not_used_as_aos_cx_evidence():
    raw = document()
    raw["product_tree"]["branches"][0]["branches"].append({
        "name": "ClearPass", "category": "product_name", "branches": [{
            "name": "6.10.1", "category": "product_version",
            "product": {"name": "ClearPass", "product_id": "6.10.1_cppm"}}]})
    raw["vulnerabilities"][0]["product_status"]["known_affected"].append("6.10.1_cppm")
    assert verdict(raw, "10.17.1021").fixed_version == "10.17.1030"
    raw["vulnerabilities"][0]["product_status"]["known_affected"].append("unresolved-id")
    assert verdict(raw, "10.17.1021").state == "UNKNOWN"


def test_exact_arubaos_cx_family_alias_with_vendor_declared_ranges():
    # Structure verified in official HPESBNW05062. Product identity remains AOS-CX.
    raw = document()
    root = raw["product_tree"]["branches"][0]
    root["name"] = "HPE Aruba Networking"
    family = root["branches"][0]
    family["name"] = "ArubaOS-CX"
    affected, fixed = family["branches"]
    affected["product"]["name"] = "HPE Aruba Networking ArubaOS-CX"
    fixed["product"] = {"name": "HPE Aruba Networking ArubaOS-CX", "product_id": "AOS-CX 10.17.1030"}
    fixed["name"] = "10.17.1030"
    raw["vulnerabilities"][0]["product_status"]["fixed"] = ["AOS-CX 10.17.1030"]
    parsed = hpe_aruba.parse(json.dumps(raw).encode(), URL)
    assert parsed.products == {"aos-cx"}
    assert verdict(raw, "10.17.1021").state == "AFFECTED"
    assert verdict(raw, "10.17.1021").fixed_version == "10.17.1030"
    assert verdict(raw, "10.17.1030").state == "NOT_AFFECTED"
    assert verdict(raw, "10.17.1031").state == "UNKNOWN"
    assert hpe_aruba.evaluate(parsed, AssetSoftware("ArubaOS", "10.17.1021")).state == "UNKNOWN"
    # Actual HPESBNW05059 includes a four-component range minimum. Preserve
    # evidence but do not assume equivalence to the supported three-part build.
    affected["product"]["product_id"] = ">=10.17.0.0|<=10.17.1021"
    affected["name"] = "vers:semver/>=10.17.0.0|<=10.17.1021"
    raw["vulnerabilities"][0]["product_status"]["known_affected"] = [affected["product"]["product_id"]]
    assert verdict(raw, "10.17.1021").state == "UNKNOWN"
    family["name"] = "ArubaOS (AOS)"
    assert not hpe_aruba.parse(json.dumps(raw).encode(), URL).products


def test_index_and_source_identity_strict():
    raw = document()
    assert hpe_aruba.discover(b'<a href="hpe_networking_-_hpesbnw09999.json">document</a>'
                              b'<a href="https://evil.example/hpe_networking_-_hpesbnw09999.json">bad</a>',
                              2026) == [URL]
    with pytest.raises(ValueError):
        hpe_aruba.parse(json.dumps(raw).encode(), URL.replace(hpe_aruba.HOST, "evil.example"))
    raw["document"]["tracking"]["id"] = "HPESBNW09998"
    with pytest.raises(ValueError):
        hpe_aruba.parse(json.dumps(raw).encode(), URL)


def aos_s_family():
    return {"category": "product_name", "name": "AOS-Switch (AOS-S)", "branches": [
        {"category": "product_version_range", "name": "vers:semver/>=16.11.0000|<=16.11.0031",
         "product": {"name": "HPE Networking AOS-Switch (AOS-S)", "product_id": ">=16.11.0000|<=16.11.0031"}},
        {"category": "product_version", "name": "AOS-S 16.11.0032",
         "product": {"name": "HPE Networking AOS-Switch (AOS-S)", "product_id": "16.11.0032"}},
    ]}


def aos_s_status():
    return {"known_affected": [">=16.11.0000|<=16.11.0031"], "fixed": ["16.11.0032"]}


@pytest.mark.parametrize(("product", "installed", "state", "fixed"), [
    ("AOS-S", "16.11.0031", "AFFECTED", "16.11.0032"),
    ("ArubaOS-Switch", "WC.16.11.0031", "AFFECTED", "16.11.0032"),
    ("aos-s", "KB.16.11.0032", "NOT_AFFECTED", None),
    ("aos-s", "16.11.0033", "UNKNOWN", None),
    ("aos-s", "16.10.0031", "UNKNOWN", None),
    ("aos-s", "ZZ.16.11.0031", "UNKNOWN", None),
    ("aos-s", "10.17.1021", "UNKNOWN", None),
    ("aos-s", "16.11.0031beta", "UNKNOWN", None),
    ("AOS-CX", "16.11.0031", "UNKNOWN", None),
    ("ArubaOS (AOS)", "16.11.0031", "UNKNOWN", None),
])
def test_aos_s_identified_separately_and_bounded(product, installed, state, fixed):
    raw = document()
    raw["product_tree"]["branches"][0]["branches"] = [aos_s_family()]
    raw["vulnerabilities"][0]["product_status"] = aos_s_status()
    parsed = hpe_aruba.parse(json.dumps(raw).encode(), URL)
    assert parsed.products == {"aos-s"}
    result = hpe_aruba.evaluate(parsed, AssetSoftware(product, installed))
    assert (result.state, result.fixed_version, result.exposure) == (state, fixed, "UNKNOWN")


def test_aos_s_mixed_tree_isolates_metadata_fix_and_qualifiers():
    from beacon import direct_vendor_evidence as direct
    raw = document()
    raw["product_tree"]["branches"][0]["branches"].append(aos_s_family())
    raw["vulnerabilities"].append({"cve": "CVE-2026-999998", "product_status": aos_s_status()})
    parsed = hpe_aruba.parse(json.dumps(raw).encode(), URL)
    assert parsed.products == {"aos-cx", "aos-s"}
    for product, installed, fix, pointers in [
        ("AOS-CX", "10.17.1021", "10.17.1030", ("/vulnerabilities/0/product_status/known_affected/0",)),
        ("AOS-S", "16.11.0031", "16.11.0032", ("/vulnerabilities/1/product_status/known_affected/0",)),
    ]:
        result = hpe_aruba.evaluate(parsed, AssetSoftware(product, installed))
        assert (result.state, result.fixed_version, result.evidence_pointers) == ("AFFECTED", fix, pointers)
    details = direct.describe("hpe", parsed)
    assert details["affected_products"] == ["AOS-CX", "AOS-Switch (AOS-S)"]
    assert {s["product"]: s["versions"] for s in details["direct_vendor_solutions"]} == {
        "AOS-CX": ["10.17.1030"], "AOS-Switch (AOS-S)": ["16.11.0032"]}
    # Model-qualified AOS-S is retained as unresolved, not generalized. AOS-CX
    # remains assessable because the qualified node is in a separate family.
    raw["product_tree"]["branches"][0]["branches"][1]["branches"][0]["product"][
        "product_identification_helper"] = {"model_numbers": ["2530"]}
    parsed = hpe_aruba.parse(json.dumps(raw).encode(), URL)
    assert hpe_aruba.evaluate(parsed, AssetSoftware("AOS-S", "16.11.0031", model="2530")).state == "UNKNOWN"
    assert hpe_aruba.evaluate(parsed, AssetSoftware("AOS-CX", "10.17.1021")).state == "AFFECTED"
    product = raw["product_tree"]["branches"][0]["branches"][1]["branches"][0]["product"]
    product["product_id"] = ">=10.17.0000|<=10.17.1021"
    parsed = hpe_aruba.parse(json.dumps(raw).encode(), URL)
    assert not parsed.scope_complete
    assert hpe_aruba.evaluate(parsed, AssetSoftware("AOS-CX", "10.17.1021")).state == "UNKNOWN"
