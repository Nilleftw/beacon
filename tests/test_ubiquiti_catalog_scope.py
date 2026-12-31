"""Constructed fixtures of verified Ubiquiti source schema and family boundaries."""

import pytest
from test_cvelist_experiment import raw
from test_multivendor_catalog import html, product

from beacon import cvelist, ubiquiti
from beacon.device_models import model_scope
from beacon.matching import AssetSoftware
from beacon.vendor_products import ProductPolicy, catalog_kind, validate
from tools import vendor_catalog_worker as worker

LEGACY = [
    {"name": "UDM-Pro", "slug": "udm-pro", "productLine": "unifi", "subCategory": "CONSOLE"},
    {"name": "U6-Pro", "slug": "u6-pro", "productLine": "unifi", "subCategory": "ACCESS_POINT"},
    {"name": "USW-Flex", "slug": "usw-flex", "productLine": "unifi", "familyName": "UniFi® Switching"},
]
CAMERA = {"name": "UVC-G4-PRO", "slug": "uvc-g4-pro", "productLine": "unifi", "subCategory": "CAMERA",
          "familyName": "UniFi® Protect"}
EDGE = {"name": "ER-X", "slug": "er-x", "productLine": "uisp", "subCategory": None,
        "familyName": "EdgeMAX®"}


def test_exact_source_membership_and_version_metadata():
    candidates = [*LEGACY, CAMERA, EDGE,
                  {**CAMERA, "name": "OTHER", "slug": "other", "familyName": "Unrelated"},
                  {**EDGE, "name": "ER-4", "slug": "er-4"},
                  {**EDGE, "name": "ES-X", "slug": "es-x"},
                  {**CAMERA, "name": "UNVR", "slug": "unvr", "subCategory": "CONSOLE"}]
    result = ubiquiti.selected_models(html(searchProducts=candidates))
    assert result["uvc-g4-pro"] == ("UVC-G4-PRO", "UniFi Protect Cameras")
    assert result["er-x"] == ("ER-X", "EdgeRouter")
    assert result["unvr"] == ("UNVR", "UniFi OS")
    assert not {"other", "er-4", "es-x"} & result.keys()
    def firmware(version, name):
        return {"version": version, "name": name, "enabled": True}

    camera_page = product("UVC-G4-PRO", [firmware("v4.30.0", "UVC G4 Pro Firmware 4.30.0")])
    edge_page = product("ER-X", [
        firmware("v2.0.9-hotfix.7", "EdgeRouter ER-X/ER-X-SFP/EP-R6/ER-10X: Firmware v2.0.9-hotfix.7"),
        firmware("3.0.1", "EdgeRouter ER-X/ER-X-SFP/EP-R6/ER-10X: Firmware v3.0.1"),
        firmware("1.10.11", "EdgeRouter ER-X-SFP/EP-R6: Firmware v1.10.11"),
        firmware("v2.0.8-hotfix.1", "EdgeRouter ER-X/ER-X-SFP: Firmware v2.0.8-hotfix.2"),
        firmware("2.0.9-beta", "EdgeRouter ER-X: Firmware v2.0.9-beta"),
        firmware("2.0.9", "EdgeSwitch ER-X: Firmware v2.0.9"),
    ])
    calls = []

    def fetch(url):
        calls.append(url)
        return edge_page if url.endswith("/er-x") else camera_page

    catalog = ubiquiti.build_catalog(
        html(searchProducts=candidates), fetch,
        include_family=lambda name: name in {"EdgeRouter", "UniFi Protect Cameras"},
    )
    assert set(calls) == {ubiquiti.PRODUCT_BASE + "er-x", ubiquiti.PRODUCT_BASE + "uvc-g4-pro"}
    assert {(item["product"], item["name"]) for item in catalog["models"]} == {
        ("EdgeRouter", "ER-X"), ("UniFi Protect Cameras", "UVC-G4-PRO")}
    assert {(item["product"], item["version"], tuple(item["models"])) for item in catalog["releases"]} == {
        ("EdgeRouter", "2.0.9-hotfix.7", ("ER-X",)), ("EdgeRouter", "3.0.1", ("ER-X",)),
        ("UniFi Protect Cameras", "4.30.0", ("UVC-G4-PRO",))}
    with pytest.raises(ValueError, match="does not match"):
        ubiquiti.parse_product(edge_page, "ER-X-SFP", "EdgeRouter")


@pytest.mark.parametrize(("name", "kind"), [("edgerouter", "firmware"), ("unifi protect cameras", "firmware"),
                                              ("unifi protect application", "none")])
def test_catalog_and_advisory_identity_are_separate(name, kind):
    assert validate("ubiquiti", [name]) == [name]
    assert catalog_kind("ubiquiti", name) == kind
    assert ProductPolicy(frozenset({name})).includes("ubiquiti", [name])
    assert not ProductPolicy(frozenset({"unifi os"})).includes("ubiquiti", [name])


def test_cna_exact_identity_and_scope_review():
    edge = cvelist.parse(raw("EdgeRouter", "Ubiquiti", versions=[
        {"version": "2.0.9-hotfix.6", "lessThanOrEqual": "2.0.9-hotfix.6", "versionType": "semver",
         "status": "affected"}]))
    cameras = cvelist.parse(raw("UniFi Protect Cameras", "Ubiquiti Inc", versions=[
        {"version": "4.75.62", "status": "affected"}]))
    for record, family, model, observed in [(edge, "edgerouter", "ER-X", "2.0.9-hotfix.6"),
                                           (cameras, "unifi protect cameras", "UVC-G4-PRO", "4.75.62")]:
        assert cvelist.products(record) == {"ubiquiti": {family}}
        result = cvelist.evaluate(record, "ubiquiti", AssetSoftware(family, observed, model=model))
        assert result.state == "UNKNOWN" and result.fixed_version is None
        assert cvelist.evaluate(record, "ubiquiti", AssetSoftware("unifi os", observed)).state == "UNKNOWN"
    app = cvelist.parse(raw("UniFi Protect Application", "Ubiquiti Inc", versions=[
        {"version": "0", "lessThan": "7.1.83", "versionType": "semver", "status": "affected"}]))
    assert cvelist.products(app) == {"ubiquiti": {"unifi protect application"}}
    for observed, expected in (
        (AssetSoftware("UniFi Protect Application", "7.1.82"), "AFFECTED"),
        (AssetSoftware("UniFi Protect Application", "7.1.83"), "NOT_AFFECTED"),
        (AssetSoftware("UniFi OS", "7.1.82", model="UNVR"), "UNKNOWN"),
        (AssetSoftware("UniFi Protect Cameras", "7.1.82"), "UNKNOWN"),
    ):
        assert cvelist.evaluate(app, "ubiquiti", observed).state == expected
    assert model_scope("ubiquiti", "EdgeRouter") == ("ubiquiti", "EdgeRouter")
    assert model_scope("ubiquiti", "UniFi Protect Cameras") == ("ubiquiti", "UniFi Protect Cameras")


def test_network_application_does_not_fetch_unselected_edge_or_cameras(monkeypatch):
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(worker, "fetch", lambda _client, url: b"fixture")
    monkeypatch.setattr(ubiquiti, "build_catalog", lambda data, fetch, **kw: kw)
    selected = worker.retrieve("ubiquiti", selection=ProductPolicy(frozenset({"unifi network application"})))
    assert selected["include_family"]("UniFi OS")
    assert not selected["include_family"]("EdgeRouter")
    assert not selected["include_family"]("UniFi Protect Cameras")
    selected = worker.retrieve("ubiquiti", selection=ProductPolicy(frozenset({"edgerouter"})))
    assert selected["include_family"]("EdgeRouter")
    assert not selected["include_family"]("UniFi OS")
    assert selected["lifecycle"] is None


def test_advisory_only_selection_skips_catalog_worker(monkeypatch):
    from unittest.mock import MagicMock

    engine = MagicMock()
    conn = engine.begin.return_value.__enter__.return_value
    conn.scalar.return_value = True
    monkeypatch.setattr(worker, "policy", lambda *_: ProductPolicy(frozenset({"unifi protect application"})))
    assert not worker.synchronize(engine, lambda: pytest.fail("catalog fetched"), vendor="ubiquiti")
    conn.execute.assert_not_called()


def test_review_required_fingerprint_does_not_invalidate_unrelated_assets():
    import hashlib

    from beacon.findings import _assessment_fingerprint, _fingerprint

    for vendor, family in [("ubiquiti", "UniFi OS"), ("ubiquiti", "UniFi Network Application"),
                             ("ubiquiti", "UniFi Protect Application"), ("juniper", "Junos OS"),
                             ("palo_alto", "PAN-OS"), ("ubiquiti", "EdgeRouter"),
                             ("ubiquiti", "EdgeMAX EdgeRouter"), ("ubiquiti", "UniFi Protect Cameras")]:
        asset = {"vendor": vendor, "product": family, "version": "7.1.82", "platform": None,
                 "edition": None, "model": None}
        old = hashlib.sha256(f"{_fingerprint(asset)}:cvelist-experiment-v4".encode()).hexdigest()
        actual = _assessment_fingerprint(asset, "CVE-2026-54407", "0" * 64)
        assert (old != actual) == (family in {"EdgeRouter", "EdgeMAX EdgeRouter", "UniFi Protect Cameras"})
