from pathlib import Path

import httpx
import pytest

from fortiwatch.fortios_releases import Document
from fortiwatch.product_releases import PRODUCTS, build_from_note, model_groups, read_catalog, refresh


@pytest.mark.parametrize(("key", "text", "build"), [
    ("fortimanager",
     "This document provides information about FortiManager version 7.6.8 build 3788.", "3788"),
    ("fortianalyzer",
     "This document provides information about FortiAnalyzer version 7.6.8 build 0034.", "0034"),
    ("forticlient-ems",
     "This document provides the following information for FortiClient EMS 7.6.8 build 2245.M:", "2245"),
    ("fortiauthenticator",
     "This document provides a summary of release changes for FortiAuthenticator 7.6.8, build 1987.", "1987"),
])
def test_release_build_is_exact_product_version_and_keeps_zeroes(key: str, text: str, build: str) -> None:
    product = PRODUCTS[key]
    assert build_from_note(Document(f"<p>{text}</p>"), product, "7.6.8") == build
    with pytest.raises(ValueError):
        build_from_note(Document(f"<p>{text}</p>"), product, "7.6.0")
    with pytest.raises(ValueError):
        build_from_note(Document(f"<p>{text}</p><p>{text.replace(build, '5432')}</p>"), product, "7.6.8")


def test_only_explicit_appliance_table_yields_model_evidence() -> None:
    html = """<h2>Supported models</h2>
    <p>FortiAnalyzer version 7.2.4 supports the following models:</p>
    <table><tr><td>FortiAnalyzer</td><td>FAZ-150G, FAZ-300F, and FAZ-810G.</td></tr>
    <tr><td>FAZ-456X is mentioned but not part of an exact SKU list.</td></tr></table>
    <h3>Special branch supported models</h3>
    <table><tr><td>FAZ-810G</td><td>is released on build 6042.</td></tr></table>"""
    assert model_groups(Document(html), PRODUCTS["fortianalyzer"], "7.2.4", "1460") == {
        "1460": {"FAZ-300F", "FAZ-150G"}, "6042": {"FAZ-810G"},
    }
    with pytest.raises(ValueError):
        model_groups(Document(html.replace("6042", "1460")),
                     PRODUCTS["fortianalyzer"], "7.2.4", "1460")


def test_failed_catalog_refresh_keeps_verified_build_and_rejects_untrusted_redirect(tmp_path: Path) -> None:
    index = "/product/forticlient"
    note = "/document/forticlient/7.4.8/ems-release-notes"
    fetch_paths = []

    def data(req: httpx.Request) -> httpx.Response:
        fetch_paths.append(req.url.path)
        if req.url.path == index:
            return httpx.Response(
                200, text=f'<a href="{note}">Release</a>', headers={"Content-Type": "text/html"},
            )
        if req.url.path == note:
            return httpx.Response(
                200, text="<p>This document provides information for FortiClient EMS 7.4.8 build 2245.M:</p>",
                headers={"Content-Type": "text/html"},
            )
        raise AssertionError("Unexpected outbound request")

    refresh("forticlient-ems", tmp_path, httpx.MockTransport(data))
    assert fetch_paths == [index, note]
    assert read_catalog(tmp_path) == [{
        "version": "7.4.8", "build": "2245", "kind": "family", "models": [],
        "source": "https://docs.fortinet.com" + note,
    }]
    before = (tmp_path / "releases.json").read_bytes()
    with pytest.raises(ValueError):
        refresh("forticlient-ems", tmp_path, httpx.MockTransport(
            lambda _req: httpx.Response(302, headers={"Location": "https://unrelated.invalid/"})))
    assert (tmp_path / "releases.json").read_bytes() == before


def test_authenticator_requires_specific_supported_hardware_list() -> None:
    from fortiwatch.product_releases import ProductDocument, authenticator_models

    page = ProductDocument(
        "<p>FortiAuthenticator 6.6.12 supports:</p><ul><li>FortiAuthenticator 300F</li>"
        "<li>FortiAuthenticator VM<p> See Virtualization software support.</p></li></ul>"
        "<p>General notes</p><ul><li>FortiAuthenticator 800F</li></ul>"
    )
    assert authenticator_models(page, "6.6.12") == {"FAC-300F", "FAC-VM"}
    with pytest.raises(ValueError):
        authenticator_models(page, "6.6.11")


def test_exact_lan_catalog_and_special_models_are_separate() -> None:
    from fortiwatch.product_releases import lan_groups

    html = '''<p>This document provides release information for FortiAP version 7.4.99, build 0007.</p>
    <h2>Supported models</h2><p>FortiAP version 7.4.99, build 0007 supports the following models:</p>
    <p>Wi-Fi 6 Models</p><table><tr><td>FAP-999F, FAP-998F (build 0079)</td></tr></table>'''
    product = PRODUCTS["fortiap"]
    page = Document(html)
    assert build_from_note(page, product, "7.4.99") == "0007"
    assert lan_groups(page, product, "7.4.99", "0007") == {"0007": {"FAP-999F"}, "0079": {"FAP-998F"}}
    with pytest.raises(ValueError):
        lan_groups(page, PRODUCTS["fortiap-w2"], "7.4.99", "0007")
    with pytest.raises(ValueError):
        lan_groups(Document(html.replace("build 0079", "requires special build")), product, "7.4.99", "0007")
    with pytest.raises(ValueError):
        lan_groups(Document(html + "<h2>Special branch supported models</h2>"), product, "7.4.99", "0007")


def test_switch_catalog_requires_explicit_sku_table() -> None:
    from fortiwatch.product_releases import lan_groups

    html = '''<h2>Supported models</h2><p>FortiSwitchOS 7.4.99 supports the following models:</p>
    <table><tr><td>FortiSwitch 1xx</td><td>FS-199F, FS-199F-POE</td></tr>
    <tr><td>FortiSwitch Rugged</td><td>FSR-199F</td></tr></table>'''
    product = PRODUCTS["fortiswitch"]
    assert lan_groups(Document(html), product, "7.4.99", "0007") == {
        "0007": {"FS-199F", "FS-199F-POE", "FSR-199F"},
    }
    with pytest.raises(ValueError):
        lan_groups(Document(html.replace("FS-199F-POE", "FAP-199F")), product, "7.4.99", "0007")


def test_ise_history_requires_exact_ga_date_and_never_models() -> None:
    from fortiwatch.cisco_ise_releases import parse_history

    html = '''<table><tr><th>Date</th><th>Description</th></tr>
    <tr><td>2025-01-02</td><td>General availability of Cisco ISE release 3.4 cumulative patch 7.</td></tr>
    <tr><td>2024-12-01</td><td>General availability of Cisco ISE release 3.4.</td></tr>
    <tr><td>2024-12-02</td><td>Details about release 3.4 cumulative patch 3.</td></tr></table>'''
    rows = parse_history(html, "3.4")
    assert {row["version"] for row in rows} == {"3.4", "3.4 patch 7"}
    assert all(row["kind"] == "family" and not row["models"] and not row["build"] for row in rows)
    with pytest.raises(ValueError):
        parse_history(html, "3.3")
