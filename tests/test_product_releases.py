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
