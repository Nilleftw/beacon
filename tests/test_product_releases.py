from pathlib import Path

import httpx
import pytest

from beacon.fortios_releases import Document
from beacon.product_releases import PRODUCTS, build_from_note, model_groups, read_catalog, refresh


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
    from beacon.product_releases import ProductDocument, authenticator_models

    page = ProductDocument(
        "<p>FortiAuthenticator 6.6.12 supports:</p><ul><li>FortiAuthenticator 300F</li>"
        "<li>FortiAuthenticator VM<p> See Virtualization software support.</p></li></ul>"
        "<p>General notes</p><ul><li>FortiAuthenticator 800F</li></ul>"
    )
    assert authenticator_models(page, "6.6.12") == {"FAC-300F", "FAC-VM"}
    with pytest.raises(ValueError):
        authenticator_models(page, "6.6.11")


def test_exact_lan_catalog_and_special_models_are_separate() -> None:
    from beacon.product_releases import lan_groups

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
    from beacon.product_releases import lan_groups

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
    from beacon.cisco_ise_releases import parse_history

    html = '''<table><tr><th>Date</th><th>Description</th></tr>
    <tr><td>2025-01-02</td><td>General availability of Cisco ISE release 3.4 cumulative patch 7.</td></tr>
    <tr><td>2024-12-01</td><td>General availability of Cisco ISE release 3.4.</td></tr>
    <tr><td>2024-12-02</td><td>Details about release 3.4 cumulative patch 3.</td></tr></table>'''
    rows = parse_history(html, "3.4")
    assert {row["version"] for row in rows} == {"3.4", "3.4 patch 7"}
    assert all(row["kind"] == "family" and not row["models"] and not row["build"] for row in rows)
    with pytest.raises(ValueError):
        parse_history(html, "3.3")


def test_fortimail_exact_appliance_models_and_build_spelling() -> None:
    from beacon.product_releases import ApplianceDocument, fortimail_metadata

    def note(version: str, build: str, names: str) -> str:
        return (f'<title>Introduction and supported models | FortiMail Appliance and VM {version} | '
                'Fortinet Document Library</title>'
                f'<p>This document provides release information in FortiMail {version} mature release, '
                f'build {build}.</p><h2>Supported models</h2><table>'
                f'<tr><td>FortiMail</td><td>{names}</td></tr>'
                '<tr><td>FortiMail VM</td><td><ul><li>VMware ESXi 8.0</li></ul></td></tr></table>')

    old = note('7.6.3', '792', '200F, 400F, 900F, 2000E, 2000F, 3000E, 3200E, 3000F')
    new = note('7.6.4', '818', '200F, 400F, 900F, 900G, 2000E, 2000F, 3000E, 3200E, 3000F')
    old_build, old_models = fortimail_metadata(ApplianceDocument(old), '7.6.3')
    new_build, new_models = fortimail_metadata(ApplianceDocument(new), '7.6.4')
    assert old_build == '792' and new_build == '818'
    assert len(old_models) == 8 and new_models - old_models == {'FML-900G'}
    assert 'FML-VM01' not in new_models
    old_layout = old.replace('Introduction and supported models', 'Introduction and Supported Models')
    old_layout = old_layout.replace('<ul><li>VMware ESXi 8.0</li></ul>', 'VMware vSphere Hypervisor ESXi 8.0')
    assert fortimail_metadata(ApplianceDocument(old_layout), '7.6.3') == (old_build, old_models)
    for malformed in (new.replace('900G', '900G (special build 819)'),
                      new.replace('FortiMail VM', 'FortiProxy VM'),
                      new.replace('<td>FortiMail</td>', '<td>FortiManager</td>'),
                      new.replace('</table>', '</table><h3>Special branch models</h3>')):
        with pytest.raises(ValueError):
            fortimail_metadata(ApplianceDocument(malformed), '7.6.4')
    with pytest.raises(ValueError):
        fortimail_metadata(ApplianceDocument(new), '7.6.3')


def test_fortiproxy_release_metadata_excludes_integrated_products() -> None:
    from beacon.product_releases import ApplianceDocument, fortiproxy_metadata

    html = '''<title>Product integration and support | FortiProxy 7.6.7 | Fortinet Document Library</title>
    <p>The following table lists product integration and support information for
    FortiProxy 7.6.7 build 1663:</p>
    <table><tr><td>FortiProxy appliance</td><td><ul><li>FPX-400E</li><li>FPX-400G</li></ul></td></tr>
    <tr><td>FortiProxy VM</td><td><ul><li>FPX-KVM-AWS</li><li>FPX-VMWARE</li></ul></td></tr>
    <tr><td>Fortinet products</td><td><ul><li>FortiOS 7.0</li><li>FG-60F</li></ul></td></tr></table>'''
    assert fortiproxy_metadata(ApplianceDocument(html), '7.6.7') == (
        '1663', {'FPX-400E', 'FPX-400G', 'FPX-KVM-AWS', 'FPX-VMWARE'},
    )
    older_layout = html.replace('7.6.7', '7.4.16').replace('1663', '788')
    older_layout = older_layout.replace('<table>', '<p>Type</p><table>')
    assert fortiproxy_metadata(ApplianceDocument(older_layout), '7.4.16')[0] == '788'
    with pytest.raises(ValueError):
        fortiproxy_metadata(ApplianceDocument(html.replace('FPX-400G', 'FG-60F')), '7.6.7')
    with pytest.raises(ValueError):
        fortiproxy_metadata(ApplianceDocument(html), '7.6.4')


def test_fortiweb_release_specific_hardware_not_hypervisor_or_other_models() -> None:
    from beacon.product_releases import ApplianceDocument, fortiweb_models

    html = '''<title>Product Integration and Support | FortiWeb 8.0.8 | Fortinet Document Library</title>
    <h6>Supported Hardware:</h6><p>D-Series:</p><ul><li>FortiWeb 400D-USG</li></ul>
    <p>F-Series:</p><ul><li>FortiWeb 100F</li><li>FortiWeb 400F</li></ul>
    <h6>Supported hypervisor versions:</h6><ul><li>FortiWeb 1000F</li><li>VMware ESXi 8.0</li></ul>'''
    assert fortiweb_models(ApplianceDocument(html), '8.0.8') == {'FWB-400D-USG', 'FWB-100F', 'FWB-400F'}
    for malformed in (html.replace('400D-USG', '400F'), html.replace('400F', '400F (special build)'),
                      html.replace('Supported Hardware:', 'Recommended Hardware:')):
        with pytest.raises(ValueError):
            fortiweb_models(ApplianceDocument(malformed), '8.0.8')
    with pytest.raises(ValueError):
        fortiweb_models(ApplianceDocument(html), '8.0.5')


def test_fortimail_refresh_retains_verified_cache_for_unrecognized_source(tmp_path: Path) -> None:
    index = '/product/fortimail'
    note = '/document/fortimail/7.6.3/release-notes'
    target = note + '/791340/introduction-and-supported-models'
    valid = True
    calls = []

    def source(req: httpx.Request) -> httpx.Response:
        calls.append(req.url.path)
        headers = {'Content-Type': 'text/html'}
        if req.url.path == index:
            return httpx.Response(200, text=f'<a href="{note}">Release</a>', headers=headers)
        if req.url.path == note:
            return httpx.Response(302, headers={'Location': target if valid else 'https://other.invalid/note'})
        if req.url.path == target:
            return httpx.Response(200, text='''<title>Introduction and supported models |
            FortiMail Appliance and VM 7.6.3 | Fortinet Document Library</title>
            <p>This document provides release information in FortiMail 7.6.3 mature release, build 792.</p>
            <h2>Supported models</h2><table><tr><td>FortiMail</td><td>200F, 400F</td></tr>
            <tr><td>FortiMail VM</td><td><ul><li>VMware</li></ul></td></tr></table>''', headers=headers)
        raise AssertionError('Unexpected outbound request')

    refresh('fortimail', tmp_path, httpx.MockTransport(source))
    assert calls == [index, note, target]
    url = 'https://docs.fortinet.com' + target
    assert read_catalog(tmp_path) == [{'version': '7.6.3', 'build': '792', 'kind': 'standard',
                                     'models': ['FML-200F', 'FML-400F'], 'source': url,
                                     'compatibility_source': url}]
    prior = (tmp_path / 'releases.json').read_bytes()
    valid = False
    with pytest.raises(ValueError):
        refresh('fortimail', tmp_path, httpx.MockTransport(source))
    assert (tmp_path / 'releases.json').read_bytes() == prior


@pytest.mark.parametrize("key,version,build,heading,detail_heading,release_text,model_html,expected,bad", [
    ("fortiadc", "8.0.4", "0136", "Introduction", "Hardware, VM, cloud platform, and browser support",
     "This Release Notes covers release changes of FortiADC™ version 8.0.4, Build 0136.",
     "<h6>Supported Hardware:</h6><ul><li>FortiADC 100F</li><li>FortiADC 5000G</li></ul>"
     "<h6>Supported hypervisor versions:</h6><p>FortiADC VM01 and FortiADC 60F</p>",
     {"FAD-100F", "FAD-5000G"}, "100F"),
    ("fortipam", "7.0.1", "0034", "FortiPAM 7.0.1 release", "Hardware support",
     "This document provides a summary of release changes for FortiPAM 7.0.1, build 0034.",
     '<p>FortiPAM 7.0.1 supports the following FortiPAM hardware models:</p>'
     '<table><td>FortiPAM 400G</td><td>FortiPAM 3000G</td>'
     '<td>[//]: # "[FortiPAM 100G]"</td></table><p>© 2026 Fortinet, Inc.</p>',
     {"FPA-400G", "FPA-3000G"}, "400G"),
    ("fortideceptor", "6.3.1", "0516", "Introduction", "Compatibility and support",
     "These release notes provide information for FortiDeceptor version 6.3.1 build 0516.",
     "<p>FortiDeceptor version 6.3.1 supports the following models:</p>"
     "<table><td>FortiDeceptor harware</td><td>FDC-100G, FDR-100G, FDC-1000G,</td>"
     "<td>FortiDeceptor VM</td><td>FDCVME and FDCVMS. Deployable on AWS.</td></table>"
     "<h2>Product integration and support</h2><p>FortiOS FG-60F</p>",
     {"FDC-100G", "FDR-100G", "FDC-1000G"}, "FDC-1000G"),
])
def test_extended_appliance_exact_release_refresh_and_fail_closed(
    key, version, build, heading, detail_heading, release_text, model_html, expected, bad, tmp_path,
):
    from beacon.product_releases import PRODUCTS

    product = PRODUCTS[key]
    base = f"/document/{key}/{version}/release-notes"
    intro = base + "/123/introduction"
    detail = base + "/" + product.models
    def title(label):
        return f"<title>{label} | {product.name} {version} | Fortinet Document Library</title>"
    models = title(detail_heading) + model_html
    release = title(heading) + f'<p>{release_text}</p><a href="{detail}">models</a>'
    pages = {f"/product/{key}": f'<a href="{base}">release</a>', intro: release, detail: models}
    def transport(req):
        if req.url.path == base:
            return httpx.Response(302, headers={"Location": intro})
        return httpx.Response(200, text=pages[req.url.path], headers={"Content-Type": "text/html"})
    refresh(key, tmp_path, httpx.MockTransport(transport))
    rows = read_catalog(tmp_path)
    assert rows[0]["version"] == version and rows[0]["build"] == build
    assert set(rows[0]["models"]) == expected
    assert rows[0]["compatibility_source"] == "https://docs.fortinet.com" + detail
    previous = (tmp_path / "releases.json").read_bytes()
    for malformed in (models.replace(bad, bad + " (special build)"),
                      models.replace(version, "1.0.0"), models + "<h4>Special build</h4>"):
        pages[detail] = malformed
        with pytest.raises(ValueError):
            refresh(key, tmp_path, httpx.MockTransport(transport))
        assert (tmp_path / "releases.json").read_bytes() == previous
    pages[detail] = models
    pages[intro] = release.replace(build, "99999")
    with pytest.raises(ValueError):
        refresh(key, tmp_path, httpx.MockTransport(transport))
    assert (tmp_path / "releases.json").read_bytes() == previous
