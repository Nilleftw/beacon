"""Synthetic excerpt following Fortinet's 7.4.13 introduction and supported models."""

from uuid import UUID

import httpx
import pytest

from fortiwatch import fortios_releases as catalog
from fortiwatch.csv_import import assessment_warnings
from fortiwatch.inventory import AssetInput
from fortiwatch.matching import parse_installed_version

NOTE = """<p>This guide provides release information for <span>FortiOS</span> 7.4.13 build 2933.</p>
<h2>Supported models</h2><p>FortiOS 7.4.13 supports the following models.</p>
<table><tr><td>FortiGate</td><td>FG-60F, FG-60F-POE, FG-3800G</td></tr>
<tr><td></td><td>Footnote FG-999</td></tr></table>
<h3>Special branch supported models</h3><p>Branch point 2933</p>
<table><tr><td>FG-3800G</td><td><p>is released on build 6932.</p></td></tr>
<tr><td>FGT_90H_ARMIS</td><td>is released on build 0070</td></tr></table>"""
PATH = "/document/fortigate/7.4.13/fortios-release-notes"
SOURCE = PATH + "/760203/introduction-and-supported-models"


def test_repeat_refresh_and_last_good(tmp_path, monkeypatch):
    path = tmp_path / "catalog.json"
    monkeypatch.setattr(catalog, "CURRENT", path)
    pages = {
        "/product/fortigate": "/product/fortigate/7.4",
        "/product/fortigate/7.4": '<a href="/product/fortigate/7.4"></a>'
        + f'<a href="{PATH}"></a>' * 2
        + '<a href="/document/fortigate/8.0.0/'
        'fortios-release-notes"></a><a href="https://other.invalid"></a>',
        PATH: SOURCE,
        SOURCE: NOTE,
    }
    visits = []

    def respond(request):
        assert request.url.host == "docs.fortinet.com" and request.method == "GET"
        visits.append(request.url.path)
        body = pages[request.url.path]
        if body.startswith(("/", "https:")):
            return httpx.Response(302, headers={"location": body})
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    transport = httpx.MockTransport(respond)
    for _ in range(2):
        catalog.refresh(path, transport)
        rows = catalog.releases()
        assert len(rows) == 3 and rows[0]["models"] == ["FG-60F", "FG-60F-POE"]
        assert rows[1]["source"] == catalog.ROOT + SOURCE
        assert rows[2]["build"] == "0070" and rows[2]["models"] == ["FGT_90H_ARMIS"]
    assert visits.count(SOURCE) == 2
    assert parse_installed_version("fortios", "v7.4.13-build6932", "FortiGate 3800G").patch == 13
    for family, build, model in [
        ("fortios", "6932", "FG-60F"),
        ("fortios", "2933", "FG-3800G"),
        ("fortios", "2933", None),
        ("fortimanager", "6932", "FG-3800G"),
        ("fortios", "0000", "FG-60F"),
    ]:
        with pytest.raises(ValueError):
            parse_installed_version(family, "v7.4.13-build" + build, model)
    before = path.read_bytes()
    for bad in [
        NOTE.replace("6932", "?"),
        NOTE.replace("7.4.13", "7.4.14"),
        NOTE.replace("FG-60F, ", ""),
        NOTE.replace("2933", ""),
        NOTE[:-10],
        "https://other.invalid/",
        "x" * 2_000_001,
    ]:
        pages[SOURCE] = bad
        with pytest.raises(ValueError):
            catalog.refresh(path, transport)
        assert before == path.read_bytes()


def test_observation_is_not_evidence():
    asset = AssetInput(UUID(int=0), "lab.test", "fortinet", "fortios", "v7.4.13-build0000")
    assert not assessment_warnings([(2, asset)])
    assert parse_installed_version("fortios", "v7.4.13") == parse_installed_version("fortios", "7.4.13")
    assert asset.version == "v7.4.13-build0000"
    with pytest.raises(ValueError):
        parse_installed_version("fortios", asset.version, "FG-60F")


def test_branch_bounds_and_cross_branch_links():
    def respond(request):
        if request.url.path == "/product/fortigate":
            html = "".join(f'<a href="/product/fortigate/{n}.0"></a>' for n in range(1, 10))
        else:
            branch = request.url.path.split("/")[-1]
            html = "".join(
                f'<a href="/document/fortigate/{branch}.{n}/fortios-release-notes"></a>' for n in range(40)
            )
            html += '<a href="/document/fortigate/99.0.1/fortios-release-notes"></a>'
        return httpx.Response(200, text=html, headers={"content-type": "text/html"})

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        versions = catalog.discover(client)
    assert len(versions) == 6 * 32
    assert versions[0] == "9.0.39" and versions[-1] == "4.0.8"
