"""Lifecycle GETs are scoped to fixed official endpoints and selected products."""

import httpx
import pytest

from beacon import juniper_catalog, netgate_catalog, network_lifecycle, ubiquiti
from beacon.vendor_products import ProductPolicy
from tools import vendor_catalog_worker as worker


@pytest.mark.parametrize("url", (
    network_lifecycle.PAN_SOFTWARE_URL, *network_lifecycle.JUNOS_URLS.values(),
    *network_lifecycle.JUNIPER_HARDWARE_URLS, network_lifecycle.UI_LIFECYCLE_API,
    *netgate_catalog.HARDWARE_URLS,
))
def test_lifecycle_exact_https_does_not_follow_redirects(url):
    requests = []

    def respond(request):
        requests.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://example.invalid/anything"})

    with httpx.Client(transport=httpx.MockTransport(respond), trust_env=False) as client:
        with pytest.raises(ValueError, match="Unexpected catalog redirect"):
            worker.fetch(client, url)
    assert requests == [url]


@pytest.mark.parametrize("url", (
    "https://support.juniper.net/arbitrary",
    "https://help.ui.com/arbitrary",
    "https://www.netgate.com/arbitrary",
    "https://docs.netgate.com/arbitrary",
    "http://www.netgate.com/support/product-lifecycle",
))
def test_new_catalog_hosts_do_not_allow_arbitrary_urls(url):
    with httpx.Client(transport=httpx.MockTransport(
            lambda _request: pytest.fail("unapproved request attempted")), trust_env=False) as client:
        with pytest.raises(ValueError, match="Unapproved catalog URL"):
            worker.fetch(client, url)


def test_lifecycle_requests_follow_selected_product_and_pause(monkeypatch):
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
    requests = []

    def fetch(_client, url):
        requests.append(url)
        return b"fixture"

    monkeypatch.setattr(worker, "fetch", fetch)
    monkeypatch.setattr(juniper_catalog, "build_catalog", lambda data, **kw: kw)
    monkeypatch.setattr(ubiquiti, "build_catalog", lambda data, product, **kw: kw)
    result = worker.retrieve("juniper", selection=ProductPolicy(frozenset({"junos os"})))
    assert list(result["software_lifecycle"]) == ["Junos OS"]
    assert requests == [juniper_catalog.URL, network_lifecycle.JUNOS_URLS["Junos OS"],
                         *network_lifecycle.JUNIPER_HARDWARE_URLS]
    requests.clear()
    result = worker.retrieve("ubiquiti", selection=ProductPolicy(frozenset({"unifi os server"})))
    assert result["lifecycle"] is None
    assert requests == [ubiquiti.INDEX]
    requests.clear()
    with pytest.raises(worker.SourcePaused):
        worker.retrieve("juniper", keep_going=lambda: False)
    assert requests == []


@pytest.mark.parametrize("outcome", (403, 429, 503, "invalid", "pause"))
def test_unifi_lifecycle_failure_keeps_firmware_but_pause_aborts(monkeypatch, outcome):
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
    calls = []
    def fetch(_client, url):
        calls.append(url)
        if url == ubiquiti.INDEX:
            return b"fixture"
        assert url == network_lifecycle.UI_LIFECYCLE_API
        if outcome == "pause":
            raise worker.SourcePaused
        if outcome == "invalid":
            return b'{"article":{"id":1}}'
        response = httpx.Response(outcome, request=httpx.Request("GET", url))
        response.raise_for_status()
        raise AssertionError
    monkeypatch.setattr(worker, "fetch", fetch)
    monkeypatch.setattr(ubiquiti, "build_catalog", lambda *_args, **_kw: {
        "models": [{"name": "UVC-G3-PRO", "product": "UniFi Protect Cameras"}],
        "releases": [{"version": "4.30.0"}], "limitations": [], "sources": []})
    selection = ProductPolicy(frozenset({"unifi protect cameras"}))
    if outcome == "pause":
        with pytest.raises(worker.SourcePaused):
            worker.retrieve("ubiquiti", selection=selection)
    else:
        result = worker.retrieve("ubiquiti", selection=selection)
        assert result["lifecycle_refresh_state"] == "failed"
        assert result["releases"] == [{"version": "4.30.0"}]
        assert "Lifecycle lookup failed" in result["limitations"][-1]
    assert calls == [ubiquiti.INDEX, network_lifecycle.UI_LIFECYCLE_API]


def test_unifi_lifecycle_json_content_type_and_accept():
    url = network_lifecycle.UI_LIFECYCLE_API
    def respond(request):
        assert request.headers["accept"] == "application/json"
        return httpx.Response(200, headers={"content-type": "text/html"}, content=b"<html/>")
    with httpx.Client(transport=httpx.MockTransport(respond), trust_env=False) as client:
        with pytest.raises(ValueError, match="Unexpected lifecycle response type"):
            worker.fetch(client, url)
