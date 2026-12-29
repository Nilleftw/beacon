"""Synthetic public RSS responses; no inventory or network dependency."""

import json
from datetime import UTC, datetime, timedelta
from xml.etree.ElementTree import ParseError

import httpx
import pytest

from beacon import fortios_lifecycle as models
from beacon.fortinet_feed import HARDWARE_SOURCE, LIMIT, PRODUCTS, SOFTWARE_SOURCE, reference
from beacon.refresh_lifecycle import lifecycle_selection, refresh


def item(title, category="", end="2031-02-03"):
    prefix = f"Category: {category}, &lt;br/&gt;" if category else ""
    return f"<item><title>{title}</title><description>{prefix}End of Support: {end}</description></item>"


def feed(kind, items):
    return (
        f"<rss><channel><title>Fortinet Product Lifecycle ({kind})</title>"
        f"<link>https://support.fortinet.com/rss/</link>{items}</channel></rss>"
    ).encode()


hardware = (
    item("FortiGate-99Z", "FortiGate")
    + item("FortiAP-99Z", "FortiAP")
    + item("FortiSwitch-99Z-FPOE", "FortiSwitch")
    + item("FortiManager-VM-USG", "FortiManager")
)
software = "".join(item(name + " 9.1") for name in PRODUCTS)


@pytest.fixture
def snapshot(tmp_path, monkeypatch):
    path = tmp_path / "current.json"
    path.write_text('{"hardware":{},"software":{}}')
    monkeypatch.setattr(models, "reference", lambda: reference(path))

    def update(hw=feed("Hardware", hardware), sw=feed("Software", software), **kwargs):
        def fetch(request):
            assert request.method == "GET" and not request.content
            assert not {"authorization", "cookie", "referer"}.intersection(request.headers)
            body = {HARDWARE_SOURCE: hw, SOFTWARE_SOURCE: sw}[str(request.url)]
            if isinstance(body, Exception):
                raise body
            if isinstance(body, int):
                return httpx.Response(body)
            return httpx.Response(200, stream=httpx.ByteStream(body))

        refresh(path, httpx.MockTransport(fetch), **kwargs)

    update()
    return path, update


def test_replace_and_reload(snapshot):
    path, update = snapshot
    before = reference(path)
    assert models.fortios_lifecycle("fortinet", "FortiGate", "FG-99Z")["end_of_support"] == "2031-02-03"
    update(
        feed("Hardware", hardware.replace("2031", "2032", 1) + item("FAP-88Z", "FortiAP")),
        feed("Software", software + item("FortiOS 9.2") + item("FortiAP 9.2.0")),
    )
    assert before["hardware"]["99Z"]["end_of_support"] == "2031-02-03"
    assert reference(path)["hardware"]["99Z"]["end_of_support"] == "2032-02-03"
    assert "9.2" not in reference(path)["software"]["FortiAP"]
    assert set(json.loads(path.read_bytes())["sources"]) == {HARDWARE_SOURCE, SOFTWARE_SOURCE}
    now = datetime(2026, 1, 1, tzinfo=UTC)
    after = now + timedelta(minutes=15)
    for family, model in [
        ("FortiAP", "FortiAP 88Z"),
        ("FortiSwitch", "FS-99Z-FPOE"),
        ("FortiManager", "FortiManager-VM-USG"),
    ]:
        assert models.fortios_lifecycle("fortinet", family, model, after, now=now)["state"] == "pending"
        assert (
            models.fortios_lifecycle("fortinet", family, model, after, now=after)["end_of_support"]
            == "2031-02-03"
        )
    for family, model in [("FortiGate", "FG-88Z"), ("FortiSwitch", "FS-99Z"), ("FortiAP", "FS-99Z-FPOE")]:
        assert models.fortios_lifecycle("fortinet", family, model) == {"state": "unverified"}
    assert (
        models.fortios_lifecycle("fortinet", "FortiGate", "FG-99Z", installed="9.2.1")[
            "firmware_end_of_support"
        ]
        == "2031-02-03"
    )


def test_shared_lifecycle_updates_only_selected_verified_rows(snapshot):
    path, update = snapshot
    prior = reference(path)
    update(feed("Hardware", hardware.replace("2031", "2032") + item("FAP-88Z", "FortiAP")),
           feed("Software", software.replace("2031", "2032")), selected=frozenset({"fortios"}))
    current = reference(path)
    assert current["hardware"]["99Z"]["end_of_support"] == "2032-02-03"
    assert current["hardware"]["FORTIAP:99Z"] == prior["hardware"]["FORTIAP:99Z"]
    assert "FORTIAP:88Z" not in current["hardware"]
    assert current["software"]["FortiOS"]["9.1"] == "2032-02-03"
    assert current["software"]["FortiAP"] == prior["software"]["FortiAP"]
    assert json.loads(path.read_text())["updated_products"] == ["fortios"]
    old = path.read_bytes()
    update(still_selected=lambda: False)
    assert path.read_bytes() == old


def test_lifecycle_intersection_has_no_invented_family_support(monkeypatch):
    monkeypatch.setattr("beacon.refresh_lifecycle.projected_catalog_selection",
                        lambda vendor: (frozenset({"fortiap_w2", "forticlient"}), 0))
    assert lifecycle_selection() is None
    monkeypatch.setattr("beacon.refresh_lifecycle.projected_catalog_selection",
                        lambda vendor: (frozenset({"fortios", "fortiap_w2"}), 2))
    assert lifecycle_selection() == (frozenset({"fortios"}), 2)
    monkeypatch.setattr("beacon.refresh_lifecycle.projected_catalog_selection", lambda vendor: None)
    assert lifecycle_selection() is None


@pytest.mark.parametrize(
    "bad",
    [
        b"",
        b"<rss>",
        b"<!DOCTYPE rss><rss/>",
        b"x" * (LIMIT + 1),
        302,
        503,
        httpx.ReadTimeout("timeout"),
        feed("Software", ""),
        feed("Software", software + item("FortiOS 9.1")),
        feed("Software", software.replace("FortiOS 9.1", "FortiOS 9.1.1")),
        feed("Software", software.replace("2031-02-03", "2031-02-30")),
        feed("Software", software.replace("End of Support", "Extended End of Support")),
    ],
    ids=[
        "empty",
        "broken",
        "doctype",
        "size",
        "redirect",
        "status",
        "timeout",
        "no-rows",
        "ambiguous",
        "partial",
        "bad-date",
        "extension",
    ],
)
def test_failed_second_feed_preserves_both(snapshot, bad):
    path, update = snapshot
    old = path.read_bytes()
    with pytest.raises((ValueError, httpx.HTTPError, ParseError)):
        update(feed("Hardware", hardware.replace("2031", "2032")), bad)
    assert path.read_bytes() == old


@pytest.mark.parametrize(
    "rows",
    [
        hardware + item("FortiGate-99Z", "FortiGate", "2033-01-01"),
        hardware.replace("Category: FortiGate", "Category: Accessory"),
        hardware.replace("99Z", "88Z"),
    ],
)
def test_bad_hardware_preserves_previous(snapshot, rows):
    path, update = snapshot
    old = path.read_bytes()
    with pytest.raises(ValueError):
        update(feed("Hardware", rows))
    assert path.read_bytes() == old


def test_refresh_and_consumer_agree_on_compose_path(tmp_path, monkeypatch):
    destination = tmp_path / "shared" / "lifecycle.json"
    monkeypatch.setenv("BEACON_RUNTIME_FORTINET_LIFECYCLE_PATH", str(destination))
    destination.parent.mkdir()
    destination.write_text('{"hardware":{},"software":{}}')

    def fetch(request):
        body = {HARDWARE_SOURCE: feed("Hardware", hardware), SOFTWARE_SOURCE: feed("Software", software)}
        return httpx.Response(200, stream=httpx.ByteStream(body[str(request.url)]))

    refresh(transport=httpx.MockTransport(fetch))
    assert destination.is_file()
    assert reference()["hardware"]["99Z"]["end_of_support"] == "2031-02-03"
    assert models.fortios_lifecycle("fortinet", "FortiGate", "FG-99Z")["end_of_support"] == "2031-02-03"
