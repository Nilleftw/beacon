"""Synthetic source-table controls for the reviewed HPE catalog."""
import pytest

from beacon import hpe_catalog as hpe
from beacon.vendor_products import ProductPolicy, catalog_kind
from tools import vendor_catalog_worker as worker
from tools.cvelist_lab import SourcePaused


def table(rows):
    return '<table>'+''.join('<tr>'+''.join(f'<td>{x}</td>' for x in row)+'</tr>' for row in rows)+'</table>'


def scoped(rows):
    return (table(rows)+table([[hpe.SCOPE]])).encode()


HEAD = ["Product Number", "Product Name", "Minimum Software Version"]
MODELS = [
    HEAD, ["JL665A", "Aruba 6300F Switch", "10.04.0001"],
    ["JL666A", "Aruba 6300F Switch", "10.04.0001"],
    ["S4P42A", "Aruba 6300M Sw", "10.16.1006"],
    ["S0G02A", "Aruba 6300M Switch Bundle", "10.14.0001"],
    ["R0X31A", "Aruba 6400 Management Module", "10.04.1000"],
    ["S9Z99A", "Aruba 6300F Switch", "10.04.0001"],
]


def fixtures():
    pages = []
    for branch in hpe.PAGES:
        raw = scoped(MODELS)
        if branch == 19:
            raw = table([HEAD, ["S9Z98A", "CX255x Switch", "10.19.0001"]]).encode()+raw
        date = "01/01/2024" if branch == 13 else "01 January 2024"
        pages.extend([raw, scoped([
            ["Version number", "Release date", "Remarks"],
            [f"10.{branch}.1005", date, hpe.RELEASE_REMARK],
            [f"10.{branch}.1006", date, hpe.RELEASE_REMARK],
            [f"10.{branch}.0001", date, "Initial release."],
        ])])
    return pages


def test_catalog_exact_sku_branch_floor_and_missing_evidence(monkeypatch):
    monkeypatch.setattr(hpe, "REQUIRED_MODELS", {b: {"JL665A", "JL666A", "S4P42A"} for b in hpe.PAGES})
    monkeypatch.setattr(hpe, "REQUIRED_PATCHES", {b: "1005 1006" for b in hpe.PAGES})
    catalog = hpe.build_catalog(*fixtures())
    assert len(catalog["sources"]) == 14
    assert {m["name"] for m in catalog["models"]} == {"JL665A", "JL666A", "S4P42A"}
    rows = {r["version"]: r for r in catalog["releases"]}
    assert "S4P42A" not in rows["10.16.1005"]["models"]
    assert "S4P42A" in rows["10.16.1006"]["models"]
    assert "S4P42A" not in rows["10.15.1006"]["models"]
    assert "10.14.0001" not in rows
    assert rows["10.16.1006"]["compatibility_source"] == hpe.URLS[6]
    assert all(r["source"].endswith(".html") for r in rows.values())
    assert all("hardware_eol" not in m for m in catalog["models"])


@pytest.mark.parametrize("mutate", [
    lambda page: page.replace(b"6300/6300L/6400", b"Other"),
    lambda page: page.replace(b"6300M Sw", b"6400 Spare Chassis"),
    lambda page: page.replace(b"10.16.1006", b"10.16.xxxx"),
])
def test_bad_public_table_rejected(mutate):
    with pytest.raises(ValueError):
        hpe.parse_models(mutate(scoped(MODELS)), 16)


def test_wrong_release_branch_rejected():
    with pytest.raises(ValueError):
        hpe.parse_releases(fixtures()[1].replace(b"10.13.1005", b"10.14.1005"), 13)


def test_advisory_only_selection_never_fetches_catalog(monkeypatch):
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
    assert catalog_kind("hpe", "aos-cx") == "firmware"
    assert catalog_kind("hpe", "aos-s") == "none"
    monkeypatch.setattr(worker, "fetch", lambda *_: pytest.fail("unexpected fetch"))
    with pytest.raises(SourcePaused):
        worker.retrieve("hpe", selection=ProductPolicy(frozenset({"aos-s"})))


def test_missing_reviewed_coverage_rejected():
    with pytest.raises(ValueError, match="Incomplete reviewed HPE source coverage"):
        hpe.build_catalog(*fixtures())
