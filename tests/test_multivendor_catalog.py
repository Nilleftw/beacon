"""Synthetic source metadata and exact model/CNA scope regressions."""

import json

import pytest
from test_cvelist_experiment import raw

from beacon import cvelist, juniper_catalog, ubiquiti
from beacon.matching import AssetSoftware


def html(**fields):
    value = json.dumps(fields, ensure_ascii=False)
    return ("<script>self.__next_f.push(" + json.dumps([1, value]) + ")</script>").encode()


def product(model, records):
    return html(
        product={"heading": {"name": model}, "groups": [{"category": "firmware", "downloads": records}]}
    )


def test_unifi_exact_product_archive():
    products = [
        {"name": "UDM-Pro", "slug": "udm-pro", "productLine": "unifi", "subCategory": "CONSOLE"},
        {"name": "U6-Pro", "slug": "u6-pro", "productLine": "unifi", "subCategory": "ACCESS_POINT"},
        {"name": "USW-Flex", "slug": "usw-flex", "productLine": "unifi", "familyName": "UniFi® Switching"},
    ]
    row = {
        "name": "UniFi OS - Dream Machine Pro 5.1.15",
        "version": "5.1.15",
        "enabled": True,
        "releaseNotesUrl": "https://community.ui.com/releases/testing",
    }
    index = html(searchProducts=products)
    data = ubiquiti.build_catalog(
        index, lambda u: product("UDM-Pro", [row]) if u.endswith("udm-pro") else None
    )
    assert len(data["models"]) == 3
    assert data["releases"][0]["models"] == ["UDM-Pro"]
    assert data["unresolved_model_groups"] == ["U6-Pro", "USW-Flex"]
    with pytest.raises(ValueError):
        ubiquiti.parse_product(product("UDM-SE", [row]), "UDM-Pro", "UniFi OS")
    # Controller application never becomes a device firmware row.
    app = html(
        product={
            "heading": {"name": "UDM-Pro"},
            "groups": [
                {
                    "category": "software",
                    "downloads": [{**row, "name": "UniFi Network Application 10.1.1", "version": "10.1.1"}],
                },
            ],
        }
    )
    assert ubiquiti.parse_product(app, "UDM-Pro", "UniFi OS")[0]["models"] == []


def test_unifi_scope_does_not_confuse_console_model_or_application():
    record = cvelist.parse(
        raw(
            "UDM-Pro",
            "Ubiquiti Inc",
            versions=[{"version": "0", "lessThan": "5.1.15", "versionType": "semver", "status": "affected"}],
        )
    )
    assert cvelist.products(record) == {"ubiquiti": {"unifi os"}}

    def evaluate(product, version, model=None):
        return cvelist.evaluate(record, "ubiquiti", AssetSoftware(product, version, model=model))

    assert evaluate("unifi os", "5.1.14", "UDM-Pro").fixed_version == "5.1.15"
    assert evaluate("unifi os", "5.1.15", "UDM-Pro").state == "NOT_AFFECTED"
    assert evaluate("unifi os", "5.1.14", "UDM-SE").state == "UNKNOWN"
    assert evaluate("unifi os", "5.1.15").state == "UNKNOWN"
    assert evaluate("UDM-Pro", "5.1.14", "UDM-SE").state == "UNKNOWN"
    assert evaluate("UDM-Pro", "5.1.14").state == "AFFECTED"
    assert evaluate("UniFi Network Application", "5.1.14").state == "UNKNOWN"


def test_junos_structured_maintenance_bounds_and_qualifiers():
    rule = {"version": "23.4", "lessThan": "23.4R2-S8.13", "versionType": "custom", "status": "affected"}
    record = cvelist.parse(raw("Junos OS", "Juniper Networks", versions=[rule], solutions=[]))

    def assess(v, r=record):
        return cvelist.evaluate(r, "juniper", AssetSoftware("Junos OS", v, model="SRX300"))

    assert assess("23.4R2-S8.12").fixed_version == "23.4R2-S8.13"
    assert assess("23.4R2-S8.13").state == "NOT_AFFECTED"
    assert assess("23.4R3").state == "UNKNOWN"
    assert assess("24.2R1").state == "UNKNOWN"
    assert assess("23.4R2-S8.12-EVO").state == "UNKNOWN"
    assert assess("23.4R1").state == "AFFECTED" and assess("23.4R1").fixed_version is None
    scoped = cvelist.parse(
        raw("Junos OS", "Juniper Networks", versions=[rule], qualifiers={"platforms": ["SRX Series"]})
    )
    assert assess("23.4R2-S8.12", scoped).state == "UNKNOWN"
    for upper in ["23.4R2-S8.13, 23.4R3", "23.4*"]:
        ambiguous = cvelist.parse(raw("Junos OS", "Juniper Networks", versions=[{**rule, "lessThan": upper}]))
        assert assess("23.4R2-S8.12", ambiguous).state == "UNKNOWN"


def test_juniper_model_release_exact_and_evolved_separate():
    def row(model, software, version, eol="N"):
        return (
            f'<tr><td class="psr-product-cell" data-eol="{eol}">{model}</td>'
            f'<td><div class="psr-software-block" data-software-name="{software}">'
            f'<ul><li data-release-version="{version}" data-eol="N"></li></ul></div></td></tr>'
        )

    page = (
        '<table class="sup-release-info-table">'
        + row("SRX300", "Junos OS", "26.2R1")
        + row("SRX220", "Junos OS", "12.3R1", "Y")
        + row("ACX7020", "Junos OS Evolved", "26.2R1-EVO")
        + row("SRX Series", "Junos OS", "26.2R1")
        + "</table>"
    ).encode()
    catalog = juniper_catalog.build_catalog(page)
    assert len(catalog["models"]) == 3
    assert "SRX Series" in catalog["unresolved_model_groups"]
    assert next(r for r in catalog["releases"] if r["version"] == "26.2R1")["models"] == ["SRX300"]
    old = next(m for m in catalog["models"] if m["name"] == "SRX220")
    assert old["vendor_eol"] and "end_of_support" not in old
    assert (
        next(r for r in catalog["releases"] if r["version"] == "26.2R1-EVO")["product"] == "Junos OS Evolved"
    )
