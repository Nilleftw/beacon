"""Synthetic format-faithful public lifecycle tests; no copied vendor documents."""
# ruff: noqa: E501  # Compact synthetic HTML fixtures.

import pytest
from test_vendor_catalog import MATRIX, SITEMAP

from beacon import juniper_catalog, vendor_catalog
from beacon import network_lifecycle as life

PAN_SOFTWARE = b"""<table><tr><th>PAN-OS &amp; Panorama</th></tr>
<tr><th>Version</th><th>Release Date</th><th>End-of-Life Date</th></tr>
<tr><td></td><td></td><td>Standard Support</td><td></td><td>Extended Support</td></tr>
<tr><td>10.2</td><td>February 27, 2022</td><td>August 27, 2025</td><td></td><td>March 31, 2027^</td></tr>
<tr><td>9.0-XFR (VM-Series only)</td><td>September 19, 2019</td><td>September 19, 2020</td><td></td><td></td></tr>
</table>"""
PAN_HARDWARE = b"""<table><tr><th>End-of-Sale Product</th><th>End-of-Sale Date</th><th>End-of-Life Date</th>
<th>Resources</th><th>Last Supported OS ^</th></tr>
<tr><td>PA-220</td><td>Jan 31, 2023</td><td>Jan 31, 2028</td><td></td><td>PAN-OS 10.2 Extended Support</td></tr>
<tr><td>PAN-PA-7000-FAN</td><td>Oct 31, 2024</td><td>Oct 31, 2029</td><td></td><td>PAN-OS 11.2</td></tr>
</table>"""


def test_pan_general_and_exact_last_os_remain_separate():
    data = vendor_catalog.build_panos(MATRIX, SITEMAP, PAN_HARDWARE, software_lifecycle=PAN_SOFTWARE)
    assert data["software_lifecycle"] == [{"product": "PAN-OS", "branch": "10.2", "scope": "general",
        "source": life.PAN_SOFTWARE_URL, "release_date": "2022-02-27", "standard_support_end": "2025-08-27",
        "extended_support_end": "2027-03-31"}]
    model = next(m for m in data["models"] if m["name"] == "PA-220")
    assert model["vendor_last_supported_train"] == "10.2" and model["end_of_support"] == "2028-01-31"
    assert "PA-7000" not in {m["name"] for m in data["models"]}
    assert "end_of_support" not in next(m for m in data["releases"] if m["version"] == "10.2.7-h42")
    assert data["sources"][-1] == life.source(life.PAN_SOFTWARE_URL, PAN_SOFTWARE)
    with pytest.raises(ValueError):
        life.parse_panos_software(PAN_SOFTWARE.replace(b"Extended Support", b"Unknown"))
    with pytest.raises(ValueError):
        life.parse_panos_software(PAN_SOFTWARE.replace(b"March 31, 2027", b"March 31, 2021"))


def embedded(fragment):
    return b'<script>example = {"selector":"sw-eol-table","properties":{"htmlContent":\'' + fragment + b"'}};</script>"


JUNOS_TIMELINE = b"""<table><tr><th>Product</th><th>FRS Date</th><th>End of Engineering</th>
<th>End of Support</th><th>Release Type</th></tr>
<tr><td>Junos OS 23.4<sup>1</sup></td><td>12/26/2023</td><td>12/26/2028</td><td>06/26/2029</td><td>EEOL</td></tr>
<tr><td>Junos OS 15.1X53</td><td>06/05/2015</td><td>06/05/2018</td><td>12/05/2018</td><td>EEOL</td></tr>
<tr><td>Junos OS 15.1</td><td>01/01/2015</td><td>N/A</td><td>01/01/2019</td><td>EOL</td></tr></table>"""
JUNOS_HARDWARE = b"""<table><tr><th>SKU</th><th>EOL Announced</th><th>Last Order Date</th><th>End of Support</th></tr>
<tr><td>MX150, MX150-IR</td><td>12/31/2022</td><td>06/30/2023</td><td>06/30/2028</td></tr>
<tr><td>Selected MX240, MX480, MX960 bundles</td><td>06/30/2020</td><td>06/30/2021</td><td>06/30/2026</td></tr>
<tr><td>EX3400-24P, EX3400-48P</td><td>10/30/2026</td><td>04/30/2027</td><td>04/30/2032</td></tr>
<tr><td>MX204</td><td>06/30/2020</td><td>06/30/2021</td><td>06/30/2026</td></tr>
<tr><td>MX204</td><td>06/30/2020</td><td>06/30/2021</td><td>07/30/2026</td></tr>
</table>"""


def test_juniper_general_milestones_no_variant_or_device_guess():
    result = life.parse_juniper_software(embedded(JUNOS_TIMELINE), "Junos OS")
    assert {item["branch"] for item in result} == {"23.4", "15.1X53"}
    assert result[0]["general_end_of_support"] == "2029-06-26" and result[0]["scope"] == "general"
    evolved = JUNOS_TIMELINE.replace(b"Junos OS", b"Junos OS Evolved")
    assert life.parse_juniper_software(embedded(evolved), "Junos OS Evolved")[0]["product"] == "Junos OS Evolved"
    with pytest.raises(ValueError):
        life.parse_juniper_software(embedded(JUNOS_TIMELINE), "Junos OS Evolved")
    with pytest.raises(ValueError):
        life.parse_juniper_software(embedded(JUNOS_TIMELINE + b"\\x00"), "Junos OS")


def test_juniper_exact_hardware_model_dates_and_conflicts():
    url = life.JUNIPER_HARDWARE_URLS[0]
    dates = life.parse_juniper_hardware(embedded(JUNOS_HARDWARE), url,
                                        {"MX150", "MX480", "MX960", "EX3400", "MX204"})
    assert dates == {"MX150": {"end_of_sale": "2023-06-30", "end_of_support": "2028-06-30",
                               "support_source": url}}
    with pytest.raises(ValueError):
        life.parse_juniper_hardware(JUNOS_HARDWARE, "https://example.test/untrusted", {"MX150"})
    # Model lifecycle dates attach to the same exact Feature Explorer product/model only.
    def row(name, product, version):
        return (f'<tr><td class="psr-product-cell" data-eol="N">{name}</td>'
                f'<td><div class="psr-software-block" data-software-name="{product}">'
                f'<li data-release-version="{version}" data-eol="N"></li></div></td></tr>')
    feature = ('<table class="sup-release-info-table">' + row("SRX300", "Junos OS", "23.4R1")
               + row("MX150", "Junos OS", "23.4R1") + row("ACX7020", "Junos OS Evolved", "26.2R1-EVO")
               + "</table>").encode()
    result = juniper_catalog.build_catalog(feature, hardware_lifecycle={url: embedded(JUNOS_HARDWARE)},
                                           software_lifecycle={"Junos OS": embedded(JUNOS_TIMELINE)})
    models = {item["name"]: item for item in result["models"]}
    assert models["MX150"]["end_of_support"] == "2028-06-30"
    assert "end_of_support" not in models["SRX300"]
    assert len(result["software_lifecycle"]) == 2


UNIFI = b"""<table><tr><td>Model / SKU</td><td>Status</td><td>Suggested Upgrade Path</td></tr>
<tr><td>UAP-AC</td><td>Legacy</td><td rowspan="3">Visit our UniFi WiFi page.</td></tr>
<tr><td>UAP-Pro</td><td>Legacy</td></tr><tr><td>UAP (v1+v2)</td><td>Legacy</td></tr>
<tr><td>US-L2-24-POE</td><td>Vintage</td><td>Visit our UniFi Switching page.</td></tr>
<tr><td>UVC-G3-Pro</td><td>Vintage</td><td>Visit our UniFi Camera Security page.</td></tr>
<tr><td>USG</td><td>Legacy</td><td>Visit our UniFi Cloud Gateways or CloudKeys &amp; Gateways page.</td></tr>
</table>"""


def test_unifi_lifecycle_only_models_no_guessed_release_or_group_scope():
    catalog = {"models": [{"name": "USG", "product": "UniFi Gateways", "compatibility_known": True,
                           "release_count": 2}, {"name": "US-L2-24-POE", "product": "UniFi Switches",
                           "compatibility_known": True, "release_count": 3}], "sources": []}
    life.merge_unifi_lifecycle(catalog, UNIFI)
    models = {item["name"]: item for item in catalog["models"]}
    assert set(models) == {"USG", "US-L2-24-POE", "UAP-AC", "UAP-Pro"}
    assert models["USG"]["vendor_lifecycle"] == "legacy" and models["USG"]["release_count"] == 2
    assert models["US-L2-24-POE"]["vendor_lifecycle"] == "vintage"
    assert not models["UAP-Pro"]["compatibility_known"] and models["UAP-Pro"]["release_count"] == 0
    assert "end_of_support" not in models["UAP-Pro"] and "end_of_support" not in models["US-L2-24-POE"]
    assert catalog["sources"] == [life.source(life.UI_LIFECYCLE_URL, UNIFI)]
    assert set(catalog["unresolved_model_groups"]) == {"UAP-AC", "UAP-Pro"}
    selected = {"models": [], "sources": []}
    life.merge_unifi_lifecycle(selected, UNIFI, lambda family: family == "UniFi Switches")
    assert [row["name"] for row in selected["models"]] == ["US-L2-24-POE"]
    with pytest.raises(ValueError):
        life.parse_unifi_lifecycle(UNIFI.replace(b'rowspan="3"', b'rowspan="2"'))


def test_unifi_lifecycle_article_json_exact_identity_and_provenance():
    import json
    from copy import deepcopy
    article = {"id": 1500001268521, "locale": "en-us",
               "html_url": life.UI_LIFECYCLE_URL, "title": "Ubiquiti's Vintage and Legacy Products",
               "draft": False, "body": UNIFI.decode()}
    initial = {"models": [], "sources": [], "limitations": [], "unresolved_model_groups": []}
    raw = json.dumps({"article": article}).encode()
    catalog = deepcopy(initial)
    life.merge_unifi_lifecycle_article(catalog, raw)
    assert catalog["lifecycle_refresh_state"] == "verified"
    assert catalog["sources"] == [life.source(life.UI_LIFECYCLE_API, raw)]
    assert all(row["support_source"] == life.UI_LIFECYCLE_URL for row in catalog["models"])
    assert all("lifecycle_retained" not in row for row in catalog["models"])
    for key, wrong in (("id",1),("locale","sv"),("html_url","https://example.invalid"),
                       ("title","other"),("draft",True),("body","<html/>")):
        bad = deepcopy(initial)
        with pytest.raises(ValueError):
            life.merge_unifi_lifecycle_article(bad, json.dumps({"article": {**article, key: wrong}}).encode())
        assert bad == initial


def test_unifi_lifecycle_retention_exact_scope_without_old_release_pairs():
    from copy import deepcopy
    prior = {"models": [
        {"name": "UAP-Pro", "product": "UniFi Access Points", "vendor_lifecycle": "legacy",
         "support_source": life.UI_LIFECYCLE_URL, "compatibility_known": True, "release_count": 8},
        {"name": "UAP-AC", "product": "UniFi Access Points", "vendor_lifecycle": "legacy",
         "support_source": life.UI_LIFECYCLE_URL, "compatibility_known": True, "release_count": 6},
        {"name": "US-8", "product": "UniFi Switches", "vendor_lifecycle": "vintage",
         "support_source": life.UI_LIFECYCLE_URL, "compatibility_known": True, "release_count": 4}],
        "sources": [life.source(life.UI_LIFECYCLE_URL, UNIFI)]}
    initial = {"lifecycle_refresh_state": "failed", "models": [
        {"name": "UAP-Pro", "product": "UniFi Access Points", "compatibility_known": True, "release_count": 2},
        {"name": "UAP-Pro-2", "product": "UniFi Access Points", "compatibility_known": False, "release_count": 0}],
        "sources": [], "releases": [{"version": "6.0.0"}], "unresolved_model_groups": []}
    def selected(family):
        return family == "UniFi Access Points"
    result = deepcopy(initial)
    life.retain_unifi_lifecycle(result, prior, selected)
    models = {row["name"]: row for row in result["models"]}
    assert models["UAP-Pro"]["release_count"] == 2 and models["UAP-Pro"]["lifecycle_retained"]
    assert models["UAP-AC"]["release_count"] == 0 and not models["UAP-AC"]["compatibility_known"]
    assert models["UAP-AC"]["lifecycle_retained"]
    assert "vendor_lifecycle" not in models["UAP-Pro-2"] and "US-8" not in models
    assert result["releases"] == initial["releases"] and result["sources"] == prior["sources"]
    assert result["unresolved_model_groups"] == ["UAP-AC"]
    no_prior = deepcopy(initial)
    life.retain_unifi_lifecycle(no_prior, None, selected)
    assert no_prior == initial
    recovered = deepcopy(initial)
    recovered["lifecycle_refresh_state"] = "verified"
    life.retain_unifi_lifecycle(recovered, prior, selected)
    assert recovered["models"] == initial["models"] and not recovered["sources"]
