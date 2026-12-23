from uuid import uuid4

import pytest

from fortiwatch.csv_import import assessment_warnings
from fortiwatch.inventory import AssetInput
from fortiwatch.software_identity import inventory_product


@pytest.mark.parametrize(("vendor", "label", "expected"), [
    ("Fortinet", "FortiOS", "fortios"),
    ("Fortinet", "FortiSwitchOS", "fortiswitch"),
    ("Fortinet", "FortiSwitchManager", "fortiswitchmanager"),
    ("Fortinet", "FortiManager Cloud", "fortimanager_cloud"),
    ("Fortinet", "FortiAP-W2", "fortiap_w2"),
    ("Fortinet", "FortiClientLinux", "forticlientlinux"),
    ("Fortinet", "FortiGate", "fortigate"),
    ("Fortinet", "FortiOS 7.4", "fortios 7.4"),
    ("Cisco", "Cisco IOS Software", "ios"),
    ("Cisco", "Cisco IOS XE Software", "ios_xe"),
    ("Cisco", "Cisco IOS XR Software", "cisco ios xr software"),
    ("Cisco", "ASA", "asa"),
    ("Cisco", "FTD", "ftd"),
    ("Cisco", "Meraki MX", "meraki_mx"),
    ("Cisco", "Meraki Z", "meraki_z"),
    ("Cisco", "Meraki MR", "meraki_mr"),
    ("Cisco", "Meraki MS", "meraki_ms"),
    ("Cisco", "Firepower", "firepower"),
    ("Cisco", "Cisco IOS XE Switch", "cisco ios xe switch"),
    ("Cisco", "FortiSwitchOS", "fortiswitchos"),
    ("Fortinet", "Cisco IOS XE", "cisco ios xe"),
])
def test_exact_vendor_bound_product_labels(vendor, label, expected):
    assert inventory_product(vendor, label) == expected


@pytest.mark.parametrize(("vendor", "product", "model", "version", "warning"), [
    ("Fortinet", "FortiSwitchOS", "FS-124E", "v7.4.7-build0914", None),
    ("Fortinet", "FortiSwitchOS", "FS-124E", "v7.4.7-build9999", "UNSUPPORTED_VERSION_FORMAT"),
    ("Fortinet", "FortiMail", None, "7.4.4", None),
    ("Cisco", "Cisco IOS XE", "C9300-48P", "17.09.01", None),
    ("Cisco", "Cisco IOS", None, "15.2(7)E0b", None),
    ("Cisco", "ASA", "FPR-1010", "9.20(3)4", None),
    ("Cisco", "FTD", "FPR-2110", "7.4.2", None),
    ("Cisco", "FTD", "C9300-48P", "7.4.2", "UNSUPPORTED_CISCO_FIREWALL_MODEL"),
    ("Cisco", "Meraki MX", "MX67", "17.9.4", None),
    ("Cisco", "Meraki Z", "MX67", "17.9.4", "UNSUPPORTED_SOFTWARE_QUALIFIERS"),
])
def test_inventory_preview_uses_matcher_identity(vendor, product, model, version, warning):
    asset = AssetInput(uuid4(), "synthetic.example", vendor, product, version, model=model)
    assert [row.code for row in assessment_warnings([(2, asset)])] == ([] if warning is None else [warning])
