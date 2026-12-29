from uuid import uuid4

import pytest

from beacon.csv_import import assessment_warnings, csv_vendor
from beacon.inventory import AssetInput
from beacon.software_identity import inventory_product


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
    ("juniper", "junos os", "EX3400", "23.4R1", None),
    ("juniper", "Junos OS", "EX3400", "25.2R2", None),
    ("Juniper Networks", "Junos OS", "SRX300", "24.4R2", None),
    ("juniper", "junos os", "SRX300", "26.2R1", None),
    ("juniper", "Junos OS Evolved", "PTX10001", "24.4R2-S1.2-EVO", None),
    ("juniper", "Junos OS", "SRX300", "24.4R2-EVO", "UNSUPPORTED_VERSION_FORMAT"),
    ("juniper", "Junos OS", "EX3400", "23.4X1", "UNSUPPORTED_VERSION_FORMAT"),
    ("palo_alto", "pan-os", "PA-220", "10.1.0", None),
    ("Palo Alto Networks", "PAN-OS", "PA-220", "10.2.7-h42", None),
    ("palo_alto", "PAN-OS", "PA-440", "11.1.4", None),
    ("palo_alto", "pan-os", "PA-440", "11.1.6", None),
    ("Palo Alto Networks", "PAN-OS", "PA-440", "11.1.6-hotfix", "UNSUPPORTED_VERSION_FORMAT"),
    ("ubiquiti", "UniFi OS", "UDM-Pro", "5.1.34", None),
    ("Ubiquiti", "unifi os", "UCG-Max", "6.0.19", None),
    ("Ubiquiti Inc", "UniFi Access Points", "U6-LR", "6.7.31", None),
    ("ubiquiti", "unifi access points", "U6-LR", "6.7.63", None),
    ("ubiquiti", "UniFi Switches", "USW-Pro-24", "7.2.120", None),
    ("ubiquiti", "unifi switches", "USW-Pro-24", "7.6.11", None),
    ("ubiquiti", "UniFi Network Application", None, "10.0.1", None),
    ("ubiquiti", "UniFi OS Server", None, "5.0.19", None),
    ("ubiquiti", "UniFi Gateways", "unverified model", "3.0.1", None),
    ("ubiquiti", "UDM-Pro", "UDM-Pro", "5.1.34", None),
    ("ubiquiti", "UDM-Pro", "UCG-Max", "5.1.34", "UNSUPPORTED_SOFTWARE_QUALIFIERS"),
    ("ubiquiti", "UniFi OS", "UDM-Pro", "6.0.19-beta", "UNSUPPORTED_VERSION_FORMAT"),
    ("ubiquiti", "AirOS", None, "8.0.1", "UNSUPPORTED_SOFTWARE_FAMILY"),

])
def test_inventory_preview_uses_matcher_identity(vendor, product, model, version, warning):
    asset = AssetInput(uuid4(), "synthetic.example", vendor, product, version, model=model)
    assert [row.code for row in assessment_warnings([(2, asset)])] == ([] if warning is None else [warning])


@pytest.mark.parametrize(("vendor", "product"), [
    ("juniper", "Junos OS"), ("palo_alto", "PAN-OS"), ("ubiquiti", "UniFi OS"),
])
def test_archive_missing_version_is_not_a_supported_version_observation(vendor, product):
    asset = AssetInput(uuid4(), "synthetic.example", vendor, product, "UNKNOWN")
    assert [row.code for row in assessment_warnings([(2, asset)])] == ["UNSUPPORTED_VERSION_FORMAT"]
    assert not assessment_warnings([(2, asset)], allow_unknown_version=True)


def test_csv_vendor_exact_display_aliases_only():
    assert csv_vendor("Palo Alto Networks") == "palo_alto"
    assert csv_vendor("Juniper Networks") == "juniper"
    assert csv_vendor("Ubiquiti Inc") == "ubiquiti"
    assert csv_vendor("Palo Alto Networks other") == "Palo Alto Networks other"
