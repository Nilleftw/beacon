"""Discovery can expand independently of software applicability rules."""

import pytest

from fortiwatch.cisco_discovery import (
    IOS_FAMILY,
    IOS_XE_FAMILY,
    MERAKI_MR_FAMILY,
    MERAKI_MX_FAMILY,
    lists_cisco_families,
)

ASA = "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software"
FTD = "Cisco Secure Firewall Threat Defense (FTD) Software"
SUPPORTED = frozenset({IOS_FAMILY, IOS_XE_FAMILY, ASA, FTD, MERAKI_MX_FAMILY, MERAKI_MR_FAMILY})


def document(name, *, vendor="Cisco", category="product_family"):
    return {"product_tree": {"branches": [{"category": "vendor", "name": vendor,
        "branches": [{"category": category, "name": name}]}]}}


@pytest.mark.parametrize("family", [IOS_FAMILY, IOS_XE_FAMILY, ASA, FTD, MERAKI_MX_FAMILY, MERAKI_MR_FAMILY])
def test_exact_reviewed_labels_are_discoverable(family):
    assert lists_cisco_families(document(family), SUPPORTED)
    assert lists_cisco_families(document(family), frozenset({IOS_XE_FAMILY})) == (family == IOS_XE_FAMILY)


@pytest.mark.parametrize("value", ["Cisco ASA Software", "Cisco IOS Software", "Cisco Meraki MR Firmware",
                                  ASA.lower(), [ASA], None])
def test_unverified_or_malformed_labels_are_not_discovered(value):
    assert not lists_cisco_families(document(value), SUPPORTED)


def test_wrong_vendor_category_or_structure_is_not_discovered():
    assert not lists_cisco_families(document(ASA, vendor="Other"), SUPPORTED)
    assert not lists_cisco_families(document(ASA, category="product_name"), SUPPORTED)
    assert not lists_cisco_families({"product_tree": {"branches": {}}}, SUPPORTED)
    assert not lists_cisco_families(None, SUPPORTED)
