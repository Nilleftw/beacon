"""Exact Cisco product-family discovery; not an applicability assessment."""

AIREOS_FAMILY = "Cisco Wireless LAN Controller (WLC)"
ISE_FAMILY = "Cisco Identity Services Engine Software"
IOS_FAMILY = "IOS"
IOS_XE_FAMILY = "Cisco IOS XE Software"
MERAKI_MX_FAMILY = "Cisco Meraki MX Firmware"
MERAKI_MR_FAMILY = "Cisco Meraki MR Wireless Access Points Software"


def lists_cisco_families(document: object, families: frozenset[str]) -> bool:
    """Recognize only direct product-family children of the exact Cisco vendor."""
    tree = document.get("product_tree") if isinstance(document, dict) else None
    vendors = tree.get("branches") if isinstance(tree, dict) else None
    if not isinstance(vendors, list):
        return False
    for vendor in vendors:
        if (not isinstance(vendor, dict) or vendor.get("category") != "vendor"
            or vendor.get("name") != "Cisco"):
            continue
        children = vendor.get("branches")
        if isinstance(children, list) and any(
            isinstance(item, dict) and item.get("category") == "product_family"
            and isinstance(name := item.get("name"), str) and name in families
            for item in children
        ):
            return True
    return False
