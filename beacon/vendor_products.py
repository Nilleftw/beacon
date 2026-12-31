"""Conservative product selection for new evidence only, never applicability.

None means all present and future verified products; unknown/incomplete evidence
is retained, and already tracked advisories continue receiving corrections.
"""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import Connection, text

from beacon.cisco_discovery import (
    AIREOS_FAMILY,
    IOS_FAMILY,
    IOS_XE_FAMILY,
    ISE_FAMILY,
    MERAKI_MR_FAMILY,
    MERAKI_MX_FAMILY,
)
from beacon.cisco_firewall import FIREWALL_PRODUCTS
from beacon.fortinet import PRODUCTS as FORTINET
from beacon.fortinet import no_duplicate_keys
from beacon.software_identity import inventory_product
from beacon.ubiquiti import FAMILIES
from beacon.windows import PRODUCTS as WINDOWS

PRODUCTS = {
    "fortinet": {**{family: name for name, (family, platform) in FORTINET.items()
                    if platform is None}, "forticlient": "FortiClient",
                 "forticlient_ems": "FortiClient EMS"},
    "cisco": {"ios": "Cisco IOS", "ios_xe": "Cisco IOS XE", "asa": "Cisco ASA",
              "ftd": "Cisco FTD", "ise": "Cisco ISE", "aireos": "Cisco AireOS",
              "meraki_mx": "Meraki MX", "meraki_z": "Meraki Z", "meraki_mr": "Meraki MR",
              "meraki_ms": "Meraki MS"},
    "microsoft": WINDOWS,
    "palo_alto": {"pan-os": "PAN-OS"},
    "juniper": {"junos os": "Junos OS", "junos os evolved": "Junos OS Evolved",
                "junos space": "Junos Space"},
    "ubiquiti": {family.casefold(): family for family in FAMILIES},
    "hpe": {"aos-cx": "AOS-CX", "aos-s": "AOS-Switch (AOS-S)"},
    "mikrotik": {"routeros": "RouterOS"},
    "netgate": {"pfsense ce": "pfSense CE", "pfsense plus": "pfSense Plus"},
}

# The catalog key is not always an inventory or advisory product identity.
NATIVE_CATALOG_PRODUCTS = {"fortios": "fortios", "fortiswitch": "fortiswitch", "fortiap": "fortiap",
                           "fortiap-w2": "fortiap_w2", "fortimanager": "fortimanager",
                           "fortianalyzer": "fortianalyzer", "forticlient-ems": "forticlient_ems",
                           "fortiauthenticator": "fortiauthenticator", "fortimail": "fortimail",
                           "fortiproxy": "fortiproxy", "fortiweb": "fortiweb",
                           "fortiadc": "fortiadc", "fortipam": "fortipam",
                           "fortideceptor": "fortideceptor", "cisco-asa": "asa",
                           "cisco-ftd": "ftd", "cisco-ise": "ise",
                           "cisco-ios": "ios", "cisco-iosxe": "ios_xe",
                           "cisco-meraki-mx": "meraki_mx", "cisco-meraki-z": "meraki_z",
                           "cisco-meraki-mr": "meraki_mr", "cisco-meraki-ms": "meraki_ms"}


CatalogKind = Literal["firmware", "software", "none"]


def catalog_kind(vendor: str, product: str) -> CatalogKind:
    """Only advertise release adapters that actually cover this identity."""
    if vendor in {"fortinet", "cisco"}:
        supported = {identity for key, identity in NATIVE_CATALOG_PRODUCTS.items()
                     if key.startswith("cisco-") == (vendor == "cisco")}
        if product in supported:
            return "software" if product in {"forticlient_ems", "ise"} else "firmware"
    if vendor == "palo_alto" and product == "pan-os" or (
        vendor == "juniper" and product in {"junos os", "junos os evolved"}
    ):
        return "firmware"
    if (vendor == "mikrotik" and product == "routeros") or (vendor == "hpe" and product == "aos-cx"):
        return "firmware"
    if vendor == "netgate" and product in {"pfsense ce", "pfsense plus"}:
        return "software"
    if vendor == "ubiquiti":
        if product in {"unifi network application", "unifi os server"}:
            return "software"
        if product in {"unifi os", "unifi access points", "unifi switches", "unifi gateways",
                       "unifi protect cameras", "edgerouter"}:
            return "firmware"
    return "none"


def canonical(vendor: str, product: str) -> str:
    value = inventory_product(vendor, product)
    if vendor == "fortinet" and value in {"forticlient ems", "forticlientems"}:
        return "forticlient_ems"
    return value


@dataclass(frozen=True)
class ProductPolicy:
    products: frozenset[str] | None
    generation: int = 0
    excluded: frozenset[str] | None = None

    @classmethod
    def resolve(cls, vendor: str, products: list[str] | None, generation: int,
                excluded: list[str] | None) -> "ProductPolicy":
        # Resolve against this build's registry, never an inventory or a catalog snapshot.
        if excluded:
            return cls(frozenset(PRODUCTS[vendor]).difference(excluded), generation, frozenset(excluded))
        return cls(None if products is None else frozenset(products), generation)

    def includes(self, vendor: str, products: Iterable[str], *, complete: bool = True) -> bool:
        if self.products is None:
            return True
        scope = {canonical(vendor, product) for product in products}
        return (not complete or not scope or not scope <= PRODUCTS[vendor].keys()
                or bool(scope & self.products))

    def catalog_includes(self, vendor: str, product: str) -> bool:
        return self.products is None or canonical(vendor, product) in self.products


def policy(connection: Connection, vendor: str) -> ProductPolicy:
    if vendor not in PRODUCTS:
        return ProductPolicy(None)
    row = connection.execute(text(
        "SELECT products,generation,excluded_products FROM vendor_product_settings WHERE vendor=:vendor"
    ), {"vendor": vendor}).one()
    return ProductPolicy.resolve(vendor, row.products, row.generation, row.excluded_products)


def all_policies(connection: Connection) -> dict[str, ProductPolicy]:
    rows = connection.execute(text(
        "SELECT vendor,products,generation,excluded_products FROM vendor_product_settings"
    ))
    return {row.vendor: ProductPolicy.resolve(row.vendor, row.products, row.generation, row.excluded_products)
            for row in rows}


def validate(vendor: str, selected: list[str] | None) -> list[str] | None:
    if vendor not in PRODUCTS:
        raise ValueError("Unsupported vendor")
    if selected is None:
        return None
    if (not selected or len(selected) > 64 or len(selected) != len(set(selected))
            or not set(selected) <= PRODUCTS[vendor].keys()):
        raise ValueError("Select known product identities or all products")
    return sorted(selected)


def tracked(connection: Connection, vendor: str, advisory_id: str) -> bool:
    return bool(connection.scalar(text(
        "SELECT EXISTS(SELECT FROM advisories WHERE vendor=:vendor AND vendor_advisory_id=:id)"
    ), {"vendor": vendor, "id": advisory_id}))


def _declared_tree_families(doc: dict[str, Any], *, owner: set[str], family_kind: set[str],
                            aliases: dict[str, set[str]]) -> set[str] | None:
    """Only direct, exact vendor-declared families; other tree shapes are ambiguous."""
    tree = doc.get("product_tree")
    if not isinstance(tree, dict) or set(tree) != {"branches"}:
        return None
    roots = tree["branches"]
    if not isinstance(roots, list) or not roots:
        return None
    products: set[str] = set()
    for root in roots:
        if (not isinstance(root, dict) or root.get("category") != "vendor"
                or root.get("name") not in owner or set(root) - {"category", "name", "branches"}):
            return None
        families = root.get("branches")
        if not isinstance(families, list) or not families:
            return None
        for branch in families:
            if (not isinstance(branch, dict) or branch.get("category") not in family_kind
                    or not isinstance(name := branch.get("name"), str) or name not in aliases):
                return None
            products.update(aliases[name])
    return products or None


def declared_fortinet_scope(raw: bytes) -> set[str] | None:
    """Routing from source-declared product tree, not parsed version rules or a negative safety verdict."""
    try:
        doc = json.loads(raw, object_pairs_hook=no_duplicate_keys)
        aliases = {key: {value[0]} for key, value in FORTINET.items()}
        aliases["FortiClient EMS"] = {"forticlient_ems"}
        return _declared_tree_families(doc, owner={"Fortinet PSIRT", "Fortinet"},
                                       family_kind={"product", "product_name"}, aliases=aliases)
    except (ValueError, TypeError, RecursionError, AttributeError):
        return None


def declared_cisco_scope(raw: bytes) -> set[str] | None:
    try:
        doc = json.loads(raw, object_pairs_hook=no_duplicate_keys)
        aliases = {IOS_FAMILY: {"ios"}, IOS_XE_FAMILY: {"ios_xe"}, ISE_FAMILY: {"ise"},
                   AIREOS_FAMILY: {"aireos"}, MERAKI_MX_FAMILY: {"meraki_mx", "meraki_z"},
                   MERAKI_MR_FAMILY: {"meraki_mr"}, **{label: {key}
                   for key, label in FIREWALL_PRODUCTS.items()}}
        return _declared_tree_families(doc, owner={"Cisco"}, family_kind={"product_family"}, aliases=aliases)
    except (ValueError, TypeError, RecursionError, AttributeError):
        return None


def with_explicit_mentions(vendor: str, scope: set[str], raw: bytes) -> set[str]:
    """Retain possible selected scope mentioned explicitly in text; never infer a fix."""
    labels = {name.casefold(): key for key, name in PRODUCTS[vendor].items()}
    if vendor == "fortinet":
        labels["fortigate"] = "fortios"
    text = raw.decode("utf-8", errors="replace").casefold()
    # Longest exact phrase first so IOS XE is not mistaken for IOS.
    pattern = r"(?<![\w])(?:" + "|".join(re.escape(name) for name in sorted(
        labels, key=len, reverse=True)) + r")(?![\w])"
    return scope | {labels[match.group()] for match in re.finditer(pattern, text)}
