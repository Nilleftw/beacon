"""One inventory identity contract for Python and PostgreSQL; raw values stay stored."""

from sqlalchemy import ColumnElement, SQLColumnExpression, String, case, func

from beacon.cisco_discovery import IOS_XE_FAMILY, MERAKI_MR_FAMILY, MERAKI_MX_FAMILY
from beacon.cisco_firewall import FIREWALL_PRODUCTS
from beacon.fortinet import INSTALLED_PRODUCT_ALIASES, PRODUCTS
from beacon.ubiquiti import PRODUCT_ALIASES

_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_LOWER = "abcdefghijklmnopqrstuvwxyz"
_ASCII_FOLD = str.maketrans(_UPPER, _LOWER)
_FORTINET_LABELS = {
    **{label.translate(_ASCII_FOLD): family for label, (family, platform) in PRODUCTS.items()
       if platform is None},
    **INSTALLED_PRODUCT_ALIASES,
}
_CISCO_LABELS = {
    "cisco aireos": "aireos",
    "cisco wlc aireos": "aireos",
    "cisco wireless lan controller (wlc)": "aireos",
    "cisco wireless lan controller (wlc) aireos software": "aireos",
    "cisco ise": "ise",
    "cisco identity services engine": "ise",
    "cisco identity services engine software": "ise",
    "identity services engine": "ise",
    IOS_XE_FAMILY.translate(_ASCII_FOLD): "ios_xe",
    "cisco ios xe": "ios_xe",
    "ios xe": "ios_xe",
    "cisco ios": "ios",
    "cisco ios software": "ios",
    **{label.translate(_ASCII_FOLD): family for family, label in FIREWALL_PRODUCTS.items()},
    MERAKI_MX_FAMILY.translate(_ASCII_FOLD): "meraki_mx",
    MERAKI_MR_FAMILY.translate(_ASCII_FOLD): "meraki_mr",
    "meraki mx": "meraki_mx",
    "meraki z": "meraki_z",
    "meraki mr": "meraki_mr",
    "meraki ms": "meraki_ms",
}
_LABELS = {"fortinet": _FORTINET_LABELS, "cisco": _CISCO_LABELS, "ubiquiti": PRODUCT_ALIASES,
           "hpe": {"hpe networking aos-cx": "aos-cx", "hpe aruba networking aos-cx": "aos-cx",
                   "arubaos-cx": "aos-cx", "aos-switch": "aos-s", "aos-switch (aos-s)": "aos-s",
                   "arubaos-switch": "aos-s", "hpe networking aos-switch (aos-s)": "aos-s"},
           "mikrotik": {"mikrotik routeros": "routeros"},
           "netgate": {"pfsense community edition": "pfsense ce"}}


def inventory_vendor(raw: str) -> str:
    return raw.translate(_ASCII_FOLD)


def inventory_product(vendor: str, raw: str) -> str:
    folded = raw.translate(_ASCII_FOLD)
    return _LABELS.get(inventory_vendor(vendor), {}).get(folded, folded)


def inventory_vendor_sql(value: SQLColumnExpression[str]) -> ColumnElement[str]:
    return func.translate(value, _UPPER, _LOWER, type_=String())


def inventory_product_sql(
    vendor: SQLColumnExpression[str], value: SQLColumnExpression[str],
) -> ColumnElement[str]:
    folded = inventory_vendor_sql(value)
    return case(
        *((vendor == name, case(labels, value=folded, else_=folded)) for name, labels in _LABELS.items()),
        else_=folded,
    )
