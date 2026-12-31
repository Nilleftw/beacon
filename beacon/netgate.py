"""Conservative, edition-specific pfSense CNA comparison.

CE and Plus release numbers are different namespaces. A version alone does not
establish product edition, patch installation, package presence, or hardware
compatibility. The announced unified future release is not evaluated here.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

PRODUCTS = {"pfsense ce": "pfSense CE", "pfsense plus": "pfSense Plus"}
PRODUCT_ALIASES = {
    "pfsense ce": "pfsense ce",
    "pfsense ce software": "pfsense ce",
    "pfsense community edition": "pfsense ce",
    "pfsense community edition software": "pfsense ce",
    "pfsense plus": "pfsense plus",
    "pfsense plus software": "pfsense plus",
}
# Historical CE releases sometimes omitted the zero patch component. Current
# release notes explicitly require three components; accept the older shapes
# only for their documented legacy branches.
CE = re.compile(r"([12])\.(0|[1-9][0-9]?)(?:\.(0|[1-9][0-9]{0,2}))?(?:-p([1-9][0-9]{0,2}))?")
PLUS = re.compile(r"(2[1-6])\.(0[1-9]|1[0-2])(?:\.(0|[1-9][0-9]{0,2})|-p([1-9][0-9]{0,2}))?")
ADVISORY_PATH = re.compile(r"/downloads/pfSense-SA-[0-9]{2}_[0-9]{2}\.[a-zA-Z0-9_-]+\.asc")


def product(value: object) -> str | None:
    return PRODUCT_ALIASES.get(value.casefold()) if isinstance(value, str) else None


def version(family: str, value: object) -> tuple[int, int, int, int] | None:
    """Return a numeric stable-release key only within one declared edition."""
    if not isinstance(value, str):
        return None
    # Netgate's stable releases are displayed with and without -RELEASE.
    raw = value.removesuffix("-RELEASE")
    edition = product(family)
    if edition == "pfsense ce" and (m := CE.fullmatch(raw)):
        major, minor = int(m[1]), int(m[2])
        if m[3] is None and (major, minor) > (2, 4):
            return None
        return major, minor, int(m[3] or 0), int(m[4] or 0)
    if edition == "pfsense plus" and (m := PLUS.fullmatch(raw)):
        year, month = int(m[1]), int(m[2])
        # 26.10 is officially announced as a future unified release, not Plus.
        if (year, month) >= (26, 10):
            return None
        if m[4] and (year, month) != (21, 2):
            return None
        return year, month, int(m[3] or 0), int(m[4] or 0)
    return None


def official_advisory_url(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 400:
        return None
    parsed = urlsplit(value)
    return value if (parsed.scheme == "https" and parsed.netloc == "docs.netgate.com"
                     and ADVISORY_PATH.fullmatch(parsed.path) and not parsed.query
                     and not parsed.fragment) else None


def qualified(row: dict[str, Any]) -> bool:
    """A named package/component, platform or unrelated repo is not OS evidence."""
    return any(row.get(key) for key in (
        "packageName", "packageURL", "collectionURL", "repo", "platforms", "modules", "programFiles",
        "programRoutines", "cpes", "cpe"))


def match(family: str, rule: dict[str, Any], installed: str) -> tuple[str, str | None] | None:
    """Only exact versions and explicit bounded ranges. No upgrade inferred.

    Return a matched status, no match, or unknown for a malformed comparison.
    Even where an exclusive endpoint is specified, it need not be a verified
    vendor fix (the CNA may not declare it unaffected); no fixed release is
    invented here.
    """
    unknown = ("unknown", None)
    actual = version(family, installed)
    start, status = rule.get("version"), rule.get("status")
    if (actual is None or status not in ("affected", "unaffected", "unknown")
            or not isinstance(start, str) or rule.get("changes")
            or rule.keys() - {"version", "status", "versionType", "lessThan", "lessThanOrEqual", "changes"}):
        return unknown
    exclusive, inclusive = "lessThan" in rule, "lessThanOrEqual" in rule
    comparator = rule.get("versionType")
    allowed = {None, "custom", "semver"} if product(family) == "pfsense ce" else {None, "custom"}
    if comparator not in allowed or exclusive and inclusive:
        return unknown
    if not exclusive and not inclusive:
        lower = version(family, start)
        if lower is None:
            return unknown
        return (status, None) if actual == lower else None
    if comparator is None:
        return unknown
    lower = (0, 0, 0, 0) if start == "0" else version(family, start)
    end = version(family, rule.get("lessThan" if exclusive else "lessThanOrEqual"))
    if lower is None or end is None or lower > end or exclusive and lower == end:
        return unknown
    if actual < lower or actual > end or exclusive and actual == end:
        return None
    return status, None


def explicit_default(family: str, row: dict[str, Any], installed: str) -> bool:
    """A CNA explicit unaffected default is usable only with one clean [0,floor) range.

    Generic pfSense or package-qualified rows must not call this helper. It
    does not establish a hardware-specific first fixed release.
    """
    if (product(row.get("product")) != product(family) or qualified(row)
            or row.get("defaultStatus") != "unaffected"):
        return False
    rules = row.get("versions")
    if not isinstance(rules, list) or len(rules) != 1 or not isinstance(rule := rules[0], dict):
        return False
    if rule.get("version") != "0" or rule.get("status") != "affected" or "lessThan" not in rule:
        return False
    actual, end = version(family, installed), version(family, rule["lessThan"])
    return bool(actual is not None and end is not None and actual >= end
                and match(family, rule, installed) is None)
