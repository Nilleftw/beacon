"""Conservative structured Junos CNA comparison, distinct from hardware catalogs."""

from __future__ import annotations

import re
from typing import Any

# Service-release respins stay part of the version; never interpret an X/F
# train or an EVO suffix as an ordinary R release.
SHAPE = re.compile(r"(\d{1,2})\.(\d{1,2})R(\d{1,2})(?:-S(\d{1,3})(?:\.(\d{1,5}))?)?(?:-EVO)?")
BRANCH = re.compile(r"(\d{1,2})\.(\d{1,2})")
HARDWARE = re.compile(
    r"\b(?:ACX|EX|MX|QFX|SRX|PTX|NFX|M|T|LN|OCX)\s*(?:\d|Series\b|\b)|\bv(?:MX|SRX)\b", re.I
)


def key(value: object) -> tuple[int, int, int, int, int] | None:
    m = SHAPE.fullmatch(value) if isinstance(value, str) else None
    if not m:
        return None
    return tuple(int(x or 0) for x in m.groups())  # type: ignore[return-value]


def hardware_qualified(cna: dict[str, Any]) -> bool:
    # Juniper sometimes omits a specific hardware limitation from platforms.
    # Retain Unknown where title or prose names a series/model. Do not infer
    # applicability by string matching that prose against the inventory.
    title = cna.get("title")
    descriptions = cna.get("descriptions", [])
    text = [title] if isinstance(title, str) else []
    if isinstance(descriptions, list):
        text += [d["value"] for d in descriptions if isinstance(d, dict) and isinstance(d.get("value"), str)]
    return any(HARDWARE.search(value) for value in text)


def future_fix(cna: dict[str, Any]) -> bool:
    return any(
        isinstance(row, dict) and "future release" in str(row.get("value", "")).casefold()
        for row in cna.get("solutions", [])
    )


def _bound(value: object, version: str) -> tuple[int, int, int, int, int] | None:
    # Some CNA Evolved rows omit -EVO on the bounds while explicitly naming
    # the product. Only strip the suffix when the inventory is also EVO.
    if isinstance(value, str) and value.endswith("-EVO") and not version.endswith("-EVO"):
        return None
    return key(value)


def match(rule: dict[str, Any], version: str) -> tuple[str, str | None] | None:
    actual = key(version)
    start, status = rule.get("version"), rule.get("status")
    if actual is None or status not in {"affected", "unaffected", "unknown"} or not isinstance(start, str):
        return ("unknown", None)
    if rule.get("changes"):
        return ("unknown", None)
    exclusive, inclusive = "lessThan" in rule, "lessThanOrEqual" in rule
    if not exclusive and not inclusive:
        lower = _bound(start, version)
        if lower is None:
            return ("unknown", None)
        return (status, None) if lower == actual else None
    if exclusive and inclusive or rule.get("versionType") not in {"semver", "custom"}:
        return ("unknown", None)
    bound = rule.get("lessThan" if exclusive else "lessThanOrEqual")
    upper = _bound(bound, version)
    branch = BRANCH.fullmatch(start)
    lower = _bound(start, version)
    lower_key = (int(branch[1]), int(branch[2]), 0, 0, 0) if branch else lower
    # Valid, unambiguous other branch: skip. Never extrapolate '0' across
    # branches or interpret comma-separated maintenance alternatives.
    if start != "0" and lower_key is not None and lower_key[:2] != actual[:2]:
        return None
    if upper is None:
        return ("unknown", None)
    if actual[:2] != upper[:2]:
        return None if start == "0" else ("unknown", None)
    if start == "0":
        lower_key = (upper[0], upper[1], 0, 0, 0)
    if (
        lower_key is None
        or lower_key[:2] != upper[:2]
        or lower_key > upper
        or exclusive
        and lower_key == upper
    ):
        return ("unknown", None)
    if actual < lower_key or actual > upper or (exclusive and actual == upper):
        return None
    # Affected interval is structured evidence. A fix in another maintenance
    # release is not confirmed as usable on this installation.
    fixed = str(bound) if status == "affected" and exclusive and actual[:3] == upper[:3] else None
    if fixed and version.endswith("-EVO") and not fixed.endswith("-EVO"):
        fixed += "-EVO"
    return status, fixed


def explicit_default(row: dict[str, Any], version: str) -> bool:
    """Only explicit default after a same-maintenance exclusive bound."""
    actual = key(version)
    if actual is None or row.get("defaultStatus") != "unaffected":
        return False
    rules = row.get("versions", [])
    floors = []
    for rule in rules:
        if not isinstance(rule, dict) or match(rule, version) is not None:
            return False
        upper = _bound(rule.get("lessThan"), version)
        if upper is not None and actual[:3] == upper[:3] and rule.get("status") == "affected":
            if rule.get("changes") or rule.get("versionType") not in {"semver", "custom"}:
                return False
            start = rule.get("version")
            prefix = BRANCH.fullmatch(start) if isinstance(start, str) else None
            lower = _bound(start, version)
            lower = (int(prefix[1]), int(prefix[2]), 0, 0, 0) if prefix else lower
            if start != "0" and (lower is None or lower[:2] != upper[:2] or lower >= upper):
                return False
            floors.append(upper)
    return bool(floors) and actual >= max(floors)
