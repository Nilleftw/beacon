"""Conservative source-backed actions for the read-only work queue."""
from __future__ import annotations

import re
from typing import cast

from fortiwatch.fortinet import PRODUCTS, Version
from fortiwatch.remediation import MATCHED_POINTER


def vendor_minimum(
    normalized: dict[str, object], product: str, installed: str,
    platform: str | None, edition: str | None, pointers: list[str],
    guidance: dict[str, object],
    *, allow_implicit_minimum: bool = False,
) -> str | None:
    """Require the same explicit same-branch minimum for every matched entry."""
    if platform is not None or edition is not None or guidance["incomplete"] or not pointers:
        return None
    labels = {label for label, identity in PRODUCTS.items() if identity == (product, None)}
    if not labels:
        return None
    try:
        version = Version.parse(installed)
    except ValueError:
        return None
    branch = f"{version.major}.{version.minor}"
    entries = cast(list[dict[str, object]], normalized["entries"])
    ids: dict[int, set[str]] = {}
    for pointer in pointers:
        match = MATCHED_POINTER.fullmatch(pointer)
        if not match or (index := int(match[1])) >= len(entries):
            return None
        ids.setdefault(index, set()).add(pointer)

    targets: set[str] = set()
    for index, expected in ids.items():
        rules = cast(list[dict[str, object]], entries[index]["rules"])
        affected = [rule for rule in rules if rule["product"] == product
                    and rule["branch"] == version.branch and rule["source_status"] == "known_affected"]
        if not expected.issubset({cast(str, rule["pointer"]) for rule in affected}):
            return None
        candidates: set[str] = set()
        for item in cast(list[dict[str, object]], guidance["items"]):
            if item["vulnerability_index"] != index:
                continue
            product_ids = cast(list[str], item["product_ids"])
            if not labels.intersection(product_ids):
                # An unrecognized vendor fix may contain an exception; do not assume it is unrelated.
                if any(label not in PRODUCTS for label in product_ids):
                    return None
                continue
            if len(product_ids) != 1:
                return None
            label = product_ids[0]
            lines = cast(str, item["details"]).splitlines()
            for line in (line.strip() for line in lines if line.strip()):
                parsed = re.fullmatch(rf"{re.escape(label)} (\d{{1,4}}\.\d{{1,4}}): (.+)", line)
                if not parsed:
                    return None
                if parsed[1] != branch:
                    continue
                suffix = r"(?: or above| or later| and later)?" if allow_implicit_minimum else r" or above"
                target_text = re.fullmatch(r"Upgrade to (\d+\.\d+\.\d+)" + suffix, parsed[2])
                if not target_text:
                    return None
                candidates.add(target_text[1])
        if len(candidates) != 1:
            return None
        name = next(iter(candidates))
        try:
            target = Version.parse(name)
        except ValueError:
            return None
        if target.branch != version.branch or target <= version or not all(
            isinstance(upper := rule["upper"], dict)
            and target > Version(
                cast(int, upper["major"]), cast(int, upper["minor"]), cast(int, upper["patch"]),
            )
            for rule in affected
        ):
            return None
        # The exact release must also be explicitly listed, not marked upcoming or inferred.
        if not any(rule["source_status"] == "known_not_affected" and rule["product"] == product
                   and rule["kind"] == "EXACT_VERSION"
                   and rule["lower"] == {"major": target.major, "minor": target.minor, "patch": target.patch}
                   for rule in rules):
            return None
        targets.add(name)
    return next(iter(targets)) if len(targets) == 1 else None
