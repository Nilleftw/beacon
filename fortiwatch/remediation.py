"""Bounded display-only Fortinet vendor remediation evidence."""

from __future__ import annotations

import re
from typing import cast

from fortiwatch.fortinet import PRODUCTS

MAX_REMEDIATIONS = 100
MAX_DETAIL_CHARS = 4_000
MAX_TOTAL_CHARS = 20_000
MATCHED_POINTER = re.compile(r"/vulnerabilities/(\d+)/product_status/known_affected/\d+")


def vendor_remediations(
    normalized: dict[str, object], *, categories: tuple[str, ...] = ("vendor_fix",),
) -> dict[str, object]:
    """Keep exact vendor prose tied to its CSAF entry; make no upgrade inference."""
    entries = normalized.get("entries")
    if not isinstance(entries, list):
        return {"items": [], "incomplete": True}
    items: list[dict[str, object]] = []
    total_chars = 0
    incomplete = False
    for entry_index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            incomplete = True
            continue
        remedies = entry.get("remediations")
        if remedies is None:
            continue
        if not isinstance(remedies, list):
            incomplete = True
            continue
        for remedy_index, remedy in enumerate(remedies):
            if not isinstance(remedy, dict):
                incomplete = True
                continue
            if remedy.get("category") not in categories:
                continue
            details = remedy.get("details")
            product_ids = remedy.get("product_ids")
            if (not isinstance(details, str) or not 1 <= len(details) <= MAX_DETAIL_CHARS
                or not isinstance(product_ids, list) or not product_ids
                or any(not isinstance(item, str) or not 1 <= len(item) <= 120
                       for item in product_ids)):
                incomplete = True
                continue
            if len(items) >= MAX_REMEDIATIONS or total_chars + len(details) > MAX_TOTAL_CHARS:
                incomplete = True
                continue
            total_chars += len(details)
            items.append({
                "vulnerability_index": entry_index,
                "cve": entry["cve"] if isinstance(entry.get("cve"), str) else None,
                "pointer": f"/vulnerabilities/{entry_index}/remediations/{remedy_index}",
                "product_ids": product_ids,
                **({"category": remedy["category"]} if categories != ("vendor_fix",) else {}),
                "details": details,
            })
    return {"items": items, "incomplete": incomplete}


def matched_vendor_guidance_changed(
    old: dict[str, object], old_pointers: list[str],
    new: dict[str, object], new_pointers: list[str],
    product: str, platform: str | None,
) -> bool:
    """Compare bounded vendor-fix prose for shared matched CVEs and exact product."""
    labels = {label for label, identity in PRODUCTS.items() if identity == (product, platform)}
    if not labels:
        return False

    def guidance(normalized: dict[str, object], pointers: list[str]) -> dict[str, tuple[str, ...]] | None:
        parsed = vendor_remediations(normalized)
        if parsed["incomplete"]:
            return None
        entries = cast(list[dict[str, object]], normalized["entries"])
        matched = {int(match.group(1)) for pointer in pointers
                   if (match := MATCHED_POINTER.fullmatch(pointer))}
        result: dict[str, set[str]] = {}
        for index in matched:
            if index < len(entries) and isinstance(entries[index].get("cve"), str):
                result.setdefault(cast(str, entries[index]["cve"]), set())
        for item in cast(list[dict[str, object]], parsed["items"]):
            index = cast(int, item["vulnerability_index"])
            if index in matched and index < len(entries) and isinstance(entries[index].get("cve"), str):
                cve = cast(str, entries[index]["cve"])
                if labels.intersection(cast(list[str], item["product_ids"])):
                    result[cve].add(" ".join(cast(str, item["details"]).split()))
        return {cve: tuple(sorted(details)) for cve, details in result.items()}

    previous = guidance(old, old_pointers)
    current = guidance(new, new_pointers)
    return (previous is not None and current is not None
            and any(previous[cve] != current[cve] for cve in previous.keys() & current.keys()))
