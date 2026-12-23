"""Exact product-linked CVSS labels from parsed Fortinet CSAF evidence."""

from __future__ import annotations

import re
from typing import cast

from fortiwatch.advisory_metadata import SEVERITY_RANK
from fortiwatch.fortinet import PRODUCTS

SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}
POINTER = re.compile(r"/vulnerabilities/(\d+)/product_status/known_affected/\d+")


def matched_cvss_scores(
    entries: list[dict[str, object]], product: str, platform: str | None,
    evidence_pointers: list[str],
) -> list[dict[str, str | None]]:
    """Never attribute a score from another vulnerability or product to an asset."""
    labels = {label for label, identity in PRODUCTS.items() if identity == (product, platform)}
    if not labels:
        return []
    indices = {int(match.group(1)) for pointer in evidence_pointers
               if (match := POINTER.fullmatch(pointer))}
    result: list[dict[str, str | None]] = []
    for index in sorted(indices):
        if index >= len(entries):
            continue
        entry = entries[index]
        scores = entry.get("scores")
        if not isinstance(scores, list) or len(scores) > 100:
            continue
        for score_index, score in enumerate(scores):
            if not isinstance(score, dict):
                continue
            products = score.get("products")
            cvss = score.get("cvss_v3")
            if (not isinstance(products, list) or len(products) > 100
                or not all(isinstance(item, str) for item in products)
                or not labels.intersection(products) or not isinstance(cvss, dict)
                or cvss.get("version") != "3.1"
                or not isinstance(cvss.get("baseSeverity"), str)
                or cvss.get("baseSeverity") not in SEVERITIES):
                continue
            pointer = (
                f"metrics/{score_index}/content/cvss_v3"
                if entry.get("csaf_version") == "2.1"
                else f"scores/{score_index}"
            )
            result.append({
                "cve": cast(str | None, entry.get("cve")),
                "severity": cast(str, cvss["baseSeverity"]),
                "cvss_version": "3.1",
                "source_pointer": f"/vulnerabilities/{index}/{pointer}",
            })
    return result


def matched_severity_increased(
    old_entries: list[dict[str, object]], old_pointers: list[str],
    new_entries: list[dict[str, object]], new_pointers: list[str],
    product: str, platform: str | None,
) -> bool:
    """Require the same matched CVE and exact product to rise in CVSS 3.1 severity."""
    def by_cve(entries: list[dict[str, object]], pointers: list[str]) -> dict[str, int]:
        scores: dict[str, int] = {}
        for score in matched_cvss_scores(entries, product, platform, pointers):
            cve = score["cve"]
            severity = score["severity"]
            if isinstance(cve, str) and isinstance(severity, str):
                scores[cve] = max(scores.get(cve, -1), SEVERITY_RANK[severity])
        return scores

    old = by_cve(old_entries, old_pointers)
    new = by_cve(new_entries, new_pointers)
    return any(new[cve] > old[cve] for cve in old.keys() & new.keys())
