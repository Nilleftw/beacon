"""Bounded source-wide Fortinet metadata for advisory listings."""

from __future__ import annotations

import json
from typing import cast

from beacon.cvrf import CvrfAdvisory
from beacon.fortinet import PRODUCTS

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}


def affected_product_names(
    raw: bytes, entries: list[dict[str, object]], *, limit: int | None = 30,
) -> list[str]:
    """Use exact CSAF product-tree names for known_affected IDs, including unparsed rules."""
    document = json.loads(raw)
    tree = document.get("product_tree", {})
    nodes = list(tree.get("branches", [])) if isinstance(tree, dict) else []
    names: dict[str, str] = {}
    seen = 0
    while nodes and seen < 2_000:
        node = nodes.pop()
        seen += 1
        if not isinstance(node, dict):
            continue
        product = node.get("product")
        if isinstance(product, dict) and isinstance(product.get("product_id"), str):
            name = product.get("name")
            if isinstance(name, str) and 1 <= len(name) <= 80:
                names[product["product_id"]] = name
        branches = node.get("branches")
        if isinstance(branches, list):
            nodes.extend(branches[:500])
    affected = {rule["product_id"] for entry in entries
                for rule in cast(list[dict[str, object]], entry["rules"])
                if rule.get("source_status") == "known_affected"
                and isinstance(rule.get("product_id"), str)}
    return sorted({names[product_id] for product_id in affected if product_id in names})[:limit]


def advisory_severity(entries: list[dict[str, object]]) -> str | None:
    """Highest stated CVSS 3.1 severity in the advisory, without asset attribution."""
    severities = [severity for entry in entries
        for score in cast(list[object], entry.get("scores") or [])
        if isinstance(score, dict) and isinstance(score.get("cvss_v3"), dict)
        for severity in [score["cvss_v3"].get("baseSeverity")]
        if score["cvss_v3"].get("version") == "3.1"
        and isinstance(severity, str) and severity in SEVERITY_RANK]
    return max(severities, key=lambda value: SEVERITY_RANK[value]) if severities else None


def common_cvss_rating(entries: list[dict[str, object]], severity: str | None) -> dict[str, object] | None:
    """Common explicit CVSS 3.1 base score across every entry of a multi-CVE advisory."""
    cve_values = [entry.get("cve") for entry in entries]
    if severity not in SEVERITY_RANK or any(not isinstance(cve, str) or not cve for cve in cve_values):
        return None
    cves = set(cve_values)
    if len(cves) < 2:
        return None
    values: set[float] = set()
    for entry in entries:
        scores = entry.get("scores")
        if not isinstance(scores, list) or not scores:
            return None
        for score in scores:
            metric = score.get("cvss_v3") if isinstance(score, dict) else None
            if (not isinstance(metric, dict) or metric.get("version") != "3.1"
                    or metric.get("baseSeverity") != severity):
                return None
            base = metric.get("baseScore")
            if (isinstance(base, bool) or not isinstance(base, (int, float)) or not 0 <= base <= 10
                    or round(base, 1) != base):
                return None
            grade = ("NONE" if base == 0 else "LOW" if base < 4 else "MEDIUM" if base < 7
                     else "HIGH" if base < 9 else "CRITICAL")
            if grade != severity:
                return None
            values.add(float(base))
    if len(values) != 1:
        return None
    return {"scope": "common", "cvss_version": "3.1", "kind": "CVSS-B", "score": next(iter(values)),
            "severity": severity, "cve_count": len(cves)}


def advisory_cvss_base_score(
    entries: list[dict[str, object]], severity: str | None,
) -> float | None:
    """Return a single-CVE score or an explicit common score for all represented CVEs."""
    if severity not in SEVERITY_RANK or not entries:
        return None
    cve = entries[0].get("cve")
    if not isinstance(cve, str) or not cve or any(entry.get("cve") != cve for entry in entries):
        common = common_cvss_rating(entries, severity)
        return cast(float, common["score"]) if common else None
    values: set[float] = set()
    for entry in entries:
        scores = entry.get("scores")
        for score in scores if isinstance(scores, list) else []:
            metric = score.get("cvss_v3") if isinstance(score, dict) else None
            if (not isinstance(metric, dict) or metric.get("version") != "3.1"
                    or metric.get("baseSeverity") != severity):
                continue
            base = metric.get("baseScore")
            if (isinstance(base, bool) or not isinstance(base, (int, float)) or not 0 <= base <= 10
                    or round(base, 1) != base):
                return None
            values.add(float(base))
    return next(iter(values)) if len(values) == 1 else None


_PRODUCT_LABELS = {identity: label for label, identity in PRODUCTS.items()}


def _version_groups(groups: dict[str, set[str]]) -> list[dict[str, str | list[str]]]:
    return [
        {"product": product,
         "versions": sorted(versions, key=lambda version: (_version_order(version), version))}
        for product, versions in sorted(groups.items())
    ]


def _version_order(label: str) -> tuple[int, ...]:
    return tuple(int(part) for part in label.split(" ", 1)[0].split("–", 1)[0].split("."))


def fortinet_affected_versions(
    entries: list[dict[str, object]],
) -> list[dict[str, str | list[str]]]:
    """Display parsed vendor-positive rules, without merging intervals or inferring fixes."""
    groups: dict[str, set[str]] = {}
    for entry in entries:
        for rule in cast(list[dict[str, object]], entry["rules"]):
            if (rule.get("source_status") != "known_affected"
                or rule.get("syntax_status") != "PARSED_SYNTAX"):
                continue
            product = _PRODUCT_LABELS.get((cast(str, rule["product"]), cast(str | None, rule["platform"])))
            if product is None:
                continue
            kind = rule["kind"]
            if kind == "ALL_VERSIONS_IN_BRANCH":
                major, minor = cast(tuple[int, int], rule["branch"])
                version = f"{major}.{minor} (all versions)"
            elif kind in ("EXACT_VERSION", "INCLUSIVE_RANGE"):
                lower, upper = (cast(dict[str, int], rule[key]) for key in ("lower", "upper"))
                start, end = (".".join(str(bound[component]) for component in ("major", "minor", "patch"))
                              for bound in (lower, upper))
                version = start if start == end else f"{start}–{end}"
            else:
                continue
            groups.setdefault(product, set()).add(version)
    return _version_groups(groups)


def cvrf_affected_versions(advisory: CvrfAdvisory) -> list[dict[str, str | list[str]]]:
    groups: dict[str, set[str]] = {}
    for vulnerability in advisory.vulnerabilities:
        for status in vulnerability.statuses:
            if status.assertion != "Known Affected" or status.product is None:
                continue
            identity = (status.product.product, status.product.platform)
            product = _PRODUCT_LABELS.get(identity)
            if product is not None:
                version = status.product.version
                groups.setdefault(product, set()).add(f"{version.major}.{version.minor}.{version.patch}")
    return _version_groups(groups)
