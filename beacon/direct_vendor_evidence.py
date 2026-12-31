"""Read immutable vendor-native evidence without reconstructing a CVE List record."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import Connection, text

from beacon import hpe_aruba, netgate, netgate_advisories, netgate_catalog
from beacon.advisory_metadata import SEVERITY_RANK
from beacon.matching import Applicability, AssetSoftware

VENDORS = frozenset({"hpe", "netgate"})
MATCHER_REVISION = "direct-network-v1"
def matcher_revision(vendor: str) -> str:
    return hpe_aruba.MATCHER_REVISION if vendor == "hpe" else MATCHER_REVISION


SOURCE_LABELS = {"hpe": "HPE CSAF", "netgate": "Netgate signed advisory"}
FORMATS = {"hpe": "HPE_CSAF", "netgate": "NETGATE_ASC"}
NETGATE_PRODUCTS = {"pfsense ce": "pfSense CE", "pfsense plus": "pfSense Plus"}
SOURCE_ERRORS = (ValueError, KeyError, TypeError, AttributeError, UnicodeError, RecursionError)


def is_source(vendor: object, url: object) -> bool:
    if not isinstance(url, str):
        return False
    if vendor == "hpe":
        return hpe_aruba.is_source(url)
    return vendor == "netgate" and netgate.official_advisory_url(url) == url


def read(vendor: str, raw: bytes, url: str, *, expected_digest: str | None = None,
         expected_id: str | None = None) -> Any:
    if not is_source(vendor, url):
        raise ValueError("unapproved direct vendor source")
    digest = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        raise ValueError("retained vendor evidence digest mismatch")
    document = (hpe_aruba.parse(raw, url) if vendor == "hpe"
                else netgate_advisories.read_retained(raw, url, expected_digest=digest))
    if document.digest != digest or (expected_id is not None and document.id != expected_id):
        raise ValueError("retained vendor evidence identity mismatch")
    return document


def evaluate(vendor: str, raw: bytes, url: str, software: AssetSoftware, *,
             expected_digest: str | None = None, expected_id: str | None = None,
             released: frozenset[tuple[str, str]] = frozenset()) -> Applicability:
    try:
        document = read(vendor, raw, url, expected_digest=expected_digest, expected_id=expected_id)
        result = (hpe_aruba.evaluate(document, software) if vendor == "hpe"
                  else netgate_advisories.evaluate(document, software, released=released))
        if (result.advisory_id != document.id or result.revision_sha256 != document.digest):
            raise ValueError("assessment source identity mismatch")
        return result
    except SOURCE_ERRORS:
        return Applicability("UNKNOWN", "UNKNOWN", expected_id or "",
                             expected_digest or hashlib.sha256(raw).hexdigest(), (),
                             "Direct vendor evidence requires review")


def _hpe_positive(document: Any) -> list[tuple[int, Any, int, str]]:
    result = []
    for n, vulnerability in enumerate(document.raw["vulnerabilities"]):
        if not isinstance(vulnerability, dict):
            continue
        statuses = vulnerability.get("product_status", {})
        affected = statuses.get("known_affected", []) if isinstance(statuses, dict) else []
        if not isinstance(affected, list):
            continue
        for i, pid in enumerate(affected):
            if isinstance(pid, str) and document.rules.get(pid) is not None:
                result.append((n, vulnerability, i, pid))
    return result


def _hpe_pointer(n: int, i: int) -> str:
    return f"/vulnerabilities/{n}/product_status/known_affected/{i}"


def positive_map(vendor: str, document: Any) -> dict[str, set[str]]:
    if vendor == "netgate":
        # Affects is bulletin-wide, but a multi-CVE header does not prove that
        # every individual vulnerability shares the exact same product scope.
        return {"Affects": set(document.cves)} if document.complete_scope and len(document.cves) == 1 else {}
    return {_hpe_pointer(n, i): {cve} for n, v, i, _ in _hpe_positive(document)
            if isinstance(cve := v.get("cve"), str) and cve in document.cves}


def evidence_map(vendor: str, raw: bytes, url: str, *, expected_digest: str | None = None,
                 expected_id: str | None = None) -> dict[str, set[str]]:
    document = read(vendor, raw, url, expected_digest=expected_digest, expected_id=expected_id)
    return positive_map(vendor, document)


def _rating(score: object) -> tuple[str, float] | None:
    if not isinstance(score, dict):
        return None
    metric = score.get("cvss_v3")
    if not isinstance(metric, dict) or metric.get("version") != "3.1":
        return None
    value, severity = metric.get("baseScore"), metric.get("baseSeverity")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 10:
        return None
    grade = "NONE" if value == 0 else "LOW" if value < 4 else "MEDIUM" if value < 7 else (
        "HIGH" if value < 9 else "CRITICAL")
    if severity != grade or round(value, 1) != value:
        return None
    return grade, float(value)


def scores_for(vendor: str, document: Any, pointers: list[str] | tuple[str, ...]) -> list[dict[str, Any]]:
    if vendor != "hpe":
        return []
    by_cve: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for n, vulnerability, i, pid in _hpe_positive(document):
        if _hpe_pointer(n, i) not in pointers:
            continue
        cve = vulnerability.get("cve")
        if not isinstance(cve, str) or cve not in document.cves:
            continue
        scores = vulnerability.get("scores", [])
        if not isinstance(scores, list):
            continue
        for j, score in enumerate(scores):
            if not isinstance(score, dict) or not isinstance(score.get("products"), list):
                continue
            if pid not in score["products"] or (value := _rating(score)) is None:
                continue
            by_cve[cve].append({"cve": cve, "severity": value[0], "score": value[1],
                                "cvss_version": "3.1", "cvss_kind": "CVSS-B",
                                "source_pointer": f"/vulnerabilities/{n}/scores/{j}/cvss_v3"})
    # Never label a CVE using conflicting scenario-specific metrics.
    return [values[0] for _, values in sorted(by_cve.items())
            if len({(v["severity"], v["score"]) for v in values}) == 1]


def matched_scores(vendor: str, raw: bytes, url: str, pointers: list[str], *,
                   expected_digest: str | None = None,
                   expected_id: str | None = None) -> list[dict[str, Any]]:
    return scores_for(vendor, read(vendor, raw, url, expected_digest=expected_digest,
                                   expected_id=expected_id), pointers)


def _hpe_version(rule: Any) -> str:
    low = hpe_aruba.display_version(rule.lower)
    return low if rule.lower == rule.upper else low + "–" + hpe_aruba.display_version(rule.upper)


def describe(vendor: str, document: Any) -> dict[str, Any]:
    groups: dict[str, set[str]] = defaultdict(set)
    solutions: list[dict[str, Any]] = []
    summary = None
    severity, base_score = None, None
    if vendor == "hpe":
        positives = _hpe_positive(document)
        for _, _, _, pid in positives:
            groups[hpe_aruba.PRODUCT_LABELS[document.rule_families[pid]]].add(_hpe_version(document.rules[pid]))
        for vulnerability in document.raw["vulnerabilities"]:
            if not isinstance(vulnerability, dict):
                continue
            status = vulnerability.get("product_status")
            fixed = status.get("fixed", []) if isinstance(status, dict) else []
            if not isinstance(fixed, list):
                continue
            by_family: dict[str, set[str]] = defaultdict(set)
            for pid in fixed:
                if (isinstance(pid, str) and (rule := document.rules.get(pid)) is not None
                        and rule.lower == rule.upper):
                    by_family[hpe_aruba.PRODUCT_LABELS[rule.family]].add(_hpe_version(rule))
            for family, versions in sorted(by_family.items()):
                cve = vulnerability.get("cve")
                solutions.append({"product": family, "versions": sorted(versions),
                                  "cves": [cve] if isinstance(cve, str) and cve in document.cves else []})
        notes = document.raw["document"].get("notes", [])
        if isinstance(notes, list):
            summary = next((note["text"][:4000] for note in notes if isinstance(note, dict)
                            and note.get("category") == "summary"
                            and isinstance(note.get("text"), str)), None)
        scores = scores_for(vendor, document, [_hpe_pointer(n, i) for n, _, i, _ in positives])
        severity = max((s["severity"] for s in scores), key=SEVERITY_RANK.__getitem__, default=None)
        if scores and {s["cve"] for s in scores} == set(document.cves):
            values = {s["score"] for s in scores}
            if len(values) == 1:
                base_score = next(iter(values))
        incomplete = (not document.scope_complete or not positives
                      or any(rule is None for rule in document.rules.values()))
        products = sorted(groups)
    else:
        for bound in document.affected:
            groups[NETGATE_PRODUCTS[bound.product]].add(bound.comparison + " " + bound.version)
        corrections: dict[str, set[str]] = defaultdict(set)
        for product, version in document.corrected:
            corrections[NETGATE_PRODUCTS[product]].add(version)
        solutions = [{"product": p, "versions": sorted(v),
                      "cves": list(document.cves) if len(document.cves) == 1 else []}
                     for p, v in sorted(corrections.items())]
        incomplete = not document.complete_scope
        products = sorted(groups)
    return {"title": document.title, "cves": list(document.cves), "affected_products": products,
            "affected_version_groups": [{"product": p, "versions": sorted(v)}
                                        for p, v in sorted(groups.items())],
            "vendor_summary": summary, "advisory_severity": severity, "advisory_cvss_base_score": base_score,
            "advisory_cvss_rating": None, "source_incomplete": incomplete, "source_format": FORMATS[vendor],
            "direct_vendor_solutions": solutions}


def metadata(vendor: str, raw: bytes, url: str, *, expected_digest: str | None = None,
             expected_id: str | None = None) -> dict[str, Any]:
    return describe(vendor, read(vendor, raw, url, expected_digest=expected_digest, expected_id=expected_id))


def netgate_released(connection: Connection) -> frozenset[tuple[str, str]]:
    """Only versions present in the retained verified public release-history catalog."""
    payload = connection.scalar(text(
        "SELECT payload FROM vendor_catalog_snapshots WHERE vendor='netgate'"
    ))
    if not isinstance(payload, dict) or payload.get("vendor") != "netgate":
        return frozenset()
    sources, releases = payload.get("sources"), payload.get("releases")
    if (not isinstance(sources, list) or not any(
        isinstance(source, dict) and source.get("url") == netgate_catalog.URL
        for source in sources
    ) or not isinstance(releases, list)):
        return frozenset()
    verified = set()
    for row in releases:
        if not isinstance(row, dict):
            continue
        product = netgate.product(row.get("product"))
        value, published = row.get("version"), row.get("published_at")
        if product is None or not isinstance(value, str) or netgate.version(product, value) is None:
            continue
        try:
            if not isinstance(published, str) or date.fromisoformat(published) > datetime.now(UTC).date():
                continue
        except ValueError:
            continue
        verified.add((product, value))
    return frozenset(verified)
