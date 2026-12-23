"""Conservative offline normalization of observed Fortinet CSAF exports.

This module records source assertions and syntax only. It makes no asset match.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit
from xml.etree import ElementTree

from fortiwatch.fortinet import MAX_BYTES, PRODUCTS, Version, advisory_url, no_duplicate_keys, parse_rss

MAX_VULNERABILITIES = 100
MAX_PRODUCT_IDS = 500
FORTINET_PARSER_REVISION = "fortinet-product-map-v22"
CSAF_21_SCHEMA = "https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json"
CSAF_HOST = "filestore.fortinet.com"
CSAF_PATH = re.compile(r"/fortiguard/psirt/csaf_[a-z0-9-]+_fg-ir-(\d{2})-(\d{3,4})\.json")
ADVISORY_ID = re.compile(r"FG-IR-\d{2}-\d{3,4}")
RANGE = re.compile(r"(.+) >=(\d+\.\d+\.\d+)\|<=(\d+\.\d+\.\d+)")
FORTIMAIL_AND_RANGE = re.compile(r"(FortiMail) >= (\d+\.\d+\.\d+) and <= (\d+\.\d+\.\d+)")
EXACT = re.compile(r"(.+) (\d+\.\d+\.\d+)")
DASH_EXACT = re.compile(r"(.+)-(\d+\.\d+\.\d+)")
ALL = re.compile(r"(.+?)/? (\d+\.\d+) all versions")
UPCOMING = re.compile(r"(.+)-upcoming +(\d+\.\d+\.\d+)")
FUTURE_RELEASE_ISSUE = "future release marker; availability and installed applicability unverified"
SASE_RELEASE = re.compile(r"FortiSASE(?:-Sovereign)?/? +\d")
CSAF_LINK = "{https://fortiguard.fortinet.com/rss/ns/csaf}link"
MISSING_VULNERABILITIES = "CSAF has no vulnerabilities array; applicability is unknown"
EMPTY_VULNERABILITIES = "CSAF has an empty vulnerabilities array; applicability is unknown"


@dataclass(frozen=True)
class CsafRule:
    pointer: str
    source_status: str
    product_id: str
    syntax_status: str
    product: str | None = None
    platform: str | None = None
    kind: str | None = None
    lower: Version | None = None
    upper: Version | None = None
    branch: tuple[int, int] | None = None
    issue: str | None = None


def csaf_advisory_id(url: str) -> str:
    parts = urlsplit(url)
    match = CSAF_PATH.fullmatch(parts.path)
    if parts.scheme != "https" or parts.netloc != CSAF_HOST or parts.query or parts.fragment or not match:
        raise ValueError("not an allowlisted Fortinet CSAF URL")
    return f"FG-IR-{match[1]}-{match[2]}"


def discover_csaf(raw: bytes, *, newest_first: bool = False) -> tuple[tuple[str, str, str], ...]:
    """Read advisory and CSAF URLs from the observed RSS shape; no network fetch."""
    references = parse_rss(raw)
    root = ElementTree.fromstring(raw.decode("utf-8-sig"))
    channel = root.find("channel")
    if channel is None:
        raise ValueError("missing RSS channel")
    found: dict[str, tuple[str, str, str]] = {}
    dates: dict[str, datetime | None] = {}
    for item in channel.findall("item"):
        advisory_link = item.findtext("link")
        csaf_links = item.findall(CSAF_LINK)
        if not advisory_link or len(csaf_links) != 1 or not csaf_links[0].text:
            raise ValueError("RSS item missing advisory or CSAF link")
        advisory_link = advisory_link.strip()
        aid = advisory_url(advisory_link)
        csaf_url = csaf_links[0].text.strip()
        if csaf_advisory_id(csaf_url) != aid:
            raise ValueError("RSS CSAF/advisory identity mismatch")
        record = (aid, advisory_link, csaf_url)
        if aid in found and found[aid] != record:
            raise ValueError("conflicting duplicate RSS item")
        found[aid] = record
        if newest_first:
            values = item.findall("pubDate")
            timestamp = None
            if len(values) == 1 and values[0].text and len(values[0].text) <= 80:
                try:
                    parsed = parsedate_to_datetime(values[0].text)
                    timestamp = parsed if parsed.tzinfo is not None else None
                except (ValueError, OverflowError):
                    pass
            dates[aid] = timestamp if dates.get(aid, timestamp) == timestamp else None
    if len(found) != len(references):
        raise ValueError("RSS reference count mismatch")
    if newest_first:
        dated = [(timestamp, aid) for aid, timestamp in dates.items() if timestamp is not None]
        sorted_ids = iter(aid for _, aid in sorted(dated, key=lambda row: row[0], reverse=True))
        # Unreliably dated items stay in their original positions.
        return tuple(found[next(sorted_ids) if dates[aid] is not None else aid] for aid in found)
    return tuple(found.values())


def parse_product_id(product_id: str, status: str, pointer: str) -> CsafRule:
    upcoming = UPCOMING.fullmatch(product_id)
    if status == "known_not_affected" and upcoming and upcoming[1] in PRODUCTS:
        try:
            branch = Version.parse(upcoming[2]).branch
        except ValueError:
            pass
        else:
            return CsafRule(
                pointer, status, product_id, "UNKNOWN", branch=branch,
                issue=FUTURE_RELEASE_ISSUE,
            )
    issue = (
        "FortiSASE release mapping to installed versions is unverified"
        if SASE_RELEASE.match(product_id) else "unsupported product ID grammar or mapping"
    )
    unknown = CsafRule(pointer, status, product_id, "UNKNOWN", issue=issue)
    match = RANGE.fullmatch(product_id) or FORTIMAIL_AND_RANGE.fullmatch(product_id)
    if match:
        label, start, end = match.groups()
        kind = "INCLUSIVE_RANGE"
    else:
        match = EXACT.fullmatch(product_id)
        if match is None and status == "known_not_affected":
            match = DASH_EXACT.fullmatch(product_id)
        if match:
            label, start = match.groups()
            end = start
            kind = "EXACT_VERSION"
        else:
            match = ALL.fullmatch(product_id)
            if not match:
                return unknown
            label, branch_text = match.groups()
            if label not in PRODUCTS:
                return unknown
            major, minor = branch_text.split(".")
            branch_parts = (int(major), int(minor))
            product, platform = PRODUCTS[label]
            return CsafRule(pointer, status, product_id, "PARSED_SYNTAX", product, platform,
                            "ALL_VERSIONS_IN_BRANCH", branch=branch_parts)
    if label not in PRODUCTS:
        return unknown
    try:
        lower, upper = Version.parse(start), Version.parse(end)
    except ValueError:
        return unknown
    if lower.branch != upper.branch or lower > upper:
        return unknown
    product, platform = PRODUCTS[label]
    return CsafRule(pointer, status, product_id, "PARSED_SYNTAX", product, platform,
                    kind, lower, upper, lower.branch)


def _csaf_21_scores(metrics: object) -> list[dict[str, object] | None]:
    """Project supported CVSS metrics, preserving indices into immutable evidence."""
    if not isinstance(metrics, list) or len(metrics) > 100:
        return []
    scores: list[dict[str, object] | None] = []
    for metric in metrics:
        content = metric.get("content") if isinstance(metric, dict) else None
        cvss = content.get("cvss_v3") if isinstance(content, dict) else None
        if isinstance(cvss, dict) and isinstance(metric, dict):
            scores.append({"products": metric.get("products"), "cvss_v3": cvss})
        else:
            scores.append(None)
    return scores


def normalize_csaf(raw: bytes, source_url: str) -> dict[str, object]:
    """Preserve every product status entry; report grammar, never safe applicability."""
    expected_id = csaf_advisory_id(source_url)
    if len(raw) > MAX_BYTES:
        raise ValueError("CSAF exceeds byte limit")
    doc = json.loads(raw, object_pairs_hook=no_duplicate_keys)
    if not isinstance(doc, dict) or not {"document", "product_tree"} <= set(doc) or set(doc) - {
        "document", "product_tree", "vulnerabilities", "$schema"
    }:
        raise ValueError("unsupported CSAF top-level shape")
    metadata = doc["document"]
    if not isinstance(metadata, dict) or not isinstance(metadata.get("tracking"), dict):
        raise ValueError("missing CSAF tracking")
    version = metadata.get("csaf_version")
    if version not in ("2.0", "2.1"):
        raise ValueError("unsupported CSAF version")
    # The annotation is never resolved or fetched. Continue to reject unrelated
    # top-level extensions and legacy records with an unexpected annotation.
    if "$schema" in doc and (version != "2.1" or doc["$schema"] != CSAF_21_SCHEMA):
        raise ValueError("unexpected CSAF schema annotation")
    tracking = metadata["tracking"]
    if tracking.get("id") != expected_id or not ADVISORY_ID.fullmatch(expected_id):
        raise ValueError("source/advisory identity mismatch")
    if tracking.get("status") not in ("final", "interim"):
        raise ValueError("CSAF is not in a published tracking state")
    vulnerabilities = doc.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > MAX_VULNERABILITIES:
        raise ValueError("invalid vulnerability count")
    if not isinstance(doc["product_tree"], dict):
        raise ValueError("invalid product tree")
    entries: list[dict[str, object]] = []
    issues: list[str] = []
    if "vulnerabilities" not in doc:
        issues.append(MISSING_VULNERABILITIES)
    elif not vulnerabilities:
        issues.append(EMPTY_VULNERABILITIES)
    total_ids = 0
    for index, vulnerability in enumerate(vulnerabilities):
        pointer = f"/vulnerabilities/{index}"
        if not isinstance(vulnerability, dict):
            raise ValueError("invalid vulnerability entry")
        cve = vulnerability.get("cve")
        if cve is not None and (not isinstance(cve, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve)):
            raise ValueError("invalid CVE field")
        statuses = vulnerability.get("product_status")
        if not isinstance(statuses, dict):
            raise ValueError("missing product status")
        rules: list[CsafRule] = []
        for status, ids in statuses.items():
            if not isinstance(status, str) or not isinstance(ids, list) or not all(
                isinstance(item, str) for item in ids
            ):
                raise ValueError("invalid product status entries")
            total_ids += len(ids)
            if total_ids > MAX_PRODUCT_IDS:
                raise ValueError("product status limit exceeded")
            for item_index, product_id in enumerate(ids):
                rule = parse_product_id(product_id, status, f"{pointer}/product_status/{status}/{item_index}")
                rules.append(rule)
                if rule.issue:
                    issues.append(f"{rule.pointer}: {rule.issue}")
            if status not in {"known_affected", "known_not_affected"}:
                issues.append(f"{pointer}/product_status/{status}: unreviewed CSAF status")
        entries.append({
            "pointer": pointer,
            "cve": cve,
            "rules": [asdict(rule) for rule in rules],
            "notes": vulnerability.get("notes"),
            "references": vulnerability.get("references"),
            "scores": (
                _csaf_21_scores(vulnerability.get("metrics")) if version == "2.1"
                else vulnerability.get("scores")
            ),
            **({"csaf_version": "2.1"} if version == "2.1" else {}),
            "remediations": vulnerability.get("remediations"),
            "threats": vulnerability.get("threats"),
        })
    return {
        "advisory_id": expected_id,
        "title": metadata.get("title") if isinstance(metadata.get("title"), str)
                 and len(metadata["title"]) <= 300 else None,
        "source_url": source_url,
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "raw_evidence": raw.decode("utf-8"),
        "tracking": tracking,
        "entries": entries,
        "issues": issues,
        "coverage": "INCOMPLETE",
        "applicability": "UNKNOWN",
    }
