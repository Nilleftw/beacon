"""Deterministic normalization of the observed Fortinet CVRF 1.2 export."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from fortiwatch.fortinet import MAX_BYTES, PRODUCTS, Version

CVRF = "{http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/cvrf}"
CVRF_URL_PREFIX = "https://fortiguard.fortinet.com/psirt/cvrf/"
CVRF_DOWNLOAD = re.compile(r"/psirt/cvrf/(FG-IR-[0-9]{2}-[0-9]{3,4})")
MAX_PRODUCTS = 2_000
MAX_VULNERABILITIES = 100
MAX_STATUS_REFS = 5_000


@dataclass(frozen=True)
class CvrfProduct:
    label: str
    product: str
    platform: str | None
    version: Version


@dataclass(frozen=True)
class CvrfStatus:
    pointer: str
    assertion: str
    product_id: str
    product: CvrfProduct | None


@dataclass(frozen=True)
class CvrfVulnerability:
    cves: tuple[str, ...]
    statuses: tuple[CvrfStatus, ...]


@dataclass(frozen=True)
class CvrfAdvisory:
    advisory_id: str
    title: str | None
    sha256: str
    vulnerabilities: tuple[CvrfVulnerability, ...]
    issues: tuple[str, ...]
    current_release_date: str | None = None
    initial_release_date: str | None = None
    base_score: float | None = None
    ambiguous_base_score: bool = False

    def cves(self, pointers: set[str] | None = None) -> list[str]:
        return sorted({
            cve for entry in self.vulnerabilities
            if pointers is None or any(status.pointer in pointers for status in entry.statuses)
            for cve in entry.cves
        })

    def affected_products(self, *, limit: int | None = 30) -> list[str]:
        return sorted({
            status.product.label for entry in self.vulnerabilities for status in entry.statuses
            if status.assertion == "Known Affected" and status.product is not None
        })[:limit]


def cvrf_advisory_id(source_url: str) -> str:
    parts = urlsplit(source_url)
    match = CVRF_DOWNLOAD.fullmatch(parts.path)
    if (parts.scheme != "https" or parts.netloc != "fortiguard.fortinet.com"
        or parts.query or parts.fragment or match is None):
        raise ValueError("not an allowlisted Fortinet CVRF URL")
    return match[1]


def _product_map(tree: ET.Element) -> dict[str, CvrfProduct]:
    leaves = list(tree.iter("FullProductName"))
    if len(leaves) > MAX_PRODUCTS:
        raise ValueError("CVRF product limit exceeded")
    counts = Counter(leaf.get("ProductID") for leaf in leaves)
    products: dict[str, CvrfProduct] = {}
    for vendor in tree.findall("Branch[@Type='Vendor'][@Name='Fortinet']"):
        for family in vendor.findall("Branch[@Type='Product Name']"):
            label = family.get("Name", "")
            if label not in PRODUCTS:
                continue
            product, platform = PRODUCTS[label]
            for branch in family.findall("Branch[@Type='Product Version']"):
                release = branch.get("Name", "")
                try:
                    version = Version.parse(release)
                except ValueError:
                    continue
                for leaf in branch.findall("FullProductName"):
                    identifier = leaf.get("ProductID", "")
                    if (identifier and counts[identifier] == 1 and len(leaf) == 0
                        and leaf.text == f"{label} {release}"):
                        products[identifier] = CvrfProduct(label, product, platform, version)
    return products


def normalize_cvrf(raw: bytes, source_url: str) -> CvrfAdvisory:
    """Preserve CVEs and exact status references without assigning applicability."""
    expected_id = cvrf_advisory_id(source_url)
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("invalid CVRF body size")
    xml = raw.decode("utf-8-sig")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", xml, re.IGNORECASE) or "\x00" in xml:
        raise ValueError("CVRF DTDs and entities are forbidden")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError("invalid CVRF XML") from exc
    if root.tag != CVRF + "cvrfdoc":
        raise ValueError("unexpected CVRF version or root")
    if ([item.text for item in root.findall(f"{CVRF}DocumentTracking/{CVRF}Identification/{CVRF}ID")]
        != [expected_id]):
        raise ValueError("CVRF source/advisory identity mismatch")
    if [item.text for item in root.findall(f"{CVRF}DocumentTracking/{CVRF}Status")] != ["Final"]:
        raise ValueError("CVRF is not in a final tracking state")
    trees = root.findall("ProductTree")
    if len(trees) != 1:
        raise ValueError("unrecognized Fortinet CVRF product tree")
    products = _product_map(trees[0])
    nodes = root.findall("Vulnerability")
    if len(nodes) > MAX_VULNERABILITIES:
        raise ValueError("CVRF vulnerability limit exceeded")
    issues = [] if nodes else ["CVRF has no recognized vulnerability entries"]
    entries: list[CvrfVulnerability] = []
    reference_count = 0
    for index, node in enumerate(nodes, start=1):
        location = f"/cvrf:cvrfdoc/Vulnerability[{index}]"
        cves = tuple(dict.fromkeys(
            item.text for item in node.findall(f"{CVRF}CVE") if item.text is not None
            and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", item.text)
        ))
        statuses: list[CvrfStatus] = []
        containers = node.findall("ProductStatuses")
        if len(containers) > 1:
            raise ValueError("ambiguous CVRF product status container")
        for status_index, status in enumerate(node.findall("ProductStatuses/Status"), start=1):
            assertion = status.get("Type", "")
            for ref_index, item in enumerate(status.findall("ProductID"), start=1):
                reference_count += 1
                if reference_count > MAX_STATUS_REFS:
                    raise ValueError("CVRF status reference limit exceeded")
                pointer = f"{location}/ProductStatuses/Status[{status_index}]/ProductID[{ref_index}]"
                identifier = item.text or ""
                product = products.get(identifier) if len(item) == 0 else None
                if product is None:
                    issues.append(f"{pointer}: unresolved product reference")
                if assertion != "Known Affected":
                    issues.append(f"{pointer}: unreviewed product status")
                statuses.append(CvrfStatus(pointer, assertion, identifier, product))
        if not statuses:
            issues.append(f"{location}: no recognized product status references")
        entries.append(CvrfVulnerability(cves, tuple(statuses)))
    title = root.findtext(f"{CVRF}DocumentTitle")
    def release_date(field: str) -> str | None:
        dates = root.findall(f"{CVRF}DocumentTracking/{CVRF}{field}")
        return dates[0].text if len(dates) == 1 and len(dates[0]) == 0 else None

    scores: set[float] = set()
    invalid_score = False
    for node in nodes:
        for score_set in node.findall("CVSSScoreSets/ScoreSetV3"):
            bases = score_set.findall("BaseScoreV3")
            if len(bases) != 1 or len(bases[0]) or not re.fullmatch(
                r"(?:[0-9](?:\.[0-9])?|10(?:\.0)?)", bases[0].text or "",
            ):
                invalid_score = True
                continue
            scores.add(float(bases[0].text or ""))
    ambiguous_score = invalid_score or len(scores) > 1

    return CvrfAdvisory(expected_id, title if title and len(title) <= 300 else None,
                        hashlib.sha256(raw).hexdigest(), tuple(entries), tuple(issues),
                        release_date("CurrentReleaseDate"), release_date("InitialReleaseDate"),
                        next(iter(scores)) if len(scores) == 1 and not ambiguous_score else None,
                        ambiguous_score)
