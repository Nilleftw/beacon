"""Bounded HPE Networking CSAF evidence for AOS-CX and AOS-S (no exposure inference)."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import date, datetime
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from beacon.fortinet import no_duplicate_keys

if TYPE_CHECKING:
    from beacon.matching import Applicability, AssetSoftware, MatchState

HOST = "csaf.arubanetworking.hpe.com"
MATCHER_REVISION = "hpe-direct-aos-s-v3"
PATH = re.compile(
    r"/([0-9]{4})/hpe_(?:aruba_)?networking_-_(hpesb[a-z]{2}[0-9]{5}|[0-9]{4}-[0-9]{3})\.json", re.I
)
VERSION = re.compile(r"(?:(?:ML|FL|GL|LL)\.)?(10)\.([0-9]{2})\.([0-9]{4})")
RANGE = re.compile(r">=((?:10|16)\.[0-9]{2}\.[0-9]{4})\|<=((?:10|16)\.[0-9]{2}\.[0-9]{4})")
AOS_S_VERSION = re.compile(r"(16)\.([0-9]{2})\.([0-9]{4})")
AOS_S_PREFIXED = re.compile(r"(?:KB|WC|YA|YB|YC)\.(16\.11\.[0-9]{4})")
VENDOR_NAMES = {"HPE Networking", "HPE Aruba Networking"}
# Both exact family labels occur in the official HPE Networking CSAF index.
# HPESBNW05062 uses ArubaOS-CX, but its version IDs retain AOS-CX.
CX_FAMILY_NAMES = {"AOS-CX", "ArubaOS-CX"}
AOS_S_FAMILY_NAMES = {"AOS-Switch (AOS-S)"}
AOS_S_PRODUCT_NAMES = {"HPE Networking AOS-Switch (AOS-S)"}
PRODUCT_LABELS = {"aos-cx": "AOS-CX", "aos-s": "AOS-Switch (AOS-S)"}
PRODUCT_NAMES = {"AOS-CX", "HPE Networking AOS-CX", "HPE Aruba Networking AOS-CX",
                 "HPE Aruba Networking ArubaOS-CX"}
MODEL_NAMES = {"HPE Networking AOS-CX Switch Series", "HPE Aruba Networking AOS-CX Switch Series"}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
MAX_BYTES = 8_000_000


def version(value: object, family: str = "aos-cx") -> tuple[int, int, int] | None:
    if not isinstance(value, str):
        return None
    if family == "aos-s":
        # Official 16.11 release history identifies these five firmware prefixes.
        # They are not independent product identities, but are never extrapolated
        # to other branches or model-to-release upgrade compatibility.
        prefixed = AOS_S_PREFIXED.fullmatch(value)
        match = AOS_S_VERSION.fullmatch(prefixed[1] if prefixed else value)
    elif family == "aos-cx":
        match = VERSION.fullmatch(value)
    else:
        return None
    if match is None:
        return None
    return (int(match[1]), int(match[2]), int(match[3]))


def display_version(value: tuple[int, int, int]) -> str:
    return f"{value[0]}.{value[1]:02d}.{value[2]:04d}"


def source_id(url: str) -> str:
    parts = urlsplit(url)
    match = PATH.fullmatch(parts.path)
    if (parts.scheme != "https" or parts.netloc != HOST or parts.query or parts.fragment or not match):
        raise ValueError("unapproved HPE CSAF source URL")
    return match[2].upper() if match[2].lower().startswith("hpesb") else "ARUBA-PSA-" + match[2]


def is_source(url: object) -> bool:
    try:
        if isinstance(url, str):
            source_id(url)
            return True
    except ValueError:
        pass
    return False


def index_url(year: int) -> str:
    if not 2020 <= year <= 2100:
        raise ValueError("invalid HPE advisory year")
    return f"https://{HOST}/{year}/"


def discover(raw: bytes, year: int) -> list[str]:
    if len(raw) > MAX_BYTES:
        raise ValueError("HPE index too large")
    base = index_url(year)
    found: set[str] = set()

    class Links(HTMLParser):
        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            if tag != "a":
                return
            for key, value in attrs:
                if key == "href" and value is not None and PATH.fullmatch(f"/{year}/{value}"):
                    found.add(base + value)
    Links().feed(raw.decode("utf-8"))
    if not found or len(found) > 500:
        raise ValueError("HPE index unrecognized or outside limits")
    return sorted(found)


def index_observations(raw: bytes, year: int) -> list[tuple[str, str | None]]:
    """Use official directory mtime/size as change hints, never publication dates."""
    urls = discover(raw, year)
    hints: dict[str, str] = {}
    pattern = re.compile(
        r'<a href="([^"<>]+)">[^<>]+</a>\s+([0-9]{2}-[A-Za-z]{3}-[0-9]{4} [0-9]{2}:[0-9]{2})'
        r' +([0-9]{1,10})\s*$', re.M)
    for match in pattern.finditer(raw.decode("utf-8")):
        url = index_url(year) + match[1]
        if url in urls:
            token = match[2] + ":" + match[3]
            if url in hints and hints[url] != token:
                raise ValueError("conflicting HPE directory metadata")
            hints[url] = token
    return [(url, hints.get(url)) for url in urls]


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("invalid HPE release date")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("missing HPE release timezone")
    return result


@dataclass(frozen=True)
class Rule:
    lower: tuple[int, int, int]
    upper: tuple[int, int, int]
    family: str

    def matches(self, actual: tuple[int, int, int]) -> bool:
        return self.lower <= actual <= self.upper


def _rule(node: dict[str, Any], family: str) -> Rule | None:
    product = node.get("product")
    product_names = AOS_S_PRODUCT_NAMES if family == "aos-s" else PRODUCT_NAMES
    if not isinstance(product, dict) or product.get("name") not in product_names:
        return None
    helper = product.get("product_identification_helper", {})
    if not isinstance(helper, dict) or set(helper) - {"model_numbers"}:
        return None
    models = helper.get("model_numbers", [])
    if (not isinstance(models, list) or (family == "aos-s" and models)
            or not all(isinstance(m, str) and m in MODEL_NAMES for m in models)):
        return None
    pid = product.get("product_id")
    if not isinstance(pid, str):
        return None
    if family == "aos-cx":
        pid = pid.removesuffix("_aos-cx").removeprefix("AOS-CX ")
        name_prefix = "AOS-CX"
    else:
        # Source evidence is a bare AOS-S numeric version; prefixed observed
        # inventory versions do not authorize interpreting qualified source IDs.
        name_prefix = "AOS-S"
    if node.get("category") == "product_version" and node.get("name") in {pid, f"{name_prefix} {pid}"}:
        if family == "aos-s" and not AOS_S_VERSION.fullmatch(pid):
            return None
        bound = version(pid, family)
        return Rule(bound, bound, family) if bound is not None else None
    match = RANGE.fullmatch(pid)
    if (node.get("category") == "product_version_range" and match
            and node.get("name") == "vers:semver/" + pid):
        low, high = version(match[1], family), version(match[2], family)
        if low is not None and high is not None and low[:2] == high[:2] and low <= high:
            return Rule(low, high, family)
    return None


@dataclass(frozen=True)
class Document:
    advisory_id: str
    digest: str
    url: str
    published: datetime
    revised: datetime
    title: str
    products: frozenset[str]
    cves: tuple[str, ...]
    raw: dict[str, Any]
    rules: dict[str, Rule | None]
    scope_complete: bool
    rule_families: dict[str, str]
    other_ids: frozenset[str] = frozenset()

    @property
    def id(self) -> str:
        return self.advisory_id

    @property
    def announced(self) -> date:
        return self.published.date()

    @property
    def updated(self) -> date:
        return self.revised.date()


def parse(raw: bytes, url: str) -> Document:
    try:
        return _parse(raw, url)
    except (KeyError, TypeError, AttributeError, RecursionError, UnicodeError) as exc:
        raise ValueError("malformed HPE CSAF document") from exc


def _parse(raw: bytes, url: str) -> Document:
    aid = source_id(url)
    if len(raw) > MAX_BYTES:
        raise ValueError("HPE CSAF exceeds limit")
    doc = json.loads(raw, object_pairs_hook=no_duplicate_keys)
    metadata = doc["document"]
    publisher = metadata["publisher"]
    tracking = metadata["tracking"]
    if (metadata.get("csaf_version") not in {"2.0", "2.1"} or publisher.get("category") != "vendor"
            or publisher.get("name") not in VENDOR_NAMES
            or publisher.get("namespace") not in {"https://www.hpe.com/support/security-response-policy",
                "http://www.hpe.com/support/security-response-policy",
                "https://www.arubanetworks.com/support-services/sirt/",
                "https://support.hpe.com/hpesc/public/docDisplay?docLocale=en_US&docId=a00100637en_us"}
            or tracking.get("id") != aid and not (
                aid == "ARUBA-PSA-2024-003" and tracking.get("id") == "ARUBA-PSA-2024-0003")
            or tracking.get("status") not in {"final", "interim"}):
        raise ValueError("unverified HPE publisher or document identity")
    published = _timestamp(tracking["initial_release_date"])
    updated = _timestamp(tracking["current_release_date"])
    title = metadata.get("title")
    if not isinstance(title, str) or not title.strip() or len(title) > 500:
        raise ValueError("invalid HPE advisory title")
    vulnerabilities = doc.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or not 1 <= len(vulnerabilities) <= 100:
        raise ValueError("HPE vulnerability count outside limits")
    cves = tuple(sorted({v["cve"] for v in vulnerabilities if isinstance(v, dict)
                         and isinstance(v.get("cve"), str) and CVE.fullmatch(v["cve"])}))
    tree = doc.get("product_tree", {})
    roots = tree.get("branches", [])
    complete = not (set(tree) - {"branches"})
    rules: dict[str, Rule | None] = {}
    foreign_ids: set[str] = set()
    scoped: set[str] = set()
    rule_families: dict[str, str] = {}
    unidentified_family = False
    if not isinstance(roots, list) or not 1 <= len(roots) <= 100:
        raise ValueError("HPE product tree outside limits")
    for vendor in roots:
        if (isinstance(vendor, dict) and vendor.get("category") == "vendor"
                and vendor.get("name") in {"HPE Networking Instant On", "HPE Networking Instant On Switches"}
                and isinstance(vendor.get("branches"), list) and vendor["branches"]
                and all(isinstance(branch, dict) and branch.get("category") == "product_name"
                        and branch.get("name") in {"Instant On ",
                            "HPE Networking Instant On Switch models 1830, 1930, and 1960"}
                        for branch in vendor["branches"])):
            # Exact separately branded product-only trees observed in the
            # official HPE index; neither product family is AOS-CX.
            continue
        if (not isinstance(vendor, dict) or vendor.get("category") != "vendor"
                or vendor.get("name") not in VENDOR_NAMES):
            complete = False
            unidentified_family = True
            continue
        for family in vendor.get("branches", []):
            if (not isinstance(family, dict) or family.get("category") != "product_name"
                    or not isinstance(family.get("name"), str) or not family["name"]):
                complete = False
                unidentified_family = True
                continue
            key = ("aos-cx" if family.get("name") in CX_FAMILY_NAMES else
                   "aos-s" if family.get("name") in AOS_S_FAMILY_NAMES else None)
            if key is None:
                # Exact foreign families stay separate from both supported
                # switch OS identities. Never interpret their version IDs.
                leaves = list(family.get("branches", []))
                seen = 0
                while leaves:
                    node = leaves.pop()
                    seen += 1
                    if not isinstance(node, dict) or seen > 1000:
                        complete = False
                        break
                    product = node.get("product")
                    if isinstance(product, dict) and isinstance(product.get("product_id"), str):
                        pid = product["product_id"]
                        if pid in rules or pid in foreign_ids:
                            complete = False
                        foreign_ids.add(pid)
                    leaves.extend(node.get("branches", []))
                continue
            scoped.add(key)
            for node in family.get("branches", []):
                if not isinstance(node, dict):
                    complete = False
                    continue
                product = node.get("product")
                pid = product.get("product_id") if isinstance(product, dict) else None
                if not isinstance(pid, str) or len(pid) > 200 or pid in rules or pid in foreign_ids:
                    complete = False
                    continue
                rules[pid] = _rule(node, key)
                rule_families[pid] = key
                if len(rules) > 1000:
                    raise ValueError("HPE product rules outside limits")
    if not scoped and unidentified_family:
        raise ValueError("unresolved HPE product family scope")
    if scoped and updated < published:
        raise ValueError("HPE revision predates initial publication")
    return Document(aid, hashlib.sha256(raw).hexdigest(), url, published, updated, title,
                    frozenset(scoped), cves, doc, rules, complete, rule_families,
                    frozenset(foreign_ids))


def evaluate(document: Document, software: AssetSoftware) -> Applicability:
    from beacon.matching import Applicability
    from beacon.software_identity import inventory_product

    def result(state: MatchState, reason: str, pointers: tuple[str, ...] | list[str] = (),
               fixed: str | None = None) -> Applicability:
        return Applicability(state, "UNKNOWN", document.advisory_id, document.digest,
                             tuple(pointers), reason, fixed)

    family = inventory_product("hpe", software.product)
    actual = version(software.version, family)
    if (actual is None or software.platform or software.edition
            or family not in document.products or not document.scope_complete):
        return result("UNKNOWN", "HPE CSAF product or version scope requires review")
    states: list[str] = []
    pointers: list[str] = []
    fixes: set[tuple[int, int, int]] | None = None
    for n, vulnerability in enumerate(document.raw["vulnerabilities"]):
        if not isinstance(vulnerability, dict):
            return result("UNKNOWN", "HPE CSAF vulnerability requires review")
        statuses = vulnerability.get("product_status")
        if (not isinstance(statuses, dict)
                or set(statuses) - {"known_affected", "known_not_affected", "fixed"}):
            return result("UNKNOWN", "HPE CSAF unsupported product status")
        hits: set[str] = set()
        local_pointers: list[str] = []
        fixed_versions: set[tuple[int, int, int]] = set()
        affected_rules: list[Rule] = []
        scoped_status = False
        for status, ids in statuses.items():
            if not isinstance(ids, list):
                return result("UNKNOWN", "HPE CSAF malformed product status")
            for i, pid in enumerate(ids):
                if isinstance(pid, str) and (pid in document.other_ids or
                        (pid in document.rule_families and document.rule_families[pid] != family)):
                    continue
                scoped_status = True
                rule = document.rules.get(pid) if isinstance(pid, str) else None
                if rule is None:
                    return result("UNKNOWN", "HPE CSAF unverified product rule")
                if rule.matches(actual):
                    hits.add("AFFECTED" if status == "known_affected" else "NOT_AFFECTED")
                    local_pointers.append(f"/vulnerabilities/{n}/product_status/{status}/{i}")
                if status == "known_affected":
                    affected_rules.append(rule)
                if (status == "fixed" and rule.lower == rule.upper and rule.lower[:2] == actual[:2]
                        and rule.lower > actual):
                    fixed_versions.add(rule.lower)
        if not scoped_status:
            continue
        if len(hits) != 1:
            states.append("UNKNOWN")
        else:
            states.append(hits.pop())
            pointers.extend(local_pointers)
        # Only exact fixed builds explicitly asserted per vulnerability. Do not
        # infer later builds or use a vendor fix in another software branch.
        fixed_versions = {target for target in fixed_versions if not any(
            rule.matches(target) for rule in affected_rules)}
        fixes = fixed_versions if fixes is None else fixes & fixed_versions
    if "AFFECTED" in states:
        fixed = display_version(min(fixes)) if fixes and "UNKNOWN" not in states else None
        return result("AFFECTED", f"HPE CSAF explicit {PRODUCT_LABELS[family]} affected version",
                      pointers, fixed)
    if states and all(state == "NOT_AFFECTED" for state in states):
        return result("NOT_AFFECTED",
                      f"HPE CSAF explicit {PRODUCT_LABELS[family]} fixed or unaffected version", pointers)
    return result("UNKNOWN", "HPE CSAF no unambiguous status for the installed version", pointers)
