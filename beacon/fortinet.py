"""Deliberately narrow Fortinet evidence normalization; not an asset matcher.

The JSON input is OUR manual-import envelope, never a claimed vendor API.
All imported documents have incomplete coverage and unknown applicability.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit
from xml.etree import ElementTree

MAX_BYTES = 1_000_000
MAX_ROWS = 500
PRODUCTS = {
    "FortiOS": ("fortios", None),
    "FortiProxy": ("fortiproxy", None),
    "FortiManager": ("fortimanager", None),
    "FortiManager Cloud": ("fortimanager_cloud", None),
    "FortiAnalyzer": ("fortianalyzer", None),
    "FortiAnalyzer Cloud": ("fortianalyzer_cloud", None),
    "FortiAnalyzer-BigData": ("fortianalyzer_bigdata", None),
    "FortiAuthenticator": ("fortiauthenticator", None),
    "FortiMail": ("fortimail", None),
    "FortiPAM": ("fortipam", None),
    "FortiRecorder": ("fortirecorder", None),
    "FortiVoice": ("fortivoice", None),
    "FortiADC": ("fortiadc", None),
    "FortiGuest": ("fortiguest", None),
    "FortiPortal": ("fortiportal", None),
    "FortiAP": ("fortiap", None),
    "FortiAP-C": ("fortiap_c", None),
    "FortiAP-S": ("fortiap_s", None),
    "FortiAP-U": ("fortiap_u", None),
    "FortiAP-W2": ("fortiap_w2", None),
    "FortiDeceptor": ("fortideceptor", None),
    "FortiExtender": ("fortiextender", None),
    "FortiSandbox": ("fortisandbox", None),
    "FortiSwitch": ("fortiswitch", None),
    "FortiSwitchManager": ("fortiswitchmanager", None),
    "FortiWeb": ("fortiweb", None),
    "FortiClientWindows": ("forticlient", "windows"),
    "FortiClientMac": ("forticlient", "macos"),
    "FortiClientLinux": ("forticlient", "linux"),
}
INSTALLED_PRODUCT_ALIASES = {"fortiswitchos": "fortiswitch"}
Status = Literal["PARSED", "UNKNOWN"]


@dataclass(frozen=True, order=True)
class Version:
    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, text: str) -> Version:
        if not re.fullmatch(r"(?:0|[1-9]\d{0,3})\.(?:0|[1-9]\d{0,3})\.(?:0|[1-9]\d{0,3})", text):
            raise ValueError("unsupported version (expected three numeric components)")
        return cls(*(int(part) for part in text.split(".")))

    @property
    def branch(self) -> tuple[int, int]:
        return self.major, self.minor


@dataclass(frozen=True)
class Rule:
    evidence_pointer: str
    original: tuple[str, str, str]
    status: Status
    product: str | None = None
    platform: str | None = None
    edition: str | None = None
    branch: tuple[int, int] | None = None
    kind: str = "UNKNOWN"
    lower: Version | None = None
    upper: Version | None = None
    lower_inclusive: bool | None = None
    upper_inclusive: bool | None = None
    fixed: Version | None = None
    remediation: str | None = None
    issue: str | None = None


def parse_rule(row: tuple[str, str, str], pointer: str) -> Rule:
    """Recognize whole cells only. Notes, builds and unknown aliases fail closed."""
    unknown = Rule(pointer, row, "UNKNOWN", issue="unsupported or ambiguous rule")
    label, affected, solution = row
    match = re.fullmatch(r"(.+) (\d{1,4})\.(\d{1,4})", label)
    if match is None or match[1] not in PRODUCTS:
        return unknown
    product, platform = PRODUCTS[match[1]]
    branch = int(match[2]), int(match[3])
    kind = "UNKNOWN"
    lower = upper = fixed = None
    try:
        if affected == "Not affected":
            kind = "EXPLICIT_NOT_AFFECTED"
            if solution != "Not Applicable":
                return unknown
        elif affected == f"{branch[0]}.{branch[1]} all versions":
            kind = "ALL_VERSIONS_IN_BRANCH"
        elif " through " in affected:
            start, end = affected.split(" through ")
            lower, upper = Version.parse(start), Version.parse(end)
            kind = "INCLUSIVE_RANGE"
        else:
            lower = upper = Version.parse(affected)
            kind = "EXACT_VERSION"
        if lower is not None and upper is not None:
            if lower.branch != branch or upper.branch != branch or lower > upper:
                return unknown
        if kind != "EXPLICIT_NOT_AFFECTED":
            fix = re.fullmatch(r"Upgrade to (\d+\.\d+\.\d+) or above", solution)
            if fix:
                fixed = Version.parse(fix[1])
                if fixed.branch != branch or (upper is not None and fixed <= upper):
                    return unknown
            elif solution != "Migrate to a fixed release":
                return unknown
        return Rule(
            pointer, row, "PARSED", product, platform, None, branch, kind,
            lower, upper, True if lower else None, True if upper else None,
            fixed, solution,
        )
    except ValueError:
        return unknown


def advisory_url(url: str) -> str:
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or parts.netloc not in {"www.fortiguard.com", "fortiguard.fortinet.com"}
        or not re.fullmatch(r"/psirt/FG-IR-\d{2}-\d{3,4}", parts.path)
        or parts.query or parts.fragment
    ):
        raise ValueError("not an allowlisted official advisory URL")
    return parts.path.rsplit("/", 1)[1]


def utc_timestamp(value: str) -> None:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    offset = parsed.utcoffset()
    if parsed.tzinfo is None or offset is None or offset.total_seconds() != 0:
        raise ValueError("timestamp must explicitly use UTC")


def no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def normalize(raw: bytes) -> dict[str, object]:
    """Retain exact input; never mark manual excerpts complete or safe."""
    if len(raw) > MAX_BYTES:
        raise ValueError("input exceeds byte limit")
    doc = json.loads(raw, object_pairs_hook=no_duplicate_keys)
    if not isinstance(doc, dict) or set(doc) != {
        "schema", "advisory_id", "source_url", "observed_at", "provenance", "evidence"
    }:
        raise ValueError("invalid manual envelope fields")
    if doc["schema"] != "fortiwatch.manual-evidence.v1":
        raise ValueError("unsupported manual envelope schema")
    if not isinstance(doc["source_url"], str) or advisory_url(doc["source_url"]) != doc["advisory_id"]:
        raise ValueError("source/advisory identity mismatch")
    if not isinstance(doc["observed_at"], str):
        raise ValueError("invalid observation timestamp")
    utc_timestamp(doc["observed_at"])
    if not isinstance(doc["provenance"], str) or doc["provenance"] not in {
        "synthetic", "official-search-excerpt", "manual-capture"
    }:
        raise ValueError("unsupported provenance")
    evidence = doc["evidence"]
    if not isinstance(evidence, dict) or set(evidence) != {"rows", "notes"}:
        raise ValueError("evidence requires rows and notes")
    rows, notes = evidence["rows"], evidence["notes"]
    if not isinstance(notes, list) or not all(isinstance(n, str) for n in notes):
        raise ValueError("notes must be text; no HTML rendering is permitted")
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError("invalid row count")
    rules = []
    for i, row in enumerate(rows):
        if not isinstance(row, list) or len(row) != 3 or not all(isinstance(c, str) for c in row):
            raise ValueError(f"invalid row shape at /evidence/rows/{i}")
        rules.append(parse_rule((row[0], row[1], row[2]), f"/evidence/rows/{i}"))
    content = json.dumps(
        {"advisory_id": doc["advisory_id"], "source_url": doc["source_url"], "evidence": evidence},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode()
    return {
        "advisory_id": doc["advisory_id"], "source_url": doc["source_url"],
        "observed_at": doc["observed_at"], "provenance": doc["provenance"],
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "revision_sha256": hashlib.sha256(content).hexdigest(),
        "raw_evidence": raw.decode("utf-8"),
        "coverage": "INCOMPLETE", "applicability": "UNKNOWN",
        "parse_status": "PARTIAL" if rules and any(r.status == "PARSED" for r in rules) else "UNKNOWN",
        "issues": ["manual evidence is not a verified complete advisory"]
        + [f"{r.evidence_pointer}: {r.issue}" for r in rules if r.issue],
        "rules": [asdict(r) for r in rules], "notes": notes,
        "published_at": None, "updated_at": None, "withdrawn": None,
        "severity": None, "cves": [], "exposure": "UNKNOWN",
    }


def parse_rss(raw: bytes) -> tuple[tuple[str, str], ...]:
    """Synthetic RSS 2.0 discovery only. Not verified against live Fortinet XML."""
    if len(raw) > MAX_BYTES:
        raise ValueError("RSS exceeds byte limit")
    # Reject alternate encodings, DTDs and entities before XML parsing.
    text = raw.decode("utf-8-sig")
    if "\x00" in text or re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise ValueError("DTD/entities/alternate encodings forbidden")
    root = ElementTree.fromstring(text)
    channel = root.find("channel")
    if root.tag != "rss" or channel is None:
        raise ValueError("expected RSS channel")
    items = channel.findall("item")
    if len(items) > MAX_ROWS:
        raise ValueError("RSS item limit exceeded")
    references: dict[str, str] = {}
    for item in items:
        links = item.findall("link")
        if len(links) != 1 or not links[0].text:
            raise ValueError("RSS item must have exactly one advisory link")
        url = links[0].text.strip()
        references[advisory_url(url)] = url
    return tuple(sorted(references.items()))
