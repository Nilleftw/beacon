"""Public Meraki release observations, not Dashboard upgrade eligibility."""
from __future__ import annotations

import hashlib
import re

import httpx

from beacon.cisco_asa_releases import _Document
from beacon.fortios_releases import Document, Release

ROOT = "https://documentation.meraki.com/"
RESTRICTIONS = (ROOT + "Platform_Management/Product_Information/Compatibility_and_Firmware/"
                "Firmware_Upgrades/Product_Firmware_Version_Restrictions")
MR_CURRENT = (ROOT + "Wireless/Product_Information/Compatibility_and_Firmware/"
              "MR_Firmware_Release_Status_and_Nomenclature")
MR_HISTORY = (ROOT + "Wireless/Product_Information/Compatibility_and_Firmware/MR_Firmware_Release_Notes")
SOURCES = frozenset({RESTRICTIONS, MR_CURRENT, MR_HISTORY})
MAX_BYTES = 500_000
FAMILIES = {"mx": "Meraki MX", "z": "Meraki Z", "mr": "Meraki MR", "ms": "Meraki MS"}
PART = r"(?:0|[1-9][0-9]{0,3})"
FULL = rf"{PART}\.{PART}\.{PART}"
HEADER = ["Product", "Minimum Runnable Firmware", "Maximum Runnable Firmware"]


class Restrictions(_Document):
    """Attach each table to its visible product heading; reject incomplete tables."""

    def __init__(self, html: str):
        self.heading = ""
        self.heading_parts: list[str] = []
        self.section = ""
        self.sections: list[str] = []
        super().__init__(html)
        if self.table is not None or self.heading:
            raise ValueError("Truncated Meraki restrictions document")

    def handle_starttag(self, tag: str, values: list[tuple[str, str | None]]) -> None:
        if tag in {"h2", "h3"} and self.depth == 0:
            self.heading, self.heading_parts = tag, []
            self.section = ""
        super().handle_starttag(tag, values)

    def handle_data(self, data: str) -> None:
        if self.heading:
            self.heading_parts.append(data)
        super().handle_data(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == self.heading:
            self.section = " ".join("".join(self.heading_parts).split())
            self.heading = ""
        if tag == "table" and self.depth == 1:
            self.sections.append(self.section)
        super().handle_endtag(tag)


def _row(version: str, raw: bytes, source: str, models: set[str]) -> Release:
    return {"version": version, "build": "", "models": sorted(models),
            "kind": "standard" if models else "family", "source": source,
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            **({"compatibility_source": source} if models else {})}


def _version(label: str, family: str) -> str | None:
    prefix = "MX" if family in {"mx", "z"} else family.upper()
    # A two-part MS version is a complete supported inventory spelling.
    # Other shortened Meraki values describe trains; never synthesize .0.
    pattern = rf"{prefix} ({FULL}|{PART}\.{PART})" if family == "ms" else rf"{prefix} ({FULL})"
    match = re.fullmatch(pattern, label)
    return match[1] if match else None


def parse_restrictions(raw: bytes, family: str) -> list[Release]:
    if len(raw) > MAX_BYTES or family not in FAMILIES:
        raise ValueError("Unsupported Meraki restrictions source")
    html = raw.decode("utf-8")
    headings = Document(html).blocks
    if headings.count(("h1", "Product Firmware Version Restrictions")) != 1:
        raise ValueError("Unexpected Meraki restrictions title")
    doc = Restrictions(html)
    section = "MX" if family in {"mx", "z"} else "MR/CW" if family == "mr" else "MS"
    candidates = [table for name, table in zip(doc.sections, doc.tables, strict=True)
                  if name == section and table.rows and [c.text for c in table.rows[0]] == HEADER]
    if len(candidates) != 1 or not candidates[0].valid:
        raise ValueError("Missing or ambiguous Meraki restrictions table")

    result: dict[str, set[str]] = {}
    seen: set[str] = set()
    for cells in candidates[0].rows[1:]:
        if len(cells) != 3 or any(c.rowspan != "1" or c.colspan != "1" for c in cells):
            raise ValueError("Unexpected Meraki restrictions row")
        label, minimum, maximum = (c.text for c in cells)
        # Exact publicly named product identities; no delimiter expansion,
        # no deriving MS SKUs from a series or importing CW/CS devices.
        prefix = {"mx": r"MX[0-9]{2,3}[A-Z]*", "z": r"Z[0-9][A-Z]*",
                  "mr": r"MR[0-9]{2}[A-Z]*", "ms": r"MS[0-9]{2,3}(?:-[0-9]{1,2}[A-Z0-9]*)?"}[family]
        exact = {name for name in label.split() if re.fullmatch(prefix, name)}
        if family == "ms":
            # The MS restrictions table names series, not exact orderable
            # model variants. Releases are observations only.
            model_pairs = set()
        else:
            model_pairs = exact
        # MX/Z share one table but not every release is established for both.
        # An explicit slash label establishes the family only.
        if not exact and not any(re.match({"mx": r"MX[0-9]", "z": r"Z[0-9]",
                                           "mr": r"MR[0-9]", "ms": r"MS[0-9]"}[family], item)
                                 for item in label.split()):
            continue
        if seen & exact:
            raise ValueError("Duplicate Meraki restrictions model")
        seen.update(exact)
        for label in (minimum, maximum):
            version = _version(label, family)
            if version:
                result.setdefault(version, set()).update(model_pairs)
        if family == "ms":
            # The vendor documents an exact maximum before explanatory prose;
            # never extract the explicitly unavailable 17.2.1 in the same cell.
            if maximum.startswith("MS 17.2.2 MS 17.2.1 is not available for these devices"):
                result.setdefault("17.2.2", set())
            if maximum.startswith("MS 16.9 MS 17 is not available for these devices"):
                result.setdefault("16.9", set())
    if family == "mx":
        # Vendor examples distinguish the actual device build from the newer
        # configured cloud network build. Only the actual build is evidence.
        examples = {
            "MX84": ("For example, an MX84 appliance configured to run MX 18.211.6 "
                     "will instead run MX 18.107.13."),
            "MX100": ("if a network with an MX100 device is upgraded to MX 18.211.2, "
                      "it will run MX 18.107.13."),
        }
        for model, example in examples.items():
            if model in seen and any(tag == "p" and example in text for tag, text in headings):
                result.setdefault("18.107.13", set()).add(model)
    if not result:
        raise ValueError("No exact Meraki release observations")
    return [_row(version, raw, RESTRICTIONS, models) for version, models in sorted(result.items())]


def parse_mr_history(raw: bytes) -> list[Release]:
    if len(raw) > MAX_BYTES:
        raise ValueError("Oversized MR release history")
    blocks = Document(raw.decode("utf-8")).blocks
    if (len([text for tag, text in blocks if tag == "h1" and
             re.fullmatch(r"MR Firmware Release Notes \([0-9.]+ and older\)", text)]) != 1
            or blocks.count(("h2", "[ARCHIVE] MR Access Point Release notes")) != 1):
        raise ValueError("Unexpected MR release history title")
    versions = [match[1] for kind, text in blocks if kind == "h3" and
                (match := re.fullmatch(rf"MR ({FULL}(?:\.{PART})?) changelog", text))]
    if not versions or len(set(versions)) != len(versions):
        raise ValueError("Missing or duplicate MR release headings")
    return [_row(version, raw, MR_HISTORY, set()) for version in versions]


def parse_mr_current(raw: bytes) -> list[Release]:
    if len(raw) > MAX_BYTES:
        raise ValueError("Oversized MR release matrix")
    html = raw.decode("utf-8")
    if Document(html).blocks.count(("h1", "MR Firmware Release Status and Nomenclature")) != 1:
        raise ValueError("Unexpected MR release matrix title")
    candidates = [t for t in _Document(html).tables if t.valid and t.rows and
                  [c.text for c in t.rows[0]] == ["Release stage", "Current release"]]
    if len(candidates) != 1:
        raise ValueError("Missing or ambiguous MR release matrix")
    rows = candidates[0].rows[1:]
    expected = {"Beta release", "Generally Available release", "Cisco Recommended release"}
    if (len(rows) != len(expected) or any(len(row) != 2 for row in rows)
            or {row[0].text for row in rows} != expected):
        raise ValueError("Unexpected MR release matrix stages")
    # Beta is deliberately not a recommended or general availability choice.
    versions = [match[1] for label, version in ((r[0].text, r[1].text) for r in rows)
                if label != "Beta release" and (match := re.fullmatch(rf"MR ({FULL}(?:\.{PART})?)", version))]
    if not versions:
        raise ValueError("No current MR releases")
    return [_row(v, raw, MR_CURRENT, set()) for v in sorted(set(versions))]


def fetch(client: httpx.Client, url: str) -> bytes:
    if url not in SOURCES:
        raise ValueError("Unapproved Meraki release source")
    headers = {"Accept-Encoding": "identity", "Accept": "text/html"}
    with client.stream("GET", url, headers=headers) as response:
        if (response.status_code != 200 or
                not response.headers.get("content-type", "").startswith("text/html")):
            raise ValueError("Unexpected Meraki release response")
        raw = bytearray()
        for chunk in response.iter_bytes():
            raw.extend(chunk)
            if len(raw) > MAX_BYTES:
                raise ValueError("Oversized Meraki release source")
        return bytes(raw)


def discover(client: httpx.Client, family: str) -> list[Release]:
    rows = parse_restrictions(fetch(client, RESTRICTIONS), family)
    if family == "mr":
        by_version = {str(r["version"]): r for r in parse_mr_history(fetch(client, MR_HISTORY))}
        by_version.update({str(r["version"]): r for r in parse_mr_current(fetch(client, MR_CURRENT))})
        by_version.update({str(r["version"]): r for r in rows})
        return list(by_version.values())
    return rows
