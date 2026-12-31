"""Netgate's official pfSense release history, not hardware compatibility.

The published support icon identifies current supported versus previous
unsupported releases at retrieval time. No support expiry date is provided.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, date, datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin

from beacon import netgate
from beacon.vendor_catalog import tables

URL = "https://docs.netgate.com/pfsense/en/latest/releases/versions.html"
MANUALS = "https://docs.netgate.com/pfsense/en/latest/solutions/index.html"
LIFECYCLE = "https://www.netgate.com/support/product-lifecycle"
# Reviewed exact Plus appliance identities. Legacy or ambiguous names are not
# mapped automatically. 1537/1541 manuals omit the form factor in the index,
# but their individual official manuals explicitly identify the 1U model.
MODELS = {
    "sg-1100/index.html": "Netgate 1100",
    "netgate-2100/index.html": "Netgate 2100",
    "netgate-4100/index.html": "Netgate 4100",
    "netgate-4200/index.html": "Netgate 4200",
    "netgate-5200/index.html": "Netgate 5200",
    "netgate-6100/index.html": "Netgate 6100",
    "netgate-8200/index.html": "Netgate 8200",
    "netgate-8300/index.html": "Netgate 8300",
    "xg-1537/index.html": "Netgate 1537",
    "xg-1541/index.html": "Netgate 1541",
    "sg-3100/index.html": "Netgate 3100",
    "sg-5100/index.html": "Netgate 5100",
    "xg-7100/index.html": "Netgate 7100 DT",
    "xg-7100-1u/index.html": "Netgate 7100 1U",
}
FORM_FACTOR_MODELS = {
    urljoin(MANUALS, path): name + " 1U" for path, name in MODELS.items()
    if name in {"Netgate 1537", "Netgate 1541"}
}
HARDWARE_URLS = (MANUALS, LIFECYCLE, *FORM_FACTOR_MODELS)
SECTION = {"pfsense-plus-software": "pfSense Plus", "pfsense-ce-software": "pfSense CE"}
HEADER = ["Version", "Support", "Released", "Config Rev", "FreeBSD Version", "Branch"]
NOTES = re.compile(r"[0-9]+(?:[-_][0-9]+)*(?:-p[0-9]+)?\.html")


class ReleaseTable(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.sections: list[str] = []
        self.row: list[str] | None = None
        self.cell: list[str] | None = None
        self.href: str | None = None
        self.rows: list[tuple[str, list[str], str | None]] = []
        self.family: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "section":
            self.sections.append(attributes.get("id") or "")
        if tag == "tr":
            self.family = next((SECTION[section] for section in self.sections if section in SECTION), None)
            if self.family:
                self.row, self.href = [], None
        if tag in ("td", "th") and self.row is not None:
            self.cell = []
        if self.cell is None:
            return
        if tag == "img":
            self.cell.append(attributes.get("alt") or "")
        if tag == "a" and not self.row:
            if self.href is not None:
                raise ValueError("Duplicate pfSense release link")
            self.href = attributes.get("href")

    def handle_data(self, data: str) -> None:
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "section" and self.sections:
            self.sections.pop()
        if tag in ("td", "th") and self.cell is not None and self.row is not None:
            self.row.append(" ".join("".join(self.cell).split()))
            self.cell = None
        if tag == "tr" and self.row is not None and self.family:
            self.rows.append((self.family, self.row, self.href))
            self.row = None
            self.family = None


class ApplianceManuals(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.sections: list[str] = []
        self.href: str | None = None
        self.parts: list[str] = []
        self.models: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "section":
            self.sections.append(attributes.get("id") or "")
        if tag == "a" and set(self.sections) & {"physical-appliances", "end-of-life-appliances"}:
            href = attributes.get("href")
            if href in MODELS:
                self.href, self.parts = href, []

    def handle_data(self, data: str) -> None:
        if self.href:
            self.parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "section" and self.sections:
            self.sections.pop()
        if tag == "a" and self.href:
            name = " ".join("".join(self.parts).split())
            if name != MODELS[self.href] or self.href in self.models:
                raise ValueError("Unexpected pfSense appliance identity")
            self.models[self.href] = name
            self.href = None


def _hardware_date(value: str) -> str | None:
    if value in {"TBD", "TBA", ""}:
        return None
    if date.fromisoformat(value).isoformat() != value:
        raise ValueError("Invalid Netgate lifecycle date")
    return value


def parse_hardware(manuals: bytes, lifecycle: bytes, *form_factor: bytes) -> list[dict[str, Any]]:
    if len(form_factor) != len(FORM_FACTOR_MODELS) or len(manuals) > 2_000_000:
        raise ValueError("Incomplete pfSense hardware sources")
    index = ApplianceManuals()
    index.feed(manuals.decode("utf-8"))
    index.close()
    if set(index.models) != set(MODELS):
        raise ValueError("Incomplete reviewed pfSense appliance index")
    result = {
        name: {"name": name, "product": "pfSense Plus", "source": urljoin(MANUALS, path),
               "compatibility_known": False, "release_count": 0}
        for path, name in index.models.items()
        if urljoin(MANUALS, path) not in FORM_FACTOR_MODELS
    }
    for (url, name), page in zip(FORM_FACTOR_MODELS.items(), form_factor, strict=True):
        identity = f'{name.replace("Netgate ", "Netgate® ")} Firewall Appliance'.encode()
        if len(page) > 2_000_000 or identity not in page:
            raise ValueError("Unverified exact pfSense rack-mount model")
        result[name] = {"name": name, "product": "pfSense Plus", "source": url,
                        "compatibility_known": False, "release_count": 0}
    header = ["Product Information", "EOS Date", "EOL Date"]
    candidates = [table for table in tables(lifecycle) if table and table[0] == header]
    if len(candidates) != 1:
        raise ValueError("Missing or ambiguous Netgate lifecycle table")
    observed: set[str] = set()
    for row in candidates[0][1:]:
        if len(row) != 3:
            raise ValueError("Invalid Netgate lifecycle row")
        # Strip the explicitly labeled replacement text only; never strip a
        # form-factor or SKU suffix to manufacture a match.
        name = row[0].split(" Replaced by:", 1)[0].split(" There is no replacement product.", 1)[0]
        if name not in result:
            continue
        if name in observed:
            raise ValueError("Duplicate Netgate lifecycle model")
        observed.add(name)
        sale, eol = map(_hardware_date, row[1:])
        if sale and eol and sale > eol:
            raise ValueError("Conflicting Netgate lifecycle dates")
        if sale:
            result[name]["hardware_eos"] = sale
        if eol:
            result[name]["hardware_eol"] = eol
        if sale or eol:
            result[name]["hardware_eol_source"] = LIFECYCLE
    if not observed:
        raise ValueError("Missing reviewed Netgate lifecycle identities")
    return sorted(result.values(), key=lambda row: row["name"])


def build_catalog(raw: bytes, *hardware: bytes) -> dict[str, Any]:
    if len(raw) > 2_000_000:
        raise ValueError("pfSense release table exceeds size bound")
    parser = ReleaseTable()
    parser.feed(raw.decode("utf-8"))
    parser.close()
    result: dict[tuple[str, str], dict[str, Any]] = {}
    supported: set[str] = set()
    seen_header: set[str] = set()
    today = datetime.now(UTC).date()
    for family, cells, href in parser.rows:
        if cells == HEADER:
            seen_header.add(family)
            continue
        if family not in seen_header or len(cells) != len(HEADER):
            raise ValueError("Invalid pfSense release table shape")
        version, state, released = cells[:3]
        if state == "fa-clock":
            if released != "TBD":
                raise ValueError("Conflicting future pfSense release date")
            continue
        if state not in {"fa-check", "fa-times"} or netgate.version(family, version) is None:
            raise ValueError("Unrecognized or changed pfSense release identity")
        day = date.fromisoformat(released)
        if day > today or day.isoformat() != released:
            raise ValueError("Invalid pfSense release publication date")
        if href is not None and not NOTES.fullmatch(href):
            raise ValueError("Unexpected pfSense release note link")
        key = family, version
        if key in result:
            raise ValueError("Duplicate pfSense release")
        if state == "fa-check":
            supported.add(family)
        result[key] = {
            "product": family, "version": version, "models": [],
            "source": urljoin(URL, href) if href else URL,
            "kind": "release-notes" if href else "release-history",
            "published_at": released,
            "vendor_eol": state == "fa-times", "support_source": URL,
        }
    if (set(seen_header) != set(SECTION.values()) or supported != set(SECTION.values())
            or any(sum(product == family for product, _ in result) < 3 for family in SECTION.values())):
        raise ValueError("Incomplete pfSense release history")
    if hardware and len(hardware) != len(HARDWARE_URLS):
        raise ValueError("Incomplete pfSense hardware sources")
    models = parse_hardware(hardware[0], hardware[1], *hardware[2:]) if hardware else []
    return {
        "vendor": "netgate", "scope": "Official pfSense CE and Plus release history and support flags",
        "models": models, "releases": sorted(result.values(), key=lambda row: (
            row["product"], netgate.version(row["product"], row["version"]) or (0, 0, 0, 0))),
        "unresolved_model_groups": [], "sources": [
            {"url": url, "sha256": hashlib.sha256(page).hexdigest()}
            for url, page in zip((URL, *HARDWARE_URLS) if hardware else (URL,), (raw, *hardware), strict=True)
        ],
        "limitations": [
            "The vendor support flag describes the release at retrieval, not its end-of-support date.",
            "No model-specific firmware compatibility or supported upgrade path is asserted.",
            "Reviewed pfSense Plus appliance identities and explicit hardware EOL dates only; hardware EOL "
            "does not establish the end of software updates. No CE hardware catalog is claimed.",
            "Future and unified releases are not included; CE and Plus versions are distinct.",
        ],
    }
