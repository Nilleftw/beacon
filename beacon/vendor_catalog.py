"""Public inventory metadata. Source-declared train support is not an upgrade path."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlparse
from xml.etree import ElementTree

from sqlalchemy import Connection, text

from beacon import network_lifecycle
from beacon.cisco_lifecycle import Lifecycle
from beacon.vendor_modules import archive_catalog_visible

MATRIX = (
    "https://docs.paloaltonetworks.com/compatibility-matrix/reference/"
    "supported-os-releases-by-model/palo-alto-networks-next-gen-firewalls"
)
SITEMAP = "https://docs.paloaltonetworks.com/sitemap.xml"
LIFECYCLE = (
    "https://www.paloaltonetworks.com/services/support/end-of-life-announcements/hardware-end-of-life-dates"
)
PAN_URLS = (MATRIX, SITEMAP, LIFECYCLE)
MAX_BYTES = 8_000_000
MODEL = re.compile(r"(?:PA|VM)-[0-9][A-Z0-9-]{0,40}")
VERSION = re.compile(r"([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,3})(?:-h([0-9]{1,4}))?")
TRAIN = re.compile(r"[0-9]{1,2}\.[0-9]{1,2}")
RELEASE_URL = re.compile(
    r"/(?:pan-os/(\d{1,2})-(\d{1,2})/pan-os-release-notes|"
    r"ngfw/release-notes/(\d{1,2})-(\d{1,2}))"
    r"(?:/[a-z0-9-]+){0,4}/"
    r"pan-os-(\d{1,2})-(\d{1,2})-(\d{1,3})(?:-h(\d{1,4}))?-(addressed|known)-issues$"
)



def version_key(value: str) -> tuple[int, int, int, int] | None:
    match = VERSION.fullmatch(value)
    return (int(match[1]), int(match[2]), int(match[3]), int(match[4] or 0)) if match else None


class Tables(HTMLParser):
    """Tolerates vendor div wrappers within tr; excludes superscript footnote markers."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[list[list[str]]] = []
        self.table: list[list[str]] | None = None
        self.row: list[str] | None = None
        self.cell: list[str] | None = None
        self.sup = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            self.table = []
        elif tag == "tr" and self.table is not None:
            self.row = []
        elif tag in {"td", "th"} and self.row is not None:
            self.cell = []
        elif tag == "sup":
            self.sup += 1
        elif tag in {"br", "p", "div"} and self.cell is not None:
            self.cell.append(" ")

    def handle_data(self, data: str) -> None:
        if self.cell is not None and not self.sup:
            self.cell.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "sup":
            self.sup = max(0, self.sup - 1)
        elif tag in {"td", "th"} and self.cell is not None and self.row is not None:
            self.row.append(" ".join("".join(self.cell).split()))
            self.cell = None
        elif tag == "tr" and self.row is not None and self.table is not None:
            self.table.append(self.row)
            self.row = None
        elif tag == "table" and self.table is not None:
            self.tables.append(self.table)
            self.table = None
        elif tag in {"div", "p"} and self.cell is not None:
            self.cell.append(" ")


def tables(raw: bytes) -> list[list[list[str]]]:
    if len(raw) > MAX_BYTES:
        raise ValueError("Catalog source too large")
    doc = Tables()
    doc.feed(raw.decode("utf-8"))
    return doc.tables


def exact_models(value: str) -> list[str]:
    # Expand only explicitly enumerated model identifiers. Do not invent SKUs from
    # family labels, series, flexible compute offerings or abbreviated names.
    normalized = re.sub(r"\band\b", ",", value)
    names = [name.strip().removeprefix("PAN-") for name in normalized.split(",") if name.strip()]
    return names if names and all(MODEL.fullmatch(name) for name in names) else []


def parse_matrix(raw: bytes) -> tuple[dict[str, dict[str, str | None]], dict[str, dict[str, str | None]]]:
    candidates = [t for t in tables(raw) if t and t[0] and t[0][0] == "Palo Alto Networks Firewall Model"]
    if len(candidates) != 1:
        raise ValueError("Missing or ambiguous PAN-OS matrix")
    table = candidates[0]
    trains = [cell.removeprefix("PAN-OS ") for cell in table[0][1:]]
    if not trains or len(set(trains)) != len(trains) or not all(TRAIN.fullmatch(x) for x in trains):
        raise ValueError("Invalid train header")
    # Vendor's matrix footnote sets a global minimum for the 12.1 column.
    global_min = {}
    if "12.1" in trains:
        footnote = re.search(rb"The support for PAN-OS 12\.x begins at version (12\.1\.[0-9]+)\.", raw)
        if not footnote:
            raise ValueError("Missing PAN-OS 12.1 minimum-version footnote")
        global_min["12.1"] = footnote[1].decode("ascii")
    result: dict[str, dict[str, str | None]] = {}
    families: dict[str, dict[str, str | None]] = {}
    for row in table[1:]:
        if not row or len(row) == 1:
            continue
        if len(row) != len(trains) + 1:
            raise ValueError("Unexpected matrix shape")
        names = exact_models(row[0])
        compatible: dict[str, str | None] = {}
        for train, cell in zip(trains, row[1:]):
            if cell in {"—", "–", "-", "\u2014"}:
                continue
            if cell in {"√", "✓"}:
                compatible[train] = global_min.get(train)
                continue
            match = re.fullmatch(r"[√✓] (" + VERSION.pattern + r") & later", cell)
            if not match or not match[1].startswith(train + "."):
                # Unsupported qualifier is not evidence that every version in the train works.
                continue
            minimum = match[1]
            compatible[train] = minimum
        if not names:
            families[row[0]] = compatible
        for name in names:
            if name in result:
                raise ValueError("Duplicate model row")
            result[name] = compatible
    if not result or "PA-220" not in result:
        raise ValueError("Incomplete matrix")
    return result, families


def parse_sitemap(raw: bytes) -> dict[str, str]:
    if len(raw) > MAX_BYTES or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("Unsafe release index")
    root = ElementTree.fromstring(raw)
    releases: dict[str, str] = {}
    for node in root.findall("{*}url/{*}loc"):
        url = node.text or ""
        p = urlparse(url)
        m = RELEASE_URL.fullmatch(p.path)
        if p.scheme != "https" or p.netloc != "docs.paloaltonetworks.com" or p.query or p.fragment or not m:
            continue
        major, minor, new_major, new_minor, ma, mi, patch, hotfix, kind = m.groups()
        if (major or new_major, minor or new_minor) != (ma, mi):
            continue
        version = f"{ma}.{mi}.{patch}" + (f"-h{hotfix}" if hotfix else "")
        # Prefer addressed issues over known issues for the same published version.
        if version not in releases or kind == "addressed":
            releases[version] = url
    if not releases:
        raise ValueError("No version-specific release-notes links")
    return releases


def date(value: str) -> str | None:
    value = re.sub(r"(\d+)(?:st|nd|rd|th),", r"\1,", value).removesuffix(" (EOL)")
    for fmt in ("%b %d, %Y", "%B %d, %Y"):
        try:
            return datetime.strptime(value, fmt).date().isoformat()
        except ValueError:
            pass
    return None


def parse_lifecycle(raw: bytes) -> tuple[dict[str, dict[str, str]], dict[str, list[str]]]:
    candidates = [
        t
        for t in tables(raw)
        if t and t[0][:3] == ["End-of-Sale Product", "End-of-Sale Date", "End-of-Life Date"]
    ]
    if len(candidates) != 1:
        raise ValueError("Missing or ambiguous lifecycle table")
    result: dict[str, dict[str, str]] = {}
    groups: dict[str, list[str]] = {}
    for row in candidates[0][1:]:
        if len(row) < 3:
            continue
        label = row[0]
        group = re.fullmatch(r"(PA-[0-9]+ Series) ((?:\([^()]+\)\s*)+)", label)
        # Match only vendor-enumerated device identifiers; never map system cards
        # and accessory part numbers to the entire firewall series.
        if group:
            names = exact_models(",".join(re.findall(r"\(([^()]+)\)", group[2])))
            if not names or not all(re.fullmatch(r"PA-[0-9]+[A-Z]?(?:-ZTP)?", n) for n in names):
                continue
        else:
            names = exact_models(label)
            if not names and all(re.fullmatch(r"PAN-PA-[0-9]+[A-Z]?", n) for n in label.split()):
                names = [name.removeprefix("PAN-") for name in label.split()]
        if not names:
            continue
        sale, support = date(row[1]), date(row[2])
        if sale and support and sale <= support:
            if group:
                groups[group[1]] = names
            for name in names:
                if name in result:
                    raise ValueError("Conflicting lifecycle evidence")
                result[name] = {"end_of_sale": sale, "end_of_support": support, "support_source": LIFECYCLE}
                if len(row) >= 5 and candidates[0][0][4] == "Last Supported OS ^":
                    # Only an explicitly designated plain PAN-OS train, never a chassis/accessory guess.
                    last = re.match(r"^PAN-OS ([0-9]{1,2}\.[0-9]{1,2})(?:\s|$)", row[4])
                    if last:
                        result[name]["vendor_last_supported_train"] = last[1]
    if not result:
        raise ValueError("No exact model lifecycle dates")
    return result, groups


def supports(trains: dict[str, str | None], version: str) -> bool:
    key = version_key(version)
    if not key:
        return False
    train = f"{key[0]}.{key[1]}"
    if train not in trains:
        return False
    minimum = trains[train]
    if not minimum:
        return True
    minimum_key = version_key(minimum)
    return minimum_key is not None and key >= minimum_key


def build_panos(matrix: bytes, release_index: bytes, lifecycle: bytes, *,
                software_lifecycle: bytes | None = None) -> dict[str, Any]:
    models, families = parse_matrix(matrix)
    versions = parse_sitemap(release_index)
    dates, groups = parse_lifecycle(lifecycle)
    for family, members in groups.items():
        if family in families:
            compatible = families.pop(family)
            for name in members:
                if name in models and models[name] != compatible:
                    raise ValueError("Conflicting model and series compatibility evidence")
                models[name] = compatible
    # Lifecycle-only discontinued devices remain recordable, without inventing
    # firmware compatibility for hardware missing from the current matrix.
    all_models = set(models) | {name for name in dates if re.fullmatch(r"PA-[0-9]+[A-Z]?(?:-ZTP)?", name)}
    ordered_versions = sorted(versions.items(), key=lambda item: version_key(item[0]) or (0, 0, 0, 0))
    result: dict[str, Any] = {
        "vendor": "palo_alto",
        "product": "PAN-OS",
        "scope": "documented release and train compatibility",
        "models": [
            {
                "name": name,
                "trains": models.get(name, {}),
                "compatibility_known": name in models,
                **dates.get(name, {}),
            }
            for name in sorted(all_models)
        ],
        "unresolved_model_groups": sorted(families),
        "releases": [
            {
                "version": version,
                "source": url,
                "compatibility_source": MATRIX,
                "kind": "release-notes",
                "models": [
                    name for name, compatible in sorted(models.items()) if supports(compatible, version)
                ],
            }
            for version, url in ordered_versions
        ],
        "sources": [
            {"url": url, "sha256": hashlib.sha256(raw).hexdigest()}
            for url, raw in zip(PAN_URLS, (matrix, release_index, lifecycle))
        ],
        "limitations": [
            "Release notes are not evidence of download availability or a supported upgrade path.",
            "Model groups and any unrecognized compatibility qualifiers need separate verification.",
        ],
    }
    if software_lifecycle is not None:
        result["software_lifecycle"] = network_lifecycle.parse_panos_software(software_lifecycle)
        result["sources"].append(
            network_lifecycle.source(network_lifecycle.PAN_SOFTWARE_URL, software_lifecycle)
        )
        result["limitations"].append("General software milestone dates have model-specific exceptions.")
    return result


def public_panos_model_evidence(conn: Connection) -> dict[str, Lifecycle]:
    """Only public evidence; never infer or use another tenant's alias."""
    if not archive_catalog_visible():
        return {}
    row = conn.execute(
        text("SELECT state,payload FROM vendor_catalog_snapshots WHERE vendor='palo_alto'")
    ).first()
    if not row or not row[1]:
        return {}
    evidence: dict[str, Lifecycle] = {}
    for model in row[1].get("models", []):
        facts: Lifecycle = {"state": "unverified", "catalog_state": row[0]}
        if model.get("compatibility_known"):
            facts["panTrains"] = list(model["trains"])
            facts["panMinimums"] = model["trains"]
            facts["compatibility_source"] = MATRIX
        for key in ("end_of_support", "end_of_sale", "support_source"):
            if model.get(key):
                if key == "end_of_support":
                    facts["end_of_support"] = model[key]
                    facts["state"] = (
                        "end_of_support" if model[key] < datetime.now(UTC).date().isoformat() else "supported"
                    )
                elif key == "end_of_sale":
                    facts["end_of_sale"] = model[key]
                elif key == "support_source":
                    facts["support_source"] = model[key]
        if model.get("vendor_last_supported_train"):
            facts["vendor_last_supported_train"] = model["vendor_last_supported_train"]
        evidence[model["name"].casefold()] = facts
    return evidence

def public_network_model_evidence(conn: Connection) -> dict[tuple[str, str, str], Lifecycle]:
    """Public exact product/model pairs, independent of private inventory aliases."""
    if not archive_catalog_visible():
        return {}
    result: dict[tuple[str, str, str], Lifecycle] = {}
    rows = conn.execute(text("""
        SELECT vendor,state,payload FROM vendor_catalog_snapshots
        WHERE vendor IN ('ubiquiti','juniper','mikrotik','netgate','hpe') AND payload IS NOT NULL
    """))
    for vendor, state, payload in rows:
        for model in payload.get("models", []):
            details: Lifecycle = {"state": "unverified", "catalog_state": state}
            if model.get("compatibility_known"):
                details["documented_release_count"] = model["release_count"]
                details["compatibility_source"] = model["compatibility_source"]
            if model.get("vendor_eol"):
                details["state"] = "vendor_eol"
                details["support_source"] = model["support_source"]
            if vendor == "juniper" and model.get("end_of_support") and model.get("support_source"):
                details["end_of_support"] = model["end_of_support"]
                details["support_source"] = model["support_source"]
                details["state"] = (
                    "end_of_support" if model["end_of_support"] < datetime.now(UTC).date().isoformat()
                    else "announced"
                )
                if model.get("end_of_sale"):
                    details["end_of_sale"] = model["end_of_sale"]
            if vendor == "ubiquiti" and model.get("vendor_lifecycle") in {"legacy", "vintage"}:
                details["vendor_lifecycle"] = model["vendor_lifecycle"]
                if model.get("lifecycle_retained"):
                    details["lifecycle_retained"] = True
                details["state"] = "vendor_" + model["vendor_lifecycle"]
                details["support_source"] = model["support_source"]
            if vendor == "netgate" and model.get("hardware_eol_source"):
                details["hardware_eol_source"] = model["hardware_eol_source"]
                if model.get("hardware_eol"):
                    details["hardware_eol"] = model["hardware_eol"]
                if model.get("hardware_eos"):
                    details["hardware_eos"] = model["hardware_eos"]
            result[vendor, model["product"], model["name"].casefold()] = details
    return result
