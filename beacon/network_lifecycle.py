"""Verified public network lifecycle facts, never inferred from release dates.

General software timelines are not device-specific support verdicts. Model/SKU
facts require exact identities; omitted, qualified and conflicting rows remain unknown.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from datetime import datetime
from html.parser import HTMLParser
from typing import Any

PAN_SOFTWARE_URL = "https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-life-summary"
JUNOS_URLS = {
    "Junos OS": "https://support.juniper.net/support/eol/software/junos/",
    "Junos OS Evolved": "https://support.juniper.net/support/eol/software/junosevo/",
}
JUNIPER_HARDWARE_URLS = tuple(
    f"https://support.juniper.net/support/eol/product/{family}_series/" for family in ("m", "qfx", "ocx")
)
UI_LIFECYCLE_URL = "https://help.ui.com/hc/en-us/articles/1500001268521-Ubiquiti-s-Vintage-and-Legacy-Products"
UI_LIFECYCLE_API = "https://help.ui.com/api/v2/help_center/en-us/articles/1500001268521.json"
MAX_BYTES = 8_000_000
JUNIPER_BRANCH = re.compile(r"[0-9]{1,2}\.[0-9]{1,2}(?:X[0-9]{1,3})?")
SKU = re.compile(r"[A-Za-z0-9][A-Za-z0-9+_.-]{0,79}")
# The Juniper page places official HTML in a literal, never run its Javascript.
_JUNIPER_FRAGMENT = re.compile(
    r'"selector"\s*:\s*"sw-eol-table"\s*,\s*"properties"\s*:\s*\{\s*"htmlContent"\s*:\s*'
    r"'((?:\\.|[^\\'])*)'", re.S,
)


def source(url: str, raw: bytes) -> dict[str, str]:
    return {"url": url, "sha256": hashlib.sha256(raw).hexdigest()}


def _tables(raw: bytes) -> list[list[list[str]]]:
    from beacon.vendor_catalog import tables

    return tables(raw)


def _juniper_tables(raw: bytes) -> list[list[list[str]]]:
    if len(raw) > MAX_BYTES:
        raise ValueError("Lifecycle source outside byte limit")
    # Support the direct HTML form in case the vendor stops embedding its table.
    html = raw.decode("utf-8")
    fragments = _JUNIPER_FRAGMENT.findall(html)
    if fragments:
        if len(fragments) > 4:
            raise ValueError("Unexpected Juniper milestone sections")
        rows = []
        for fragment in fragments:
            # Decode only these literal escapes; reject other syntax, no eval.
            if re.search(r"\\[^\\'/]", fragment):
                raise ValueError("Unexpected lifecycle HTML escape")
            value = re.sub(r"\\([\\'/])", r"\1", fragment)
            rows.extend(_tables(value.encode()))
        return rows
    return _tables(raw)


def _date(value: str, fmt: str) -> str | None:
    try:
        return datetime.strptime(value, fmt).date().isoformat()
    except ValueError:
        return None


def parse_panos_software(raw: bytes) -> list[dict[str, str]]:
    from beacon.vendor_catalog import TRAIN, date

    candidates = [t for t in _tables(raw) if ["PAN-OS & Panorama"] in t]
    if len(candidates) != 1:
        raise ValueError("Missing or ambiguous PAN-OS general software support table")
    table = candidates[0]
    title = table.index(["PAN-OS & Panorama"])
    if table[title + 1:title + 3] != [
        ["Version", "Release Date", "End-of-Life Date"],
        ["", "", "Standard Support", "", "Extended Support"],
    ]:
        raise ValueError("Unknown PAN-OS support table headings")
    result: dict[str, dict[str, str]] = {}
    for row in table[title + 3:]:
        if not row or not TRAIN.fullmatch(row[0]):
            continue  # Panorama-only or specialized release variants.
        if len(row) != 5 or row[3]:
            raise ValueError("Unexpected PAN-OS milestone row")
        branch = row[0]
        released, standard = date(row[1]), date(row[2])
        extended = date(row[4].removesuffix("^")) if row[4] else None
        if (not released or not standard or released > standard
                or row[4] and (extended is None or extended < standard) or branch in result):
            raise ValueError("Invalid or conflicting PAN-OS general timeline")
        entry = {"product": "PAN-OS", "branch": branch, "source": PAN_SOFTWARE_URL,
                 "scope": "general", "release_date": released, "standard_support_end": standard}
        if extended:
            entry["extended_support_end"] = extended
        result[branch] = entry
    if not result:
        raise ValueError("No PAN-OS general software milestones")
    return list(result.values())


def parse_juniper_software(raw: bytes, product: str) -> list[dict[str, str]]:
    url = JUNOS_URLS[product]
    header = ["Product", "FRS Date", "End of Engineering", "End of Support", "Release Type"]
    candidates = [t for t in _juniper_tables(raw) if t and t[0] == header]
    if len(candidates) != 1:
        raise ValueError("Missing or ambiguous Junos software support table")
    result: dict[str, dict[str, str]] = {}
    for row in candidates[0][1:]:
        if len(row) != 5 or not row[0].startswith(product + " "):
            continue
        branch = row[0].removeprefix(product + " ")
        if not JUNIPER_BRANCH.fullmatch(branch):
            continue
        released, engineering, support = (_date(value, "%m/%d/%Y") for value in row[1:4])
        if not released or not engineering or not support or not released <= engineering <= support:
            continue  # Vendor N/A, qualified/partial dates and anomalous rows are not exact dates.
        if branch in result:
            raise ValueError("Conflicting Junos general timeline")
        result[branch] = {"product": product, "branch": branch, "source": url, "scope": "general",
                          "release_date": released, "general_end_of_engineering": engineering,
                          "general_end_of_support": support}
    if not result:
        raise ValueError("No exact Junos general software milestones")
    return list(result.values())


def parse_juniper_hardware(raw: bytes, url: str, exact_models: set[str]) -> dict[str, dict[str, str]]:
    if url not in JUNIPER_HARDWARE_URLS:
        raise ValueError("Unapproved Juniper hardware lifecycle source")
    result: dict[str, dict[str, str]] = {}
    conflicts: set[str] = set()
    matched_table = False
    for table in _juniper_tables(raw):
        if not table or not table[0]:
            continue
        header = table[0]
        sku_column = header.index("SKU Description") if "SKU Description" in header else 0
        if header[sku_column] not in {"SKU Description", "Product", "SKU", "Product/SKU(s)"}:
            continue
        sale_key = "Last Order" if "Last Order" in header else "Last Order Date"
        if sale_key not in header or "End of Support" not in header or "EOL Announced" not in header:
            continue
        matched_table = True
        for row in table[1:]:
            if len(row) != len(header):
                continue
            # Entire literal SKU list only: "Selected MX240, MX480, ... bundles"
            # is not evidence that the whole MX480 or MX960 platform is EOL.
            skus = [s.strip() for s in row[sku_column].split(",") if s.strip()]
            if not skus or not all(SKU.fullmatch(sku) for sku in skus):
                continue
            sale = _date(row[header.index(sale_key)], "%m/%d/%Y")
            support = _date(row[header.index("End of Support")], "%m/%d/%Y")
            if not sale or not support or sale > support:
                continue
            entry = {"end_of_sale": sale, "end_of_support": support, "support_source": url}
            for name in set(skus) & exact_models:
                if name in result and result[name] != entry:
                    conflicts.add(name)
                result[name] = entry
    if not matched_table:
        raise ValueError("Missing Juniper hardware milestone table")
    return {name: facts for name, facts in result.items() if name not in conflicts}


class _UniFiTables(HTMLParser):
    """Record explicit category cell rowspan; no inferred group memberships."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[list[list[tuple[str, int]]]] = []
        self.table: list[list[tuple[str, int]]] | None = None
        self.row: list[tuple[str, int]] | None = None
        self.cell: list[str] | None = None
        self.span = 1

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            self.table = []
        elif tag == "tr" and self.table is not None:
            self.row = []
        elif tag in {"td", "th"} and self.row is not None:
            self.cell = []
            raw = dict(attrs).get("rowspan") or "1"
            self.span = int(raw) if raw.isdigit() and 1 <= int(raw) <= 100 else 0

    def handle_data(self, data: str) -> None:
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in {"td", "th"} and self.cell is not None and self.row is not None:
            self.row.append((" ".join("".join(self.cell).split()), self.span))
            self.cell = None
        elif tag == "tr" and self.row is not None and self.table is not None:
            self.table.append(self.row)
            self.row = None
        elif tag == "table" and self.table is not None:
            self.tables.append(self.table)
            self.table = None


def parse_unifi_lifecycle(raw: bytes) -> dict[str, dict[str, str]]:
    if len(raw) > MAX_BYTES:
        raise ValueError("Lifecycle source outside byte limit")
    parser = _UniFiTables()
    parser.feed(raw.decode("utf-8"))
    parser.close()
    header = ["Model / SKU", "Status", "Suggested Upgrade Path"]
    candidates = [t for t in parser.tables if t and [v for v, _ in t[0]] == header]
    if len(candidates) != 1:
        raise ValueError("Missing or ambiguous UniFi lifecycle table")
    facts: dict[str, dict[str, str]] = {}
    grouping = {"Visit our UniFi WiFi page.": "UniFi Access Points",
                "Visit our UniFi Switching page.": "UniFi Switches"}
    group, remaining = "", 0
    for row in candidates[0][1:]:
        if len(row) == 3:
            if remaining:
                raise ValueError("Overlapping UniFi product groups")
            group, span = row[2]
            remaining = span
        elif len(row) != 2 or not remaining:
            raise ValueError("Unexpected UniFi lifecycle table grouping")
        name, status = row[0][0], row[1][0]
        remaining -= 1
        if not SKU.fullmatch(name) or status not in {"Legacy", "Vintage"}:
            continue  # Grouped revisions/wattage labels and unknown categories aren't exact SKUs.
        key = name.casefold()
        if key in facts:
            raise ValueError("Conflicting UniFi lifecycle identity")
        facts[key] = {"name": name, "vendor_lifecycle": status.casefold(), "support_source": UI_LIFECYCLE_URL}
        if group in grouping:
            facts[key]["product"] = grouping[group]
    if remaining or not facts:
        raise ValueError("Incomplete UniFi lifecycle table")
    return facts


def merge_unifi_lifecycle(catalog: dict[str, Any], raw: bytes,
                          include_family: Callable[[str], bool] | None = None, *,
                          evidence: dict[str, str] | None = None) -> None:
    facts = parse_unifi_lifecycle(raw)
    existing: dict[str, list[dict[str, Any]]] = {}
    for row in catalog["models"]:
        existing.setdefault(str(row["name"]).casefold(), []).append(row)
    for key, fact in facts.items():
        matches = existing.get(key, [])
        if len(matches) == 1:
            row = matches[0]
            if fact.get("product") and row["product"] != fact["product"]:
                continue  # Conflicting vendor family identity: leave unknown.
            row.update(vendor_lifecycle=fact["vendor_lifecycle"], support_source=fact["support_source"])
        elif (not matches and fact.get("product")
              and (include_family is None or include_family(fact["product"]))):
            catalog["models"].append({**fact, "compatibility_known": False, "release_count": 0})
            unresolved = catalog.setdefault("unresolved_model_groups", [])
            if fact["name"] not in unresolved:
                unresolved.append(fact["name"])
    catalog["sources"].append(evidence or source(UI_LIFECYCLE_URL, raw))


def merge_unifi_lifecycle_article(catalog: dict[str, Any], raw: bytes,
                                  include_family: Callable[[str], bool] | None = None) -> None:
    """Zendesk public article API, verified against the exact published article."""
    from beacon.fortinet import no_duplicate_keys

    if len(raw) > MAX_BYTES:
        raise ValueError("Lifecycle response outside byte limit")
    data = json.loads(raw, object_pairs_hook=no_duplicate_keys)
    article = data.get("article") if isinstance(data, dict) else None
    if (not isinstance(article, dict) or article.get("id") != 1500001268521
            or article.get("locale") != "en-us"
            or article.get("title") != "Ubiquiti's Vintage and Legacy Products"
            or article.get("draft") is not False or article.get("html_url") != UI_LIFECYCLE_URL
            or not isinstance(article.get("body"), str)):
        raise ValueError("Unexpected UniFi lifecycle article identity")
    merge_unifi_lifecycle(catalog, article["body"].encode("utf-8"), include_family,
                          evidence=source(UI_LIFECYCLE_API, raw))
    catalog["lifecycle_refresh_state"] = "verified"
    catalog["limitations"].append("Vendor Legacy/Vintage statuses have no reported hardware dates.")


def retain_unifi_lifecycle(catalog: dict[str, Any], prior: dict[str, Any] | None,
                           include_family: Callable[[str], bool]) -> None:
    """Keep exact historical lifecycle facts, never old firmware compatibility."""
    if catalog.get("lifecycle_refresh_state") != "failed" or not prior:
        return
    old_sources = [row for row in prior.get("sources", [])
                   if row.get("url") in {UI_LIFECYCLE_URL, UI_LIFECYCLE_API}]
    if not old_sources:
        return
    models = {(row["product"], row["name"].casefold()): row for row in catalog["models"]}
    for previous in prior.get("models", []):
        if (previous.get("vendor_lifecycle") not in {"legacy", "vintage"}
                or previous.get("support_source") != UI_LIFECYCLE_URL
                or not include_family(previous["product"])):
            continue
        key = previous["product"], previous["name"].casefold()
        row = models.get(key)
        if row is None:
            row = {"product": previous["product"], "name": previous["name"],
                   "compatibility_known": False, "release_count": 0}
            catalog["models"].append(row)
            models[key] = row
            catalog["unresolved_model_groups"] = sorted(set(catalog["unresolved_model_groups"]) |
                                                        {previous["name"]})
        row.update(vendor_lifecycle=previous["vendor_lifecycle"], support_source=UI_LIFECYCLE_URL,
                   lifecycle_retained=True)
    for evidence in old_sources:
        if evidence not in catalog["sources"]:
            catalog["sources"].append(evidence)
