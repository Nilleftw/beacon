"""Conservative AOS-CX switch catalog from paired official release-note tables."""
from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from typing import Any

from beacon.vendor_catalog import tables

BASE = "https://arubanetworking.hpe.com/techdocs/AOS-CX/Consolidated_RNs/6300-6400%20Release%20Notes/"
PAGES = {
    13: ("products-supported.html", "version-history.html"),
    14: ("products-supported-2.html", "version-history-7.html"),
    15: ("products-supported.html", "version-history-8.html"),
    16: ("products-supported.html", "version-history-5.html"),
    17: ("products-supported.html", "version-history-3.html"),
    18: ("products-supported-2.html", "version-history-2.html"),
    19: ("products-supported.html", "version-history.html"),
}
URLS = tuple(BASE + f"aos-cx-10-{branch}-xx/" + page for branch, pages in PAGES.items() for page in pages)
# Exact reviewed operational switch SKUs only, not accessories or bundle identities.
MODELS = frozenset("""
JL658A JL659A JL665A JL666A JL667A JL668A JL741A R0X24A R0X25A R0X26A R0X27A
R8S89A R8S90A R8S91A R8S92A S0E91A S0E92A S0E93A S0F99A S0G00A S0G01A
S0G03A S0G04A S0G05A S0G06A S0G95A S0G96A S0G97A S0G98A S0X44A S3L75A
S3L76A S3L77A S4P41A S4P42A S4P43A S4P44A S4P45A S4P46A S4P47A S4P48A
S6X58A S6X59A S6X60A S7K41A S7K42A S7K43A
""".split())
# Reviewed baseline rows: a source truncation or withdrawal requires review,
# rather than replacing a verified snapshot with silently reduced coverage.
EARLY_MISSING = {"R0X24A", "R0X25A", "S0E92A", "S0E93A", "S6X58A", "S6X59A", "S6X60A",
                 "S7K41A", "S7K42A", "S7K43A"}
LATE_MISSING = {"JL658A", "JL659A", "R0X24A", "R0X25A", "S4P41A", "S4P42A", "S4P43A",
                "S4P44A", "S4P45A", "S4P46A", "S4P47A", "S4P48A"}
REQUIRED_MODELS = {branch: MODELS - (EARLY_MISSING if branch < 17 else
                                    EARLY_MISSING - {"R0X24A", "R0X25A"} if branch == 17 else
                                    LATE_MISSING) for branch in PAGES}
REQUIRED_PATCHES = {
    13: "0005 1000 1005 1010 1020 1030 1040 1050 1060 1070 1080 1090 1101 1110 1120 1130 "
        "1140 1150 1160 1170 1180 1190 1200 1210",
    14: "1000 1010 1020 1030 1040 1050",
    15: "0005 1005 1010 1020 1030 1040 1050 1060",
    16: "1006 1010 1020 1030 1040 1051 1060 2000 2010 2020",
    17: "0001 1001 1010 1020 1030 1040 1050",
    18: "0001 1002 1010 2010",
    19: "0002",
}
PRODUCT = "AOS-CX"
SCOPE = "AOS-CX 6300/6300L/6400 Release Notes"
RELEASE_REMARK = "Released, fully supported, and posted on the Web."
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:162.0) Gecko/20100101 Firefox/162.0"


def version(value: str) -> tuple[int, int, int]:
    if not re.fullmatch(r"10\.\d{2}\.\d{4}", value):
        raise ValueError("Unrecognized AOS-CX catalog version")
    major, minor, patch = (int(part) for part in value.split("."))
    return major, minor, patch


def relevant_tables(raw: bytes, header: list[str]) -> list[list[list[str]]]:
    parsed = tables(raw)
    if not any(t and t[0] == [SCOPE] for t in parsed):
        raise ValueError("Unexpected HPE release-note scope")
    matching = [t for t in parsed if t and [cell.lower() for cell in t[0]] == header]
    if not matching:
        raise ValueError("Missing HPE source table")
    return matching


def parse_models(raw: bytes, branch: int) -> dict[str, tuple[int, int, int]]:
    found: dict[str, tuple[int, int, int]] = {}
    groups = relevant_tables(raw, ["product number", "product name", "minimum software version"])
    if len(groups) != (2 if branch == 19 else 1):
        raise ValueError("Unexpected HPE product table count")
    for group in groups:
        for row in group[1:]:
            if len(row) != 3:
                raise ValueError("Invalid HPE product row")
            sku, name, minimum = row
            if sku not in MODELS:
                continue
            if (sku in found or not re.search(r"\b(?:6300[FLM]?|6405|6410|6400)\b", name)
                    or not re.search(r"\b(?:Switch|Sw)\b", name)
                    or re.search(r"\b(?:Bundle|Spare|Module|Supply)\b", name)):
                raise ValueError("Unexpected reviewed HPE model row")
            found[sku] = version(minimum)
    if not found or not {"JL665A", "JL666A"}.issubset(found):
        raise ValueError("Incomplete HPE product table")
    return found


def parse_releases(raw: bytes, branch: int) -> dict[str, str]:
    groups = relevant_tables(raw, ["version number", "release date", "remarks"])
    if len(groups) != 1:
        raise ValueError("Ambiguous HPE release history")
    result: dict[str, str] = {}
    seen: set[str] = set()
    for row in groups[0][1:]:
        if len(row) != 3:
            raise ValueError("Invalid HPE release row")
        name, published, remark = row
        if version(name)[:2] != (10, branch) or name in seen:
            raise ValueError("Invalid HPE release identity")
        seen.add(name)
        if remark not in {RELEASE_REMARK, f"Initial release of 10.{branch}.xxxx. {RELEASE_REMARK}"}:
            # Do not infer publication or support from an ambiguous status.
            continue
        day = datetime.strptime(published, "%d/%m/%Y" if branch == 13 else "%d %B %Y").date()
        if day > datetime.now(UTC).date():
            raise ValueError("Future HPE publication date")
        result[name] = day.isoformat()
    if not result:
        raise ValueError("Empty verified HPE release history")
    return result


def build_catalog(*pages: bytes) -> dict[str, Any]:
    if len(pages) != len(URLS):
        raise ValueError("Incomplete HPE release catalog")
    records = []
    models: dict[str, dict[str, Any]] = {}
    known_floors: dict[str, tuple[int, int, int]] = {}
    for branch, product_url, history_url, product_page, history_page in zip(
            PAGES, URLS[::2], URLS[1::2], pages[::2], pages[1::2], strict=True):
        floors = parse_models(product_page, branch)
        releases = parse_releases(history_page, branch)
        if not REQUIRED_MODELS[branch].issubset(floors) or not {
            f"10.{branch}.{patch}" for patch in REQUIRED_PATCHES[branch].split()
        }.issubset(releases):
            raise ValueError("Incomplete reviewed HPE source coverage")
        for sku, floor in floors.items():
            if known_floors.setdefault(sku, floor) != floor:
                raise ValueError("Conflicting HPE minimum version evidence")
        for release, published in releases.items():
            eligible = sorted(sku for sku, floor in floors.items() if floor <= version(release))
            if not eligible:
                raise ValueError("No compatible reviewed HPE models for release")
            records.append({
                "product": PRODUCT, "version": release, "models": eligible,
                "source": history_url, "kind": "release-history", "published_at": published,
                "compatibility_source": product_url,
            })
            for sku in eligible:
                model = models.setdefault(sku, {"name": sku, "product": PRODUCT, "source": product_url,
                    "compatibility_source": product_url, "compatibility_known": True, "release_count": 0})
                model["release_count"] += 1
    return {
        "vendor": "hpe", "scope": SCOPE,
        "models": sorted(models.values(), key=lambda row: row["name"]),
        "releases": sorted(records, key=lambda row: version(row["version"])),
        "unresolved_model_groups": [],
        "sources": [{"url": url, "sha256": hashlib.sha256(page).hexdigest()}
                    for url, page in zip(URLS, pages, strict=True)],
        "limitations": [
            "Reviewed exact 6300/6300L/6400 switch SKUs and dated 10.13–10.19 release histories only.",
            "Other AOS-CX platforms and AOS-Switch have no verified firmware catalog here.",
            "Model minimum versions are not upgrade paths, support lifecycles, or module compatibility.",
        ],
    }
