"""Public lifecycle data only. One generation for hardware and all software products."""

from __future__ import annotations

import json
import os
import re
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import TypedDict
from xml.etree import ElementTree

HARDWARE_SOURCE = "https://support.fortinet.com/rss/Hardware.xml"
SOFTWARE_SOURCE = "https://support.fortinet.com/rss/Software.xml"
LIMIT = 3_000_000
BASE = Path(__file__).with_name("fortios_lifecycle_reference.json")
CURRENT = Path(__file__).resolve().parents[1] / "data" / "fortinet-lifecycle.json"
PRODUCTS = {
    "FortiAP": "FortiAP",
    "FortiOS": "FortiOS",
    "FortiSwitchOS": "FortiSwitchOS",
    "FortiManager": "FortiManager",
    "FortiAnalyzer": "FortiAnalyzer",
    "FortiClient Enterprise Management Server (EMS)": "FortiClient EMS",
}


# Exact source identities already accepted by the hardware/software parsers.
# FortiAP variants and other Fortinet products must not inherit family evidence.
LIFECYCLE_PRODUCTS = {
    "fortios": "FortiOS", "fortiap": "FortiAP", "fortiswitch": "FortiSwitchOS",
    "fortimanager": "FortiManager", "fortianalyzer": "FortiAnalyzer", "forticlient_ems": "FortiClient EMS",
}
HARDWARE_PRODUCT = {
    "FORTIAP": "fortiap", "FORTISWITCH": "fortiswitch", "FORTIMANAGER": "fortimanager",
    "FORTIANALYZER": "fortianalyzer",
}


class Snapshot(TypedDict):
    hardware: dict[str, dict[str, str]]
    software: dict[str, dict[str, str]]


@lru_cache(maxsize=2)
def _load(path: Path, inode: int, modified: int) -> Snapshot:
    with path.open("rb") as stream:
        data: Snapshot = json.load(stream)
    return data


def lifecycle_path() -> Path:
    configured = os.environ.get("BEACON_RUNTIME_FORTINET_LIFECYCLE_PATH")
    return Path(configured) if configured else CURRENT


def reference(path: Path | None = None) -> Snapshot:
    if path is None:
        path = lifecycle_path()
    try:
        info = path.stat()
    except FileNotFoundError:
        path = BASE
        info = path.stat()
    return _load(path, info.st_ino, info.st_mtime_ns)


def parse_lifecycle(xml: bytes, *, hardware: bool, strict: bool = False) -> dict[str, dict[str, str]]:
    if len(xml) > LIMIT or b"\x00" in xml or re.search(rb"<!\s*(DOCTYPE|ENTITY)", xml, re.I):
        raise ValueError("Unsafe or oversized lifecycle feed")
    root = ElementTree.fromstring(xml.decode("utf-8-sig"))
    kind = "Hardware" if hardware else "Software"
    if (
        root.tag != "rss"
        or len(root.findall("channel")) != 1
        or (
            strict
            and (
                root.findtext("channel/title") != f"Fortinet Product Lifecycle ({kind})"
                or root.findtext("channel/link") != "https://support.fortinet.com/rss/"
            )
        )
    ):
        raise ValueError("Wrong lifecycle channel")
    rows: dict[str, dict[str, str]] = {}
    seen: set[str] = set()
    for item in root.findall("channel/item"):
        if any(
            len(item.findall(tag)) != 1 or len(item.findall(tag)[0]) or not item.findtext(tag)
            for tag in ("title", "description")
        ):
            raise ValueError("Incomplete RSS item")
        title = item.findtext("title") or ""
        description = item.findtext("description") or ""
        fields = re.split(r",\s*(?:<br/>)?", description)
        if hardware:
            m = re.fullmatch(
                r"(FortiGate|FortiAP|FAP|FortiSwitch|FortiManager|FortiAnalyzer)-"
                r"([0-9][A-Z0-9-]{1,63}|VM(?:[0-9]{2,4}|X|UNL|(?:-AWS)?-USG)|[CSU][0-9][A-Z0-9-]{1,60})",
                title,
                re.I | re.ASCII,
            )
            if not m:
                continue
            family, sku = m.groups()
            if family.upper() == "FAP":
                family = "FortiAP"
            if sku.upper() == "VM64" or (
                sku.upper().startswith("VM")
                and family.upper() not in {"FORTIGATE", "FORTIMANAGER", "FORTIANALYZER"}
            ):
                continue
            categories = [f for f in fields if f.startswith("Category:")]
            if len(categories) != 1:
                raise ValueError("Ambiguous hardware category")
            if categories[0].casefold() != "category: " + family.casefold():
                continue
            key = sku.upper() if family.casefold() == "fortigate" else family.upper() + ":" + sku.upper()
        else:
            name, _, branch = title.rpartition(" ")
            if name not in PRODUCTS or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}", branch):
                continue
            key = PRODUCTS[name] + ":" + branch
        dates = [f.removeprefix("End of Support: ") for f in fields if f.startswith("End of Support:")]
        if key in seen or len(dates) != 1 or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", dates[0]):
            if strict:
                raise ValueError("Duplicate identity or invalid standard support date")
            seen.add(key)
            rows.pop(key, None)
            continue
        seen.add(key)
        date.fromisoformat(dates[0])
        rows[key] = {"end_of_support": dates[0]}
        if hardware:
            versions = [
                f.removeprefix("Last Supported Software Version: ")
                for f in fields
                if f.startswith("Last Supported Software Version:")
            ]
            if len(versions) > 1:
                raise ValueError("Ambiguous final version")
            if versions and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", versions[0]):
                rows[key]["last_release"] = versions[0]
    return rows


def candidate(hardware: bytes, software: bytes, previous: Snapshot) -> Snapshot:
    models = parse_lifecycle(hardware, hardware=True, strict=True)
    branches: dict[str, dict[str, str]] = {}
    for key, row in parse_lifecycle(software, hardware=False, strict=True).items():
        product, branch = key.split(":")
        branches.setdefault(product, {})[branch] = row["end_of_support"]
    if not models or set(branches) != set(PRODUCTS.values()):
        raise ValueError("Missing lifecycle coverage")
    for sku, old in previous["hardware"].items():
        if not old.keys() <= models.get(sku, {}).keys():
            raise ValueError("Lost hardware evidence")
    for product, dates in previous["software"].items():
        if not dates.keys() <= branches[product].keys():
            raise ValueError("Lost software evidence")
    return {"hardware": models, "software": branches}


def retain_excluded_lifecycle(latest: Snapshot, previous: Snapshot, selected: frozenset[str]) -> Snapshot:
    """The shared RSS is validated whole; publish only selected new evidence."""
    if selected == frozenset(LIFECYCLE_PRODUCTS):
        return latest

    def hardware_product(key: str) -> str:
        return HARDWARE_PRODUCT.get(key.split(":", 1)[0], "") if ":" in key else "fortios"

    names = {LIFECYCLE_PRODUCTS[product] for product in selected}
    return {
        "hardware": {
            **{key: row for key, row in previous["hardware"].items()
               if hardware_product(key) not in selected},
            **{key: row for key, row in latest["hardware"].items() if hardware_product(key) in selected},
        },
        "software": {
            **{name: rows for name, rows in previous["software"].items() if name not in names},
            **{name: rows for name, rows in latest["software"].items() if name in names},
        },
    }
