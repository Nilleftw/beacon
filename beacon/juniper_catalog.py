"""Juniper Feature Explorer exact model/release evidence; not an upgrade path."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from html.parser import HTMLParser
from typing import Any

from beacon import network_lifecycle

URL = "https://apps.juniper.net/feature-explorer/product-software-release-info.html"
MODEL = re.compile(r"(?:ACX|EX|MX|QFX|SRX|PTX|NFX|M|T|LN|OCX)\d[A-Za-z0-9-]*|vMX|vSRX")
VERSION = re.compile(
    r"\d{1,2}\.\d(?:R\d+(?:-S\d+(?:\.\d+)?)?(?:\.\d+)?|[FX]\d+(?:(?:-[SD]|R)\d+(?:\.\d+)?)?)?(?:-EVO)?"
)


class Matrix(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_table = False
        self.in_model = False
        self.sup = 0
        self.model: list[str] = []
        self.model_eol = ""
        self.software = ""
        self.pairs: dict[str, dict[str, str]] = {}
        self.rows: list[tuple[str, str, dict[str, dict[str, str]]]] = []
        self.tables = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        d = dict(attrs)
        classes = (d.get("class") or "").split()
        if tag == "table" and "sup-release-info-table" in classes:
            self.in_table = True
            self.tables += 1
        elif not self.in_table:
            return
        elif tag == "tr":
            self.model, self.pairs, self.model_eol, self.software = [], {}, "", ""
        elif tag == "td" and "psr-product-cell" in classes:
            self.in_model = True
            self.model_eol = d.get("data-eol") or ""
        elif tag == "sup":
            self.sup += 1
        elif tag == "div" and "psr-software-block" in classes:
            self.software = d.get("data-software-name") or ""
            if self.software in self.pairs:
                raise ValueError("duplicate software block")
            self.pairs[self.software] = {}
        elif tag == "li" and d.get("data-release-version"):
            version = d["data-release-version"] or ""
            eol = d.get("data-eol") or ""
            if (
                self.software not in self.pairs
                or eol not in {"Y", "N"}
                or (self.software in {"Junos OS", "Junos OS Evolved"} and not VERSION.fullmatch(version))
            ):
                raise ValueError("unexpected version evidence")
            if version in self.pairs[self.software]:
                raise ValueError("duplicate model/version pair")
            self.pairs[self.software][version] = eol

    def handle_data(self, data: str) -> None:
        if self.in_model and not self.sup:
            self.model.append(data)

    def handle_endtag(self, tag: str) -> None:
        if not self.in_table:
            return
        if tag == "table":
            self.in_table = False
        elif tag == "td":
            self.in_model = False
            self.software = ""
        elif tag == "sup":
            self.sup = max(0, self.sup - 1)
        elif tag == "tr":
            name = " ".join("".join(self.model).split())
            if name:
                if self.model_eol not in {"Y", "N"} or not self.pairs:
                    raise ValueError("incomplete row")
                self.rows.append((name, self.model_eol, self.pairs))


def parse(raw: bytes) -> dict[str, Any]:
    if len(raw) > 8_000_000:
        raise ValueError("source too large")
    parser = Matrix()
    parser.feed(raw.decode("utf-8"))
    parser.close()
    if parser.tables != 1 or not parser.rows:
        raise ValueError("missing matrix")
    output: dict[str, dict[str, Any]] = defaultdict(dict)
    groups = []
    for name, eol, software in parser.rows:
        if not MODEL.fullmatch(name):
            groups.append(name)
            continue
        for product, pairs in software.items():
            if product not in {"Junos OS", "Junos OS Evolved"}:
                continue
            if name in output[product]:
                raise ValueError("duplicate model")
            output[product][name] = {"eol": eol, "versions": pairs}
    if "SRX300" not in output["Junos OS"] or "ACX7020" not in output["Junos OS Evolved"]:
        raise ValueError("partial matrix")
    return {"products": output, "unresolved": groups}


def build_catalog(raw: bytes, *, software_lifecycle: dict[str, bytes] | None = None,
                  hardware_lifecycle: dict[str, bytes] | None = None) -> dict[str, Any]:
    parsed = parse(raw)
    models = []
    exact = {name for entries in parsed["products"].values() for name in entries}
    dates: dict[str, dict[str, str]] = {}
    conflicting: set[str] = set()
    for url, document in (hardware_lifecycle or {}).items():
        for name, facts in network_lifecycle.parse_juniper_hardware(document, url, exact).items():
            if name in dates and dates[name] != facts:
                conflicting.add(name)
            dates[name] = facts
    for name in conflicting:
        dates.pop(name, None)
    releases: dict[tuple[str, str], dict[str, Any]] = {}
    for product, entries in parsed["products"].items():
        for name, info in sorted(entries.items()):
            models.append(
                {
                    "name": name,
                    "product": product,
                    "compatibility_known": bool(info["versions"]),
                    "release_count": len(info["versions"]),
                    "compatibility_source": URL,
                    "vendor_eol": info["eol"] == "Y",
                    "support_source": URL,
                    **dates.get(name, {}),
                }
            )
            for version, state in info["versions"].items():
                row = releases.setdefault(
                    (product, version),
                    {
                        "product": product,
                        "version": version,
                        "models": [],
                        "source": URL,
                        "compatibility_source": URL,
                        "kind": "feature-explorer",
                        "model_release_eol": {},
                    },
                )
                row["models"].append(name)
                row["model_release_eol"][name] = state == "Y"
    result: dict[str, Any] = {
        "vendor": "juniper",
        "scope": "Junos OS and Junos OS Evolved Feature Explorer",
        "models": models,
        "releases": sorted(releases.values(), key=lambda r: (r["product"], r["version"])),
        "unresolved_model_groups": parsed["unresolved"],
        "sources": [{"url": URL, "sha256": hashlib.sha256(raw).hexdigest()}],
        "limitations": [
            "Feature Explorer documents model/release pairs, not complete firmware download availability.",
            "Vendor EOL flags are not end-of-support dates. Model groups are not expanded.",
            "Junos OS and Junos OS Evolved are distinct products.",
        ],
    }
    if software_lifecycle:
        result["software_lifecycle"] = [
            row for product, document in software_lifecycle.items()
            for row in network_lifecycle.parse_juniper_software(document, product)
        ]
        result["sources"].extend(network_lifecycle.source(network_lifecycle.JUNOS_URLS[product], document)
                                 for product, document in software_lifecycle.items())
        result["limitations"].append("General software milestone dates have model-specific exceptions.")
    if hardware_lifecycle:
        result["sources"].extend(network_lifecycle.source(url, document)
                                 for url, document in hardware_lifecycle.items())
        result["limitations"].append(
            "Hardware model dates require exact SKU identity; no family or bundle aliases."
        )
    return result
