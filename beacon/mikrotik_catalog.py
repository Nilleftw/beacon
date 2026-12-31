"""Public RouterOS release metadata and reviewed model identity pages.

Release channels and model identities are not a model/release support matrix.
Only factual metadata is retained; no firmware binaries or changelog prose.
"""

from __future__ import annotations

import hashlib
import re
from datetime import date
from html.parser import HTMLParser
from typing import Any

from beacon.mikrotik import version

URL = "https://mikrotik.com/download/changelogs?channelFilter="
_MODEL_CODES = {
    "https://mikrotik.com/product/rb6011": "RB6011UiG+S+RM",
    "https://mikrotik.com/product/RB750Gr3": "RB750Gr3",
    "https://mikrotik.com/product/RB911G-5HPnD": "RB911G-5HPnD",
    "https://mikrotik.com/product/RB941-2nD": "RB941-2nD",
    "https://mikrotik.com/product/RBcAP2nD": "RBcAP2nD",
    "https://mikrotik.com/product/ccr2004_16g_2splus": "CCR2004-16G-2S+",
    "https://mikrotik.com/product/ccr2116_12g_4splus": "CCR2116-12G-4S+",
    "https://mikrotik.com/product/crs326_24s_2q_rm": "CRS326-24S+2Q+RM",
    "https://mikrotik.com/product/crs326_24g_2s_in": "CRS326-24G-2S+IN",
    "https://mikrotik.com/product/RB3011UiAS-RM": "RB3011UiAS-RM",
    "https://mikrotik.com/product/RB2011UiAS-IN": "RB2011UiAS-IN",
    "https://mikrotik.com/product/RB450": "RB450",
    "https://mikrotik.com/product/RB1100Dx4": "RB1100Dx4",
    "https://mikrotik.com/product/RB750UPr2": "RB750UPr2",
    "https://mikrotik.com/product/RB750r2": "RB750r2",
    "https://mikrotik.com/product/RB960PGS": "RB960PGS",
    "https://mikrotik.com/product/RB960PGS-PB": "RB960PGS-PB",
    "https://mikrotik.com/product/cap_ac": "RBcAPGi-5acD2nD",
    "https://mikrotik.com/product/cap_ax": "cAPGi-5HaxD2HaxD",
    "https://mikrotik.com/product/ccr2004_16g_2s_pc": "CCR2004-16G-2S+PC",
    "https://mikrotik.com/product/ccr2004_1g_12s_2xs": "CCR2004-1G-12S+2XS",
    "https://mikrotik.com/product/ccr2004_1g_2xs_pcie": "CCR2004-1G-2XS-PCIe",
    "https://mikrotik.com/product/ccr2216_1g_12xs_2xq": "CCR2216-1G-12XS-2XQ",
    "https://mikrotik.com/product/crs305_1g_4s_in": "CRS305-1G-4S+IN",
    "https://mikrotik.com/product/crs309_1g_8s_in": "CRS309-1G-8S+IN",
    "https://mikrotik.com/product/crs310_8g_2s_in": "CRS310-8G+2S+IN",
    "https://mikrotik.com/product/crs317_1g_16s_rm": "CRS317-1G-16S+RM",
    "https://mikrotik.com/product/crs328_24p_4s_rm": "CRS328-24P-4S+RM",
    "https://mikrotik.com/product/crs504_4xq_in": "CRS504-4XQ-IN",
    "https://mikrotik.com/product/hap_ax2": "C52iG-5HaxD2HaxD-TC",
    "https://mikrotik.com/product/hap_ax3": "C53UiG+5HPaxD2HPaxD",
    "https://mikrotik.com/product/hex_2024": "E50UG",
    "https://mikrotik.com/product/hex_s": "RB760iGS",
    "https://mikrotik.com/product/hex_s_2025": "E60iUGS",
    "https://mikrotik.com/product/l009uigs_rm": "L009UiGS-RM",
    "https://mikrotik.com/product/rb1100ahx4": "RB1100x4",
    "https://mikrotik.com/product/rb4011igs_rm": "RB4011iGS+RM",
    "https://mikrotik.com/product/rb5009_out": "RB5009UPr+S+OUT",
    "https://mikrotik.com/product/rb5009ug_s_in": "RB5009UG+S+IN",
    "https://mikrotik.com/product/rb5009upr_s_in": "RB5009UPr+S+IN",
    "https://mikrotik.com/product/wap_ax": "wAPG-5HaxD2HaxD",
}
MODEL_URLS = tuple(_MODEL_CODES)
URLS = (URL, *MODEL_URLS)
_CHANNELS = {"Stable", "Long-term", "Testing", "Development"}
_PRERELEASE = re.compile(r"[1-9][0-9]{0,2}\.[0-9]+(?:\.[0-9]+)?(?:beta|rc)[0-9]+")


class Changelogs(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.pending: str | None = None
        self.depth = 0
        self.parts: list[str] = []
        self.rows: list[tuple[str, tuple[str, ...], str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        d = dict(attrs)
        if "data-changelog-version" in d:
            value = d["data-changelog-version"]
            if self.pending is not None or not value or d.get("wire:key") != f"routeros-{value}":
                raise ValueError("unexpected changelog identity")
            self.pending = value
        if tag != "div":
            return
        if self.depth:
            self.depth += 1
        elif "changelog-header" in (d.get("class") or "").split():
            if self.pending is None:
                raise ValueError("changelog header lacks identity")
            self.depth = 1
            self.parts = []

    def handle_data(self, data: str) -> None:
        if self.depth and data.strip():
            self.parts.append(data.strip())

    def handle_endtag(self, tag: str) -> None:
        if tag != "div" or not self.depth:
            return
        self.depth -= 1
        if self.depth:
            return
        if len(self.parts) < 3 or self.parts[0] != self.pending:
            raise ValueError("incomplete changelog header")
        channels = tuple(self.parts[1:-1])
        stamp = self.parts[-1]
        if (
            not set(channels) <= _CHANNELS
            or len(set(channels)) != len(channels)
            or date.fromisoformat(stamp).isoformat() != stamp
        ):
            raise ValueError("unexpected release channel/date")
        self.rows.append((self.parts[0], channels, stamp))
        self.pending = None


class Product(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_item = False
        self.span_depth = 0
        self.parts: list[str] = []
        self.fields: list[str] = []
        self.values: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "li":
            self.in_item = True
            self.span_depth = 0
            self.fields = []
        if tag == "span" and self.in_item:
            if not self.span_depth:
                self.parts = []
            self.span_depth += 1

    def handle_data(self, data: str) -> None:
        if self.span_depth:
            self.parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "span" and self.span_depth:
            self.span_depth -= 1
            if not self.span_depth:
                self.fields.append(" ".join("".join(self.parts).split()))
        if tag == "li" and self.in_item:
            self.in_item = False
            if self.fields and self.fields[0] in {"Product code", "Operating System"}:
                if len(self.fields) != 2 or self.fields[0] in self.values:
                    raise ValueError("ambiguous model metadata")
                self.values[self.fields[0]] = self.fields[1]


def _feed(parser: HTMLParser, raw: bytes) -> None:
    if len(raw) > 8_000_000:
        raise ValueError("source too large")
    parser.feed(raw.decode("utf-8"))
    parser.close()


def parse_releases(raw: bytes) -> list[dict[str, Any]]:
    parser = Changelogs()
    _feed(parser, raw)
    if parser.pending or parser.depth or not parser.rows:
        raise ValueError("missing/incomplete changelogs")
    seen: set[str] = set()
    normalized: set[tuple[int, int, int]] = set()
    releases = []
    for value, channels, stamp in parser.rows:
        if value in seen:
            raise ValueError("duplicate changelog version")
        seen.add(value)
        parsed = version(value)
        if parsed is None:
            if set(channels) & {"Stable", "Long-term"}:
                raise ValueError("unrecognized stable release")
            # Unsupported prereleases are explicitly not a stable version.
            if not _PRERELEASE.fullmatch(value):
                raise ValueError("unrecognized changelog version")
            continue
        if not set(channels) & {"Stable", "Long-term"}:
            continue
        if parsed in normalized:
            raise ValueError("duplicate normalized release")
        normalized.add(parsed)
        releases.append(
            {
                "product": "RouterOS",
                "version": value,
                "source": URL,
                "kind": "release-notes",
                "models": [],
                "published_at": stamp,
                "channels": list(channels),
            }
        )
    if not releases or not any("Stable" in row["channels"] for row in releases):
        raise ValueError("missing stable releases")
    if not any("Long-term" in row["channels"] for row in releases):
        raise ValueError("missing long-term releases")
    return releases


def parse_model(raw: bytes, url: str) -> dict[str, Any]:
    parser = Product()
    _feed(parser, raw)
    code = _MODEL_CODES.get(url)
    if (
        code is None
        or parser.values.get("Product code") != code
        or not re.fullmatch(r"RouterOS(?: v[67])?(?: / SwitchOS)?", parser.values.get("Operating System", ""))
    ):
        raise ValueError("unverified RouterOS model")
    return {
        "name": code,
        "product": "RouterOS",
        "compatibility_known": False,
        "release_count": 0,
        "source": url,
        "compatibility_source": url,
    }


def build_catalog(raw: bytes, *model_pages: bytes) -> dict[str, Any]:
    if len(model_pages) != len(MODEL_URLS):
        raise ValueError("incomplete reviewed model pages")
    releases = parse_releases(raw)
    models = [parse_model(page, url) for url, page in zip(MODEL_URLS, model_pages, strict=True)]
    return {
        "vendor": "mikrotik",
        "scope": "RouterOS stable and long-term releases; reviewed model identities",
        "models": models,
        "releases": releases,
        "unresolved_model_groups": ["Complete model/release matrix unavailable"],
        "sources": [
            {"url": url, "sha256": hashlib.sha256(page).hexdigest()}
            for url, page in zip(URLS, (raw, *model_pages), strict=True)
        ],
        "limitations": [
            "Release channel and date do not establish device compatibility or a supported upgrade path.",
            "Only reviewed RouterOS product pages establish model identities; catalog coverage is partial.",
            "Dual-boot model identities do not establish which operating system is installed.",
            "No verified model or release end-of-support dates are available in these sources.",
            "Testing and development prereleases are not assessed.",
        ],
    }
