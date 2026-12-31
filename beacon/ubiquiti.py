"""Conservative Ubiquiti identity and public download catalog (not an upgrade path)."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

from beacon import network_lifecycle

INDEX = "https://www.ui.com/download/unifi"
PRODUCT_BASE = "https://www.ui.com/download/software/"
MAX_BYTES = 8_000_000
SLUG = re.compile(r"[a-z0-9][a-z0-9.-]{0,79}")
MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+_.-]{0,79}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}")
EDGE_VERSION = re.compile(VERSION.pattern + r"(?:-hotfix\.[1-9][0-9]{0,3})?")
EDGE_MODELS = frozenset({"ER-X", "ER-X-SFP", "EP-R6", "ER-10X"})
PROTECT_CAMERAS = "UniFi Protect Cameras"
PROTECT_APP = "UniFi Protect Application"
EDGEROUTER = "EdgeRouter"
# Source-declared identities; labels for other EdgeMAX hardware are not inferred.
REVIEW_REQUIRED = frozenset({PROTECT_CAMERAS.casefold(), EDGEROUTER.casefold()})

# Official download identifiers and CNA product names from CVE-2026-47369,
# CVE-2026-34909 and CVE-2026-55116. Keep distinct product types distinct.
# Do not assume that a family name or hardware prefix proves membership.
GROUPS = {
    "dream machines": ("UDM", "UDM-Pro", "UDM-SE", "UDM-Pro-Max", "UDM-Beast"),
    "dream routers": ("UDR", "UDR7", "UDR-5G-Max"),
    "dream wall": ("UDW",),
    "express": ("UX",),
    "express 7": ("UX7",),
    "enterprise fortress gateway": ("EFG",),
    "enterprise firewall core": ("EF-Core",),
    "cloud gateways": ("UCG-Ultra", "UCG-Max", "UCG-Fiber", "UCG-Industrial"),
}
EXACT = {model.casefold(): (model,) for models in GROUPS.values() for model in models}
# These model names appear literally in the downloaded product list/CNA.
EXACT.update(
    {
        m.casefold(): (m,)
        for m in (
            "UNVR",
            "UNVR-Pro",
            "UNVR-Instant",
            "UNVR-G2",
            "UNVR-G2-Pro",
            "ENVR",
            "ENVR-Core",
            "UNAS-2",
            "UNAS-4",
            "UNAS-Pro",
            "UNAS-Pro-4",
            "UNAS-Pro-8",
        )
    }
)
OS_SCOPES = {**GROUPS, **EXACT}
# Explicit vendor aliases (not filename guesses). The legacy Cloud Key and
# UCK-G2/UCK-G2-PLUS remain separate until CNA naming is independently confirmed.
FAMILIES = (
    "UniFi OS",
    "UniFi Access Points",
    "UniFi Switches",
    "UniFi Gateways",
    "UniFi Network Application",
    "UniFi OS Server",
    PROTECT_CAMERAS,
    PROTECT_APP,
    EDGEROUTER,
)
PRODUCT_ALIASES = {**dict.fromkeys(OS_SCOPES, "unifi os"), "edgemax edgerouter": "edgerouter"}


def cna_scope(label: str, raw_product: str, model: str | None) -> bool | None:
    """True scoped, False provably different, None missing/conflicting identity."""
    members = OS_SCOPES.get(label.casefold())
    recorded = model.strip().casefold() if model else None
    own = OS_SCOPES.get(raw_product.casefold())
    if own and recorded and recorded not in {m.casefold() for m in own}:
        return None
    if not members:
        return True
    if recorded:
        # Unrecognized names must not be interpreted as proof of absence.
        if recorded not in EXACT:
            return None
        return recorded in {m.casefold() for m in members}
    if own:
        overlap = set(own) & set(members)
        return True if set(own) <= set(members) else None if overlap else False
    return None


def _rsc(raw: bytes) -> list[str]:
    if len(raw) > MAX_BYTES:
        raise ValueError("UniFi page outside byte limit")
    html = raw.decode("utf-8")
    chunks = []
    for match in re.finditer(r"self\.__next_f\.push\((\[[^<]*?\])\)</script>", html):
        value = json.loads(match[1])
        if isinstance(value, list) and len(value) > 1 and isinstance(value[1], str):
            chunks.append(value[1])
    return chunks


def _field(raw: bytes, field: str) -> Any:
    marker = json.dumps(field) + ":"
    values = []
    for chunk in _rsc(raw):
        if marker in chunk:
            values.append(json.JSONDecoder().raw_decode(chunk.split(marker, 1)[1].lstrip())[0])
    if len(values) != 1:
        raise ValueError(f"Missing or ambiguous UniFi {field} metadata")
    return values[0]


def selected_models(raw: bytes) -> dict[str, tuple[str, str]]:
    """Vendor-published searchable model/slug list, no guessed SKUs."""
    products = _field(raw, "searchProducts")
    if not isinstance(products, list) or not 1 <= len(products) <= 1500:
        raise ValueError("Invalid UniFi product index")
    result: dict[str, tuple[str, str]] = {}
    for item in products:
        if not isinstance(item, dict):
            continue
        model, slug = item.get("name"), item.get("slug")
        if not isinstance(model, str) or not isinstance(slug, str) or not SLUG.fullmatch(slug):
            continue
        if not MODEL_NAME.fullmatch(model) and model != "UniFi OS Server":
            continue
        kind = item.get("subCategory")
        line, declared_family = item.get("productLine"), item.get("familyName")
        if line == "uisp" and declared_family == "EdgeMAX®" and model in EDGE_MODELS:
            family = EDGEROUTER
        elif line != "unifi":
            continue
        elif model == "UniFi OS Server":
            family = "UniFi OS Server"
        elif kind == "CAMERA" and declared_family == "UniFi® Protect":
            family = PROTECT_CAMERAS
        elif model in {"UCK-G2-PLUS", "UCK-G2", "ENVR", "UNVR-Pro", "UNVR"} or kind == "CONSOLE":
            family = "UniFi OS"
        elif kind == "GATEWAY" or model in {"USG", "USG-PRO-4", "UXG-Pro"}:
            family = "UniFi Gateways"
        elif (kind == "ACCESS_POINT" or model.startswith("UAP-")) and not model.startswith(
            ("UTR", "U5G", "UDB", "UBB")
        ):
            family = "UniFi Access Points"
        elif item.get("familyName") == "UniFi® Switching" and model.startswith(
            ("US-", "USW-", "ECS-", "EAV-")
        ):
            family = "UniFi Switches"
        else:
            continue
        if slug in result and result[slug] != (model, family):
            raise ValueError("Conflicting UniFi slug")
        result[slug] = (model, family)
    if not {"udm-pro", "u6-pro", "usw-flex"} <= result.keys() or len(result) > 200:
        raise ValueError("Unexpected UniFi model index coverage")
    return result


def _notes(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 500:
        return None
    parsed = urlsplit(value)
    return (
        value
        if (
            parsed.scheme == "https"
            and parsed.netloc == "community.ui.com"
            and parsed.path.startswith("/releases/")
            and not parsed.username
            and not parsed.query
            and not parsed.fragment
        )
        else None
    )


def parse_product(raw: bytes, model: str, family: str) -> list[dict[str, Any]]:
    product = _field(raw, "product")
    if product.get("heading", {}).get("name", "").casefold() != model.casefold():
        raise ValueError("UniFi product page does not match model index")
    releases = []
    for group in product.get("groups", []):
        if group.get("category") not in {"firmware", "software"}:
            continue
        for row in group.get("downloads", []):
            if row.get("enabled") is not True:
                continue
            version, name = row.get("version"), row.get("name")
            if not isinstance(version, str) or not isinstance(name, str):
                continue
            if family in {EDGEROUTER, PROTECT_CAMERAS}:
                # Explicit vendor display prefix, not an installed version comparison.
                version = version.removeprefix("v")
            if family == EDGEROUTER:
                # A model's page can list shared firmware whose title excludes the
                # particular device; require an exact model token and version in
                # the vendor's enumerated title as well as the verified page heading.
                match = re.fullmatch(
                    r"EdgeRouter ([A-Z0-9/-]+): Firmware v?(" + EDGE_VERSION.pattern + r")", name
                )
                if (group["category"] != "firmware" or not EDGE_VERSION.fullmatch(version)
                        or not match or match[2] != version or model not in match[1].split("/")):
                    continue
            elif not VERSION.fullmatch(version) or (
                    family == PROTECT_CAMERAS and group["category"] != "firmware"):
                continue
            # The product-specific download metadata is the model/release evidence;
            # never copy controller versions into device firmware.
            if group["category"] == "firmware" and family != "UniFi OS Server":
                release_family, models = family, [model]
            elif name.startswith("UniFi Network Application ") and group["category"] == "software":
                release_family, models = "UniFi Network Application", []
            elif family == "UniFi OS Server" and name.startswith("UniFi OS Server "):
                release_family, models = family, []
            else:
                continue
            source = _notes(row.get("releaseNotesUrl"))
            # A listed firmware artifact is itself evidence. The page, never
            # the binary URL, is used as the model-specific source.
            releases.append(
                {
                    "product": release_family,
                    "version": version,
                    "models": models,
                    "source": source,
                    "kind": "vendor-download-list",
                    "software_only": not models,
                }
            )
    return releases


def build_catalog(index: bytes, fetch: Callable[[str], bytes | None], *,
                  include_family: Callable[[str], bool] | None = None,
                  lifecycle: bytes | None = None) -> dict[str, Any]:
    # Fetch published product pages, not download binaries. Each slug comes
    # from the official bounded model index and the exact heading is verified.
    models = selected_models(index)
    if include_family is not None:
        models = {slug: value for slug, value in models.items() if include_family(value[1])}
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    items = []
    sources = [{"url": INDEX, "sha256": hashlib.sha256(index).hexdigest()}]
    unresolved = []

    def read(item: tuple[str, tuple[str, str]]) -> tuple[str, str, str, bytes | None, list[dict[str, Any]]]:
        slug, (name, family) = item
        url = PRODUCT_BASE + slug
        raw = fetch(url)
        return name, family, url, raw, parse_product(raw, name, family) if raw else []

    # Bound concurrency; one product-specific public page at a time per worker.
    with ThreadPoolExecutor(max_workers=4) as executor:
        pages = list(executor.map(read, sorted(models.items())))
    for name, family, url, raw, releases in pages:
        if raw:
            sources.append({"url": url, "sha256": hashlib.sha256(raw).hexdigest()})
        count = len({r["version"] for r in releases if r["models"]})
        if family != "UniFi OS Server":
            items.append(
                {
                    "name": name,
                    "product": family,
                    "compatibility_known": count > 0,
                    "release_count": count,
                    "compatibility_source": url,
                }
            )
            if not count:
                unresolved.append(name)
        for release in releases:
            key = (release["product"], release["version"])
            existing = rows.setdefault(
                key,
                {
                    **release,
                    "models": [],
                    "source": release["source"] or url,
                    "compatibility_source": url,
                    "model_sources": {},
                },
            )
            for m in release["models"]:
                if m not in existing["models"]:
                    existing["models"].append(m)
                    existing["model_sources"][m] = url
    if not rows or not items and include_family is None:
        raise ValueError("Empty Ubiquiti catalog")
    result: dict[str, Any] = {
        "vendor": "ubiquiti",
        "product_aliases": PRODUCT_ALIASES,
        "model_aliases": {label: members[0] for label, members in OS_SCOPES.items() if len(members) == 1},
        "scope": "Reviewed Ubiquiti public product-specific download listings",
        "models": items,
        "releases": sorted(rows.values(), key=lambda r: (r["product"], r["version"])),
        "unresolved_model_groups": unresolved,
        "sources": sources,
        "limitations": [
            "Only reviewed UniFi and EdgeRouter identities and listed downloads, "
            "not the complete Ubiquiti portfolio.",
            "EdgeRouter catalog evidence is limited to ER-X, ER-X-SFP, EP-R6 and ER-10X.",
            "Protect camera and EdgeRouter advisory assessment requires separate scope "
            "and version verification.",
            "A missing download is not evidence of incompatibility or end of support.",
            "Hardware lifecycle dates have not been verified.",
        ],
    }
    if lifecycle is not None:
        network_lifecycle.merge_unifi_lifecycle(result, lifecycle, include_family)
        result["limitations"].append("Vendor Legacy/Vintage statuses have no reported hardware dates.")
    return result
