"""Cisco lifecycle evidence, separate from vulnerability assessment and installed firmware."""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
from datetime import UTC, date, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import TypedDict
from urllib.request import HTTPRedirectHandler, Request, build_opener

from beacon.software_identity import inventory_product, inventory_vendor

ASA_GUIDE = "https://www.cisco.com/c/en/us/td/docs/security/asa/upgrade/asa-upgrade/planning.html"
ASA_NOTICES = "https://www.cisco.com/c/en/us/products/collateral/security/asa-5500-series-next-generation-firewalls/"
CISCO_5505 = ("https://www.cisco.com/c/en/us/products/collateral/security/asa-5505-adaptive-security-appliance/"
              "eos-eol-notice-c51-738642.html")
CISCO_4100 = ("https://www.cisco.com/c/en/us/products/collateral/security/firepower-ngfw/"
              "firepower-4100-series-security-appliances-eol.html")
CISCO_ASR = ("https://www.cisco.com/c/en/us/products/collateral/routers/asr-1000-series-aggregation-services-routers/"
             "asr1001-x-1002-x-eol.html")
IOS_XE_GUIDE = ("https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xe-16/"
                "215567-recommended-releases-for-asr1000-isr400.html")
AP_NOTICE = ("https://www.cisco.com/c/en/us/products/collateral/wireless/catalyst-9100ax-access-points/"
             "meraki-wi-fi-6-indoor-access-points-eol.html")
MAX_GUIDE = 2_000_000
MODEL_SETTLE_MINUTES = 15


class Lifecycle(TypedDict, total=False):
    state: str
    lookup_after: str
    end_of_support: str
    support_source: str
    last_train: str
    last_release: str
    compatibility_source: str
    vendor_final_release: str
    vendor_final_release_source: str
    verified_release: str
    verified_product: str
    verified_release_source: str
    firmware_branch: str
    firmware_end_of_support: str
    firmware_support_source: str
    end_of_sale: str
    panTrains: list[str]
    panMinimums: dict[str, str | None]
    catalog_state: str
    documented_release_count: int
    vendor_lifecycle: str
    lifecycle_retained: bool
    vendor_last_supported_train: str
    hardware_eol: str
    hardware_eos: str
    hardware_eol_source: str


# Hardware dates are explicitly Last Date of Support, not End of Sale,
# engineering support, subscription renewal, or a software branch's support date.
_ASA_EOL = {
    "ASA5505": ("2022-08-31", CISCO_5505),
    **dict.fromkeys(("ASA5506-X", "ASA5506H-X", "ASA5506W-X"),
                    ("2026-08-31", ASA_NOTICES + "eos-eol-notice-c51-744797.html")),
    **dict.fromkeys(("ASA5508-X", "ASA5516-X"),
                    ("2026-08-31", "https://www.cisco.com/site/us/en/products/collateral/firewalls/"
                     "asa-5500-series-next-generation-firewalls/eos-eol-notice-c51-744798.html")),
    "ASA5510": ("2018-09-30", ASA_NOTICES + "eol_C51-727283.html"),
    "ASA5520": ("2018-09-30", ASA_NOTICES + "eol_C51-727279.html"),
    **dict.fromkeys(("ASA5512-X", "ASA5515-X"),
                    ("2022-08-31", ASA_NOTICES + "eos-eol-notice-c51-738644.html")),
    "ASA5585-X": ("2023-05-31", ASA_NOTICES + "eos-eol-notice-c51-740021.html"),
    "FPR4110": ("2027-01-31", CISCO_4100),
}
_ASA_TRAINS = {
    "ASA5505": "9.2", "ASA5510": "9.1", "ASA5520": "9.1",
    **dict.fromkeys(("ASA5506-X", "ASA5506H-X", "ASA5506W-X", "ASA5508-X", "ASA5516-X"), "9.16"),
    **dict.fromkeys(("ASA5525-X", "ASA5545-X", "ASA5555-X"), "9.14"),
    **dict.fromkeys(("ASA5512-X", "ASA5515-X", "ASA5585-X"), "9.12"),
    **dict.fromkeys(("FPR4110", "FPR4120", "FPR4140", "FPR4150"), "9.18"),
    **dict.fromkeys(("FPR2110", "FPR2120", "FPR2130", "FPR2140"), "9.20"),
}
_ASA_EXACT_RELEASES: dict[str, str] = {}
_IOS_XE_EOL = {"ASR1001-X": ("2027-07-31", CISCO_ASR), "C9120AXI-H": ("2031-12-31", AP_NOTICE)}
_ALIASES = {
    "FIREPOWER4110": "FPR4110", "FPR4110-K9": "FPR4110",
    "FIREPOWER1140": "FPR1140", "FPR1140-ASA-K9": "FPR1140",
    "FIREPOWER1010": "FPR1010", "FPR1010-ASA-K9": "FPR1010",
    "ASA5505-BUN-K9": "ASA5505", "ASA5505-50-BUN-K9": "ASA5505",
    "ASA5505-50-BUN-K8": "ASA5505", "ASA5505-K8": "ASA5505",
}


def _key(value: str) -> str:
    name = re.sub(r"\s+", "", value.strip().upper().removeprefix("CISCO "))
    if re.fullmatch(r"FPR-\d{4}(?:-K9)?", name):
        name = "FPR" + name[4:]
    return _ALIASES.get(name, name)


class _GuideText(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.suppress = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style"}:
            self.suppress += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"} and self.suppress:
            self.suppress -= 1

    def handle_data(self, data: str) -> None:
        if not self.suppress:
            self.parts.append(data)


def parse_final_asa_trains(html: str) -> dict[str, str]:
    """Accept only explicit final-version sentences, never the latest release on a page."""
    parser = _GuideText()
    parser.feed(html)
    plain = " ".join(" ".join(parser.parts).split())
    matches: dict[str, set[str]] = {}
    for branch, products in re.findall(
        r"\bASA (9\.\d{1,2})(?:\(x\))? was the final version for the ([^.]{1,250})\.", plain,
    ):
        for name in re.findall(r"\b(?:ASA |Firepower )?\d{4}(?:[HW]?-X)?\b", products):
            key = _key(name)
            if not key.startswith(("ASA", "FPR")):
                if key.isdigit() or key[0:4].isdigit():
                    key = ("FPR" if key.startswith(("21", "41")) else "ASA") + key
                elif key.startswith("FIREPOWER") and key[9:].isdigit():
                    key = "FPR" + key[9:]
                else:
                    continue
            if re.fullmatch(r"(?:ASA5\d{3}(?:[HW]?-X)?|FPR(?:21|41)\d{2})", key):
                matches.setdefault(key, set()).add(branch)
    return {name: next(iter(branches)) for name, branches in matches.items() if len(branches) == 1}


def _cache() -> Path:
    if configured := os.environ.get("BEACON_RUNTIME_CISCO_LIFECYCLE_PATH"):
        return Path(configured)
    return (
        Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache")))
        / "beacon"
        / "cisco-asa-lifecycle.json"
    )


def _extra_trains() -> dict[str, str]:
    path = _cache()
    try:
        if time.time() - path.stat().st_mtime > 8 * 86400:
            return {}
        with path.open("rb") as stream:
            raw = stream.read(48_001)
        result = json.loads(raw) if len(raw) <= 48_000 else {}
        if not isinstance(result, dict):
            return {}
        return {key: value for key, value in result.items() if isinstance(key, str)
                and isinstance(value, str) and re.fullmatch(r"9\.\d{1,2}", value)}
    except (OSError, ValueError):
        return {}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return None


def refresh_asa_lifecycle() -> None:
    """Refresh one fixed public Cisco guide, never transmit model or customer input."""
    path = _cache()
    try:
        if time.time() - path.stat().st_mtime < 86400:
            return
    except FileNotFoundError:
        pass
    attempt = path.with_suffix(".attempt")
    path.parent.mkdir(parents=True, exist_ok=True)
    if attempt.exists() and time.time() - attempt.stat().st_mtime < 6 * 3600:
        return
    attempt.touch()
    request = Request(ASA_GUIDE, headers={"Accept": "text/html"})
    with build_opener(_NoRedirect()).open(request, timeout=8) as response:
        payload = response.read(MAX_GUIDE + 1)
    if len(payload) > MAX_GUIDE:
        raise ValueError("Cisco compatibility document exceeds size limit")
    trains = parse_final_asa_trains(payload.decode("utf-8", errors="replace"))
    if not trains or trains.get("ASA5505") != "9.2":
        raise ValueError("Cisco final-release statements not verified")
    path.parent.mkdir(parents=True, exist_ok=True)
    name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as out:
            name = out.name
            json.dump(trains, out, sort_keys=True)
        os.replace(name, path)
    finally:
        if name is not None:
            Path(name).unlink(missing_ok=True)


def lifecycle_for_model(
    vendor: str, family: str, model: str, lookup_after: datetime | None = None,
    *, now: datetime | None = None, extra: dict[str, str] | None = None,
) -> Lifecycle | None:
    if inventory_vendor(vendor) != "cisco":
        return None
    product = {"cisco asa": "asa", "cisco ftd": "ftd", "cisco ios xe": "ios_xe",
               "cisco ios": "ios"}.get(family.casefold(), inventory_product("cisco", family))
    from beacon.meraki_lifecycle import PRODUCTS as MERAKI_PRODUCTS
    from beacon.meraki_lifecycle import SOURCE as MERAKI_SOURCE
    from beacon.meraki_lifecycle import lookup
    if product not in {"asa", "ios_xe", "ftd", "ios"} | MERAKI_PRODUCTS:
        return None
    now = now or datetime.now(UTC)
    if lookup_after is not None and lookup_after > now:
        return {"state": "pending", "lookup_after": lookup_after.isoformat()}
    if product in MERAKI_PRODUCTS:
        dates = lookup(product, model)
        if dates is None:
            return {"state": "unverified"}
        return {
            "state": "end_of_support" if date.fromisoformat(dates["support"]) < now.date() else "announced",
            "end_of_support": dates["support"], "support_source": MERAKI_SOURCE,
            "hardware_eos": dates["sale"], "hardware_eol_source": MERAKI_SOURCE,
        }
    model = _key(model)
    out: Lifecycle = {"state": "unverified"}
    support = (_ASA_EOL if product == "asa" else _IOS_XE_EOL if product == "ios_xe" else {}).get(model)
    if support:
        out["end_of_support"], out["support_source"] = support
        out["state"] = (
            "end_of_support" if date.fromisoformat(support[0]) < now.date() else "announced"
        )
    if product == "asa" and (
        train := _ASA_TRAINS.get(model)
        or (extra if extra is not None else _extra_trains()).get(model)
    ):
        out["last_train"] = train
        out["compatibility_source"] = ASA_GUIDE
        if exact := _ASA_EXACT_RELEASES.get(model):
            out["last_release"] = exact
    elif product == "ios_xe" and model == "ASR1001-X":
        out["last_train"] = "17.9"
        out["last_release"] = "17.9.8"
        out["compatibility_source"] = IOS_XE_GUIDE
    if product == "asa" and model in {"FPR1010", "FPR1140", "ASAV10", "ASAV30"}:
        out["verified_product"] = "ASA"
        out["verified_release"] = "9.24(10)"
        out["compatibility_source"] = (
            "https://www.cisco.com/c/en/us/td/docs/security/asa/compatibility/asamatrx.html"
        )
    if product == "ios_xe" and model in {"C9200L-24T-4G", "C9200L-48P-4G"}:
        out["verified_product"] = "IOS XE"
        out["verified_release"] = "26.1.x"
        out["compatibility_source"] = (
            "https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/software/release/26-x/"
            "release_notes/ol-26-1-x-9200.html"
        )
    if "verified_release" in out:
        out["verified_release_source"] = out.pop("compatibility_source")
    if out.get("last_train") and out["state"] == "unverified":
        out["state"] = "verified_limit"
    return out


def above_last_train(version: str, lifecycle: Lifecycle) -> bool:
    limit = lifecycle.get("last_train")
    match = re.match(r"^(\d{1,3})\.(\d{1,3})(?:[.(]|$)", version)
    return bool(limit and match and tuple(map(int, match.groups())) > tuple(map(int, limit.split("."))))
