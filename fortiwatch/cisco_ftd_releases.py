"""Exact FTD 7.6 Firepower 1000 release/build metadata from two Cisco guides.

Only join the vendor's explicit all-platform builds to the intersection of its
two Firepower hardware tables. This is inventory metadata, not an upgrade
recommendation: configurations and management software have other requirements.
"""

import re
from datetime import date

import httpx

from fortiwatch.cisco_asa_releases import MAX_BYTES, _Document, _Table
from fortiwatch.fortios_releases import Release

SOURCE = (
    "https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/"
    "roadmap/device-manager-new-features-by-release.html"
)
COMPATIBILITY = (
    "https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/"
    "compatibility/threat-defense-compatibility.html"
)
_FMC = "Firepower hardware compatibility with Firewall Threat Defense and Firewall Management Center"
_FDM = "Firepower hardware compatibility with Firewall Threat Defense and Firewall Device Manager"
_VERSIONS = "Version 7.6 dates and builds"
_MODELS = {"1010", "1010E", "1120", "1140", "1150"}


def sku(model: str | None) -> str:
    name = re.sub(r"\s+", "", (model or "").strip().upper().removeprefix("CISCO "))
    if match := re.fullmatch(r"(?:FPR-?|FIREPOWER)([0-9]{4}E?)(?:-(?:FTD-)?K9)?", name):
        return "FPR" + match[1]
    return name


def _table(html: str, caption: str) -> _Table:
    matches = [
        table for table in _Document(html).tables
        if re.fullmatch(r"Table [0-9]+\. " + re.escape(caption), " ".join("".join(table.caption).split()))
    ]
    if len(matches) != 1 or not matches[0].valid or len(matches[0].rows) < 2:
        raise ValueError(f"Missing, duplicate or invalid FTD table: {caption}")
    return matches[0]


def _supported_models(html: str, title: str, *, fmc: bool) -> set[str]:
    header, columns, *rows = _table(html, title).rows
    managers = ["On-Prem", "Cloud"] if fmc else []
    count = len(columns) - len(managers)
    expected = [("Threat Defense", "2", "1")]
    if fmc:
        expected.append(("Manager", "1", "2"))
    expected.append(("Device model", "1", str(count)))
    if (
        count <= 0 or any(c.tag != "th" for c in header)
        or [(c.text, c.rowspan, c.colspan) for c in header] != expected
        or [c.text for c in columns[:len(managers)]] != managers
        or any((c.tag, c.rowspan, c.colspan) != ("th", "1", "1") for c in columns)
    ):
        raise ValueError("Unrecognized Firepower compatibility layout")
    candidates = [row for row in rows if row and row[0].text == "7.6"]
    if len(candidates) != 1 or len(candidates[0]) != len(columns) + 1 or any(
        (cell.tag, cell.rowspan, cell.colspan) != ("td", "1", "1") for cell in candidates[0]
    ):
        raise ValueError("Missing or unaligned FTD 7.6 compatibility evidence")
    covered: set[str] = set()
    eligible: set[str] = set()
    offset = len(managers)
    for column, cell in zip(columns[offset:], candidates[0][offset + 1:], strict=True):
        tokens = set(column.text.split())
        relevant = tokens & _MODELS
        if relevant and (relevant != tokens or covered & relevant):
            raise ValueError("Ambiguous Firepower 1000 model label")
        covered.update(relevant)
        if cell.text == "YES":
            eligible.update(relevant)
    if covered != _MODELS:
        raise ValueError("Incomplete Firepower 1000 hardware evidence")
    return eligible


def parse_ftd_catalog(releases_html: str, models_html: str) -> list[Release]:
    verified = sorted("FPR" + model for model in (
        _supported_models(models_html, _FMC, fmc=True)
        & _supported_models(models_html, _FDM, fmc=False)
    ))
    if not verified:
        raise ValueError("No explicitly compatible Firepower 1000 models")
    header, *rows = _table(releases_html, _VERSIONS).rows
    if (
        [c.text for c in header] != ["Version", "Build", "Date", "Platforms: Upgrade", "Platforms: Reimage"]
        or any((c.tag, c.rowspan, c.colspan) != ("th", "1", "1") for c in header)
    ):
        raise ValueError("Unrecognized FTD release table layout")
    seen: set[tuple[str, str]] = set()
    release = ""
    remaining = 0
    catalog: list[Release] = []
    for row in rows:
        details = row
        if remaining:
            remaining -= 1
        else:
            if len(row) != 5 or not re.fullmatch(r"[1-9][0-9]?", row[0].rowspan):
                raise ValueError("Unrecognized FTD release row")
            identity, *details = row
            if (identity.tag, identity.colspan) != ("td", "1") or not re.fullmatch(
                r"7\.6\.[0-9]{1,3}(?:\.[0-9]{1,3})?", identity.text,
            ):
                raise ValueError("Unrecognized FTD release identity")
            release, remaining = identity.text, int(identity.rowspan) - 1
        if len(details) != 4 or any((c.tag, c.rowspan, c.colspan) != ("td", "1", "1") for c in details):
            raise ValueError("Unaligned FTD build row")
        build, published, upgrade, reimage = (c.text for c in details)
        if (
            not re.fullmatch(r"[0-9]{1,6}", build)
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", published)
            or (release, build) in seen
        ):
            raise ValueError("Unrecognized or duplicate FTD build")
        date.fromisoformat(published)
        seen.add((release, build))
        if upgrade == reimage == "All":
            catalog.append(dict(
                version=release, build=build, models=verified, source=SOURCE,
                compatibility_source=COMPATIBILITY, published_at=published, kind="standard",
            ))
    if remaining or not catalog:
        raise ValueError("Incomplete FTD build evidence")
    return sorted(catalog, key=lambda row: (
        tuple(map(int, str(row["version"]).split("."))), int(str(row["build"])),
    ), reverse=True)


def _download(client: httpx.Client, url: str) -> str:
    with client.stream(
        "GET", url, headers={"Accept-Encoding": "identity"}, follow_redirects=False,
    ) as response:
        if (
            response.status_code != 200
            or response.headers.get("content-encoding", "identity") != "identity"
            or not response.headers.get("content-type", "").startswith("text/html")
        ):
            raise ValueError("Unexpected Cisco FTD documentation response")
        raw = bytearray()
        for chunk in response.iter_bytes():
            if len(raw) + len(chunk) > MAX_BYTES:
                raise ValueError("Oversized Cisco FTD guide")
            raw.extend(chunk)
    return raw.decode("utf-8")


def discover(client: httpx.Client) -> list[Release]:
    return parse_ftd_catalog(_download(client, SOURCE), _download(client, COMPATIBILITY))
