"""Bounded classic IOS Catalyst version and exact hardware evidence."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from io import BytesIO

import httpx
from pypdf import PdfReader

from beacon.cisco_ios import IOS_RELEASE
from beacon.cisco_iosxe_releases import ROOT, Document, clean, grid, header, single
from beacon.fortios_releases import Release

BASE = ROOT + "/c/en/us/td/docs/switches/lan/"
X_BASE = BASE + "catalyst2960x/software/"
X_DATA = ROOT + "/c/en/us/products/collateral/switches/" + (
    "catalyst-2960-x-series-switches/datasheet_c78-728232.html"
)
S_DATA = ROOT + "/c/en/us/products/collateral/switches/" + (
    "catalyst-2960-s-series-switches/data_sheet_c78-726680.html"
)
T_DATA = ROOT + "/c/en/us/products/collateral/switches/" + (
    "catalyst-3560-x-series-switches/data_sheet_c78-584733.html"
)
X_SOURCES = {
    "15.2(2)E": X_BASE + "15-2_2_e/release_notes/OL-32568.html",
    "15.2(4)E": X_BASE + "15-2_4_e/releasenotes/rn-1524e-2960x-xr.html",
    "15.2(6)E": X_BASE + "15_2_6_e/release_notes/rn-1526e-2960x-xr.html",
}
S_SOURCE = BASE + "catalyst2960/software/release/15-2_2_e/release/notes/OL_32525_01.html"
T_SOURCE = BASE + "catalyst3750x_3560x/software/release/15-2_4_e/releasenotes/rn-1524e-3750x3560x.html"
X_PDF = ROOT + "/c/dam/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_7_e/release_notes/" + (
    "Release_notes_2960x_2960xr_1527E.pdf"
)
SOURCES = frozenset({X_DATA, S_DATA, T_DATA, S_SOURCE, T_SOURCE, X_PDF, *X_SOURCES.values()})
MAX_PDF_BYTES = 2_000_000
MAX_HTML_BYTES = 2_000_000
X_TITLE = "Release Notes for Catalyst 2960-X and 2960-XR Switches, Cisco IOS Release "
S_TITLE = ("Release Notes for the Catalyst 2960, 2960-S, 2960-SF, 2960-C, 2960-Plus, and 3560-C Switches, "
           "Cisco IOS Release ")
T_TITLE = "Release Notes for the Catalyst 3750-X and 3560-X Switches, Cisco IOS Release "
X_MODEL = re.compile(r"(?:Cisco )?Catalyst (?:WS-C)?(2960XR?-[A-Z0-9]+-[A-Z]+)(?: Cool)?(?: Switch)?")
VERSION_HEADING = re.compile(r"(?:Features Introduced|Caveats Resolved) in Cisco IOS Release (\S+)")


class ClassicDocument(Document):
    def handle_starttag(self, tag: str, values: list[tuple[str, str | None]]) -> None:
        super().handle_starttag(tag, values)
        if tag in {"h2", "h3", "h4", "h5", "h6"}:
            self.heading = []

    def handle_endtag(self, tag: str) -> None:
        if tag in {"h2", "h3", "h4", "h5", "h6"} and self.heading is not None:
            self.headings.append(clean("".join(self.heading)))
            self.heading = None
        super().handle_endtag(tag)


def versions(headings: list[str], train: str) -> set[str]:
    result = set()
    for title in headings:
        if (match := VERSION_HEADING.fullmatch(title)) and match[1].startswith(train):
            if not re.fullmatch(re.escape(train) + r"(?:[0-9]{1,3}[a-z]?)?", match[1]):
                raise ValueError("Unrecognized classic IOS patch identity")
            result.add(match[1])
    if not result:
        raise ValueError("No explicitly documented release identities")
    return result


def require_title(doc: Document, title: str) -> None:
    if title not in doc.headings:
        raise ValueError("Unexpected classic Cisco document identity")


def x_ordering(doc: Document) -> dict[str, str]:
    require_title(doc, "Cisco Catalyst 2960-X and 2960-XR Series Switches Data Sheet")
    expected = [
        ["part number", "10/100/1000 ethernet interfaces", "uplink interfaces",
         "cisco ios software feature set", "available poe power", "flexstack-plus, flexstack-extended"],
        ["part number", "10/100/1000 ethernet interfaces", "uplink interfaces",
         "cisco ios software feature set", "available poe power", "second fru power supply option",
         "flexstack-plus, flexstack-extended"],
    ]
    models: dict[str, str] = {}
    for family, labels in zip(("2960X", "2960XR"), expected, strict=True):
        for row in single(doc, labels):
            if len(row) != len(labels) or not re.fullmatch(r"WS-C" + family + r"-[A-Z0-9]+-[A-Z]+", row[0]):
                raise ValueError("Unexpected orderable Catalyst switch PID")
            if row[0] in models or row[3] not in {"LAN Base", "LAN Lite", "IP Lite"}:
                raise ValueError("Conflicting Catalyst orderable PID")
            models[row[0]] = row[3]
    if not models:
        raise ValueError("Empty Catalyst model data")
    return models


def x_html_models(doc: Document, order: dict[str, str]) -> set[str]:
    models: dict[str, str] = {}
    for family, labels in zip(("2960X", "2960XR"), (
        ["switch model", "cisco ios image", "description"],
        ["switch model", "cisco ios image", "description 3"],
    ), strict=True):
        for row in single(doc, labels):
            m = X_MODEL.fullmatch(row[0]) if len(row) == 3 else None
            if not m or not m[1].startswith(family + "-") or not row[2]:
                raise ValueError("Missing or qualified Catalyst hardware model")
            pid = "WS-C" + m[1]
            if pid in models or order.get(pid) != row[1]:
                raise ValueError("Catalog PID/image does not agree with official ordering table")
            models[pid] = row[1]
    if models != order:
        raise ValueError("Incomplete Catalyst hardware list")
    return set(models)


def x_pdf_models(data: bytes, order: dict[str, str]) -> tuple[set[str], set[str]]:
    if len(data) > MAX_PDF_BYTES or not data.startswith(b"%PDF-"):
        raise ValueError("Unrecognized or oversized Cisco release PDF")
    try:
        reader = PdfReader(BytesIO(data), strict=True)
        if reader.is_encrypted or not 5 <= len(reader.pages) <= 48:
            raise ValueError("Unexpected Cisco release PDF page count")
        pages = [page.extract_text(extraction_mode="layout") for page in reader.pages]
    except Exception as exc:
        # Unreadable/invalid PDF cannot be treated as compatible release evidence.
        raise ValueError("Cisco release PDF extraction failed") from exc
    if sum(map(len, pages)) > 1_000_000:
        raise ValueError("Oversized Cisco release text")
    pdf_title = "Release Notes for Catalyst 2960-X and 2960-XR Series Switches, Cisco IOS Release 15.2(7)Ex"
    if pdf_title not in clean(pages[0]):
        raise ValueError("Unexpected Cisco PDF title")
    # The published release note has two hardware tables continuing over pages.
    # Limit extraction to the explicit hardware section; never scan caveat
    # references, accessories, release filenames, or software feature prose.
    text = "\n".join(pages[1:])
    start = re.search(r"(?m)^Supported Hardware\s*\n\s*Switch Models\s*$", text)
    end = re.search(r"(?m)^Optics Modules\s*$", text)
    if not start or not end or start.end() >= end.start():
        raise ValueError("Missing Cisco PDF hardware section")
    hardware = text[start.end():end.start()]
    if ("Catalyst 2960-X Switch Models" not in hardware
            or "Catalyst 2960-XR Switch Models" not in hardware):
        raise ValueError("Missing Cisco PDF hardware tables")
    models: dict[str, str] = {}
    pattern = re.compile(
        r"(?m)^\s*(?:Cisco )?Catalyst(?: WS-C)? *(?P<same>2960XR?-[A-Z0-9]+-[A-Z]+)?"
        r"\s{2,}(?P<image>LAN Base|LAN Lite|IP Lite)\s+Cisco Catalyst 2960-XR?"
        r"[^\n]*\n(?P<next>[^\n]*)"
    )
    for m in pattern.finditer(hardware):
        name = m["same"]
        if not name:
            line = re.match(r"\s*(2960X-[A-Z0-9]+-[A-Z]+) (?:Cool|Switch)\b", m["next"])
            if not line:
                raise ValueError("Unrecognized Cisco PDF split hardware row")
            name = line[1]
        pid = "WS-C" + name
        if pid in models or order.get(pid) != m["image"]:
            raise ValueError("Conflicting Cisco PDF hardware evidence")
        models[pid] = m["image"]
    if models != order:
        raise ValueError("Incomplete or unexpected Cisco PDF hardware models")
    releases = versions([line.strip() for p in pages for line in p.splitlines()], "15.2(7)E")
    return set(models), releases


def older_ordering(doc: Document, family: str) -> set[str]:
    if family == "2960S":
        require_title(doc, "Cisco Catalyst 2960-S Series Switches Data Sheet")
        rows = single(doc, ["part number", "10/100/1000 ethernet interfaces", "uplink interfaces",
                           "cisco ios software feature set", "available poe power", "flexstack stacking"])
        return {r[0] for r in rows if re.fullmatch(r"WS-C2960S-[A-Z0-9]+-[LS]", r[0])}
    require_title(doc, "Cisco Catalyst 3750-X and 3560-X Series Switches Data Sheet")
    tables = [t for t in doc.tables if [x.casefold() for x in header(t)] ==
              ["product number", "product description"] and len(t.rows) > 1
              and clean("".join(t.rows[1][0].text)) == "Cisco Catalyst 3750-X Series"]
    if len(tables) != 1:
        raise ValueError("Missing or ambiguous 3750-X/3560-X orderable switch table")
    rows = grid(tables[0])[1:]
    return {r[0] for r in rows if re.fullmatch(r"WS-C(?:3750|3560)X-[A-Z0-9]+-[LSE]", r[0])}


def older_models(doc: Document, family: str, order: set[str], release: str) -> dict[str, set[str]]:
    # Minimum releases from the exact published hardware table are restricted
    # to releases predating the source train, not generic cross-train ordering.
    label = "switch" if family == "2960S" else "switch model"
    rows = single(doc, [label, "description", "supported by minimum cisco ios release"])
    groups: dict[str, set[str]] = {}
    for row in rows:
        if len(row) != 3:
            raise ValueError("Incomplete classic IOS hardware table")
        if family == "2960S":
            m = re.fullmatch(r"Catalyst (2960S-[A-Z0-9]+-[LS])(?: ?1)?", row[0])
            group = "Catalyst 2960-S"
        else:
            m = re.fullmatch(r"Catalyst ((?:3750|3560)-?X-[A-Z0-9]+(?:-U)?-[LSE])", row[0])
            group = "Catalyst " + (m[1][:4] if m else "") + "-X"
        if not m:
            continue
        # The datasheet independently confirms the exact ordering PID.
        pid = "WS-C" + m[1].replace("-X-", "X-").replace("-U-", "U-")
        if pid not in order:
            continue
        floor = IOS_RELEASE.fullmatch(row[2].removeprefix("Cisco IOS Release "))
        if (not floor or not row[1]
                or tuple(map(int, (floor[1], floor[2]))) >= (15, 2)):
            raise ValueError("Unverified hardware introductory release")
        models = groups.setdefault(group, set())
        if pid in models:
            raise ValueError("Duplicate hardware model")
        models.add(pid)
    if not groups or not versions(doc.headings, release):
        raise ValueError("No corroborated hardware evidence")
    return groups


def discover_from_documents(fetch: Callable[[str], bytes]) -> list[Release]:
    rows: list[Release] = []
    x_data = Document(fetch(X_DATA))
    order = x_ordering(x_data)

    def emit(groups: dict[str, set[str]], releases: set[str], source: str, digest: str,
             compatibility: str, compatibility_digest: str) -> None:
        for platform, models in groups.items():
            for release in sorted(releases):
                rows.append(dict(platform=platform, version=release, build="", kind="standard",
                                 models=sorted(models), source=source, source_sha256=digest,
                                 compatibility_source=compatibility,
                                 compatibility_sha256=compatibility_digest))

    def xgroups(models: set[str]) -> dict[str, set[str]]:
        return {"Catalyst 2960-X": {p for p in models if p.startswith("WS-C2960X-")},
                "Catalyst 2960-XR": {p for p in models if p.startswith("WS-C2960XR-")}}

    for train, url in X_SOURCES.items():
        doc = ClassicDocument(fetch(url))
        require_title(doc, X_TITLE + train + ("x" if train == "15.2(6)E" else ""))
        emit(xgroups(x_html_models(doc, order)), versions(doc.headings, train), url, doc.sha256,
             X_DATA, x_data.sha256)
    pdf = fetch(X_PDF)
    models, releases = x_pdf_models(pdf, order)
    emit(xgroups(models), releases, X_PDF, hashlib.sha256(pdf).hexdigest(), X_DATA, x_data.sha256)
    for family, source, datasource, train, title in (
        ("2960S", S_SOURCE, S_DATA, "15.2(2)E", S_TITLE),
        ("3750X", T_SOURCE, T_DATA, "15.2(4)E", T_TITLE),
    ):
        data = Document(fetch(datasource))
        doc = ClassicDocument(fetch(source))
        require_title(doc, title + train)
        emit(older_models(doc, family, older_ordering(data, family), train), versions(doc.headings, train),
             source, doc.sha256, datasource, data.sha256)
    if not rows or len({(r["platform"], r["version"]) for r in rows}) != len(rows):
        raise ValueError("Duplicate or missing classic IOS releases")
    return rows


def discover(client: httpx.Client) -> list[Release]:
    def fetch(url: str) -> bytes:
        if url not in SOURCES:
            raise ValueError("Unreviewed classic IOS source")
        is_pdf = url == X_PDF
        with client.stream("GET", url, headers={"Accept-Encoding": "identity"},
                           follow_redirects=False) as response:
            if (response.status_code != 200 or str(response.url) != url
                    or response.headers.get("content-encoding", "identity").lower() != "identity"
                    or not response.headers.get("content-type", "").lower().startswith(
                        "application/pdf" if is_pdf else "text/html")):
                raise ValueError("Unexpected classic IOS source response")
            result = bytearray()
            for chunk in response.iter_bytes():
                result.extend(chunk)
                if len(result) > (MAX_PDF_BYTES if is_pdf else MAX_HTML_BYTES):
                    raise ValueError("Oversized classic IOS source")
            return bytes(result)
    return discover_from_documents(fetch)
