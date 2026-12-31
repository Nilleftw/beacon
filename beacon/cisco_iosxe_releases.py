"""Documented Catalyst IOS XE release/model evidence, not download or upgrade advice."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin

import httpx

from beacon.fortios_releases import Release

ROOT = "https://www.cisco.com"
MAX_BYTES = 2_000_000
BRANCHES = ("17.15", "17.18")
SWITCH_SOURCES = {
    (str(platform), branch): ROOT + f"/c/en/us/td/docs/switches/lan/catalyst{platform}/software/release/"
    + f"{branch.replace('.', '-')}/release_notes/ol-{branch.replace('.', '-')}-{platform}.html"
    for platform in (9200, 9300, 9500) for branch in BRANCHES
}
WLC_INDEX = (ROOT + "/c/en/us/support/wireless/catalyst-9800-series-wireless-controllers/"
             "products-release-notes-list.html")
WLC_MATRIX = ROOT + "/c/en/us/td/docs/wireless/compatibility/matrix/compatibility-matrix.html"
WLC_PATH = ROOT + "/c/en/us/td/docs/wireless/controller/9800/"
WLC_LINK = re.compile(re.escape(WLC_PATH) +
                      r"(17-15|17-18)/release-notes/rn-\1(?:-([1-9][0-9]?[a-z]?))?-9800\.html")
VERSION = re.compile(r"(1[67])\.([0-9]{1,2})\.([0-9]{1,3})([a-z]?)", re.I)
FLOOR = re.compile(r"(?:Cisco )?IOS XE(?: [A-Za-z]+)? (1[67]\.[0-9]{1,2}\.[0-9]{1,3}[a-z]?)", re.I)
WLC_NAMES = {
    "Cisco CW9800L Wireless Controller": ("CW9800L",),
    "Cisco CW9800H1 and CW9800H2 Wireless Controllers": ("CW9800H1", "CW9800H2"),
    "Cisco CW9800M Wireless Controller": ("CW9800M",),
    "Cisco Catalyst 9800 Wireless Controller for Cloud": ("C9800-CL-K9",),
    "Cisco Catalyst 9800-80 Wireless Controller": ("C9800-80-K9",),
    "Cisco Catalyst 9800-40 Wireless Controller": ("C9800-40-K9",),
    "Cisco Catalyst 9800-L Wireless Controller": ("C9800-L-C-K9", "C9800-L-F-K9"),
    "Cisco Catalyst 9800 Embedded Wireless Controller for Switch": (),
}


def version_key(value: str) -> tuple[int, int, int, str]:
    match = VERSION.fullmatch(value)
    if match is None:
        raise ValueError("Unrecognized IOS XE version")
    return int(match[1]), int(match[2]), int(match[3]), match[4].lower()


def version(value: str) -> str:
    major, minor, patch, suffix = version_key(value)
    return f"{major}.{minor}.{patch}{suffix}"


def floor(value: str) -> str:
    match = FLOOR.fullmatch(value)
    if not match:
        raise ValueError("Missing or qualified introductory software version")
    return version(match[1])


def clean(value: str) -> str:
    return " ".join(value.split())


@dataclass
class Cell:
    rowspan: int
    colspan: int
    text: list[str] = field(default_factory=list)


@dataclass
class Table:
    rows: list[list[Cell]] = field(default_factory=list)
    valid: bool = True


class Document(HTMLParser):
    def __init__(self, raw: bytes):
        super().__init__(convert_charrefs=True)
        if not raw or len(raw) > MAX_BYTES:
            raise ValueError("Invalid Cisco document size")
        self.sha256 = hashlib.sha256(raw).hexdigest()
        self.tables: list[Table] = []
        self.table: Table | None = None
        self.row: list[Cell] | None = None
        self.cell: Cell | None = None
        self.depth = 0
        self.links: list[str] = []
        self.headings: list[str] = []
        self.heading: list[str] | None = None
        self.feed(raw.decode("utf-8"))
        self.close()
        if self.depth:
            raise ValueError("Truncated Cisco document table")

    def handle_starttag(self, tag: str, values: list[tuple[str, str | None]]) -> None:
        attrs = dict(values)
        if tag == "a" and attrs.get("href"):
            self.links.append(str(attrs["href"]))
        if tag in {"h1", "title"}:
            self.heading = []
        if tag == "table":
            self.depth += 1
            if self.depth == 1:
                self.table = Table()
            elif self.table:
                self.table.valid = False
        if self.depth != 1 or self.table is None:
            return
        if tag == "tr":
            self.table.valid &= self.row is None
            self.row = []
        elif tag in {"td", "th"}:
            self.table.valid &= self.row is not None and self.cell is None
            rs, cs = attrs.get("rowspan") or "1", attrs.get("colspan") or "1"
            if not re.fullmatch(r"[1-9][0-9]?", rs) or not re.fullmatch(r"[1-9][0-9]?", cs):
                self.table.valid = False
                rs = cs = "1"
            self.cell = Cell(int(rs), int(cs))
        elif tag in {"p", "br", "li"} and self.cell is not None:
            self.cell.text.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"h1", "title"} and self.heading is not None:
            self.headings.append(clean("".join(self.heading)))
            self.heading = None
        if self.depth == 1 and self.table is not None:
            if tag in {"td", "th"}:
                if self.row is None or self.cell is None:
                    self.table.valid = False
                else:
                    self.row.append(self.cell)
                self.cell = None
            elif tag == "tr":
                if self.row is None or self.cell is not None:
                    self.table.valid = False
                else:
                    self.table.rows.append(self.row)
                self.row = None
            elif tag == "table":
                self.table.valid &= self.row is None and self.cell is None
                self.tables.append(self.table)
                self.table = None
                self.row = self.cell = None
        if tag == "table":
            self.depth -= 1

    def handle_data(self, data: str) -> None:
        if self.heading is not None:
            self.heading.append(data)
        if self.depth == 1 and self.cell is not None:
            self.cell.text.append(data)


def header(table: Table) -> list[str]:
    return [clean("".join(cell.text)) for cell in table.rows[0]] if table.rows else []


def grid(table: Table) -> list[list[str]]:
    if not table.valid or not table.rows:
        raise ValueError("Malformed Cisco source table")
    occupied: dict[tuple[int, int], str] = {}
    result = []
    for index, row in enumerate(table.rows):
        column = 0
        for cell in row:
            while (index, column) in occupied:
                column += 1
            if column + cell.colspan > 16 or index + cell.rowspan > len(table.rows):
                raise ValueError("Invalid span in Cisco source table")
            text = clean("".join(cell.text))
            for i in range(index, index + cell.rowspan):
                for j in range(column, column + cell.colspan):
                    if (i, j) in occupied:
                        raise ValueError("Overlapping Cisco source cells")
                    occupied[i, j] = text
            column += cell.colspan
        width = max((j + 1 for i, j in occupied if i == index), default=0)
        if not width or any((index, j) not in occupied for j in range(width)):
            raise ValueError("Incomplete Cisco source row")
        result.append([occupied[index, j] for j in range(width)])
    return result


def single(document: Document, headers: list[str]) -> list[list[str]]:
    tables = [table for table in document.tables if [x.casefold() for x in header(table)] == headers]
    if len(tables) != 1:
        raise ValueError("Missing/ambiguous Cisco source table")
    return grid(tables[0])[1:]


def entry(platform: str, release: str, models: set[str], url: str, doc: Document,
          matrix: Document | None = None) -> Release:
    if not models:
        raise ValueError("No documented models for release")
    row: Release = dict(platform="Catalyst " + platform, version=release, build="", kind="standard",
                        models=sorted(models), source=url, source_sha256=doc.sha256)
    if matrix is not None:
        row.update(compatibility_source=WLC_MATRIX, compatibility_sha256=matrix.sha256)
    return row


def switch_models(doc: Document, platform: str) -> dict[str, str]:
    tables = [table for table in doc.tables if len(header(table)) == 4 and
              header(table)[0] == "Switch Model"
              and re.fullmatch(r"Default License Level[0-9]*", header(table)[1])
              and header(table)[2:] == ["Description", "Introductory Release"]]
    expected_tables = {"9200": 1, "9300": 4, "9500": 3}
    if len(tables) != expected_tables.get(platform):
        raise ValueError("Missing or ambiguous hardware-model scope")
    exact: dict[str, tuple[str, str, str]] = {}
    if platform == "9500":
        # The first table has explicit full-width Base PIDs and Bundled PIDs
        # sections; subsequent tables describe fixed High Performance and X
        # models. Do not equate any orderable bundled PID with its base switch.
        labels = [header(table)[1] for table in tables]
        if labels != ["Default License Level1", "Default License Level2", "Default License Level3"]:
            raise ValueError("Unexpected Catalyst 9500 model sections")
    bundled: set[str] = set()
    for number, table in enumerate(tables):
        section = None
        base_seen = bundled_seen = False
        rows = grid(table)[1:]
        if platform == "9500" and not rows:
            raise ValueError("Empty Catalyst 9500 model section")
        for row in rows:
            if len(row) != 4:
                raise ValueError("Incomplete hardware-model row")
            if platform == "9500" and number == 0:
                if row == ["Base PIDs"] * 4 and section is None:
                    section = "base"
                    continue
                if row == ["Bundled PIDs"] * 4 and section == "base" and base_seen:
                    section = "bundled"
                    continue
                if section is None:
                    raise ValueError("Missing Catalyst 9500 base model boundary")
            pid, license_, desc, introduced = row
            if not re.fullmatch(rf"C{platform}[A-Z]{{0,2}}(?:-[A-Z0-9]+)+", pid):
                raise ValueError("Unrecognized model PID")
            if license_ not in {"Network Advantage", "Network Essentials"} or not desc:
                raise ValueError("Unrecognized model evidence")
            evidence = license_, desc, floor(introduced)
            if platform == "9500":
                if number == 2 and not pid.startswith("C9500X-"):
                    raise ValueError("Unexpected Catalyst 9500X identity")
                if number != 2 and not pid.startswith("C9500-"):
                    raise ValueError("Unexpected Catalyst 9500 identity")
                if number == 0:
                    if section == "bundled":
                        if pid in bundled or pid in exact:
                            raise ValueError("Duplicate Catalyst 9500 bundled identity")
                        bundled.add(pid)
                        bundled_seen = True
                        continue
                    base_seen = True
            if platform == "9500" and pid in bundled:
                raise ValueError("Conflicting Catalyst 9500 base and bundled identity")
            if pid in exact and exact[pid] != evidence:
                raise ValueError("Conflicting duplicate model evidence")
            exact[pid] = evidence
        if platform == "9500" and number == 0 and not (base_seen and bundled_seen):
            raise ValueError("Incomplete Catalyst 9500 base/bundled sections")
    result = {pid: values[2] for pid, values in exact.items()}
    for pid, (license_, desc, introduced) in exact.items():
        base, _, suffix = pid.rpartition("-")
        if suffix == "A" and license_ == "Network Advantage" and exact.get(base + "-E") == (
                "Network Essentials", desc, introduced):
            if base in result and result[base] != introduced:
                raise ValueError("Conflicting paired model alias")
            result[base] = introduced
    return result


def switch_releases(doc: Document, platform: str, branch: str, url: str) -> list[Release]:
    history = single(doc, ["date", "release", "sections updated"])
    announced = {version(row[1]) for row in history if len(row) == 3 and row[0] and row[2]}
    if (len(announced) != len(history) or not announced or
            any(not v.startswith(branch + ".") for v in announced)):
        raise ValueError("Unexpected release history")
    image_rows = single(doc, ["release", "image type", "file name"])
    expected_type = "CAT9K_LITE_IOSXE" if platform == "9200" else "CAT9K_IOSXE"
    images = set()
    for row in image_rows:
        if len(row) < 3 or not row[0].startswith("Cisco IOS XE "):
            raise ValueError("Unrecognized release image table")
        if row[1] == expected_type:
            images.add(version(row[0].removeprefix("Cisco IOS XE ")))
        elif row[1] != "No Payload Encryption (NPE)":
            raise ValueError("Unrecognized switch image type")
    if not announced or announced != images:
        raise ValueError("History and published release image identities disagree")
    models = switch_models(doc, platform)
    return [entry(platform, release, {pid for pid, introduced in models.items()
                                     if version_key(release) >= version_key(introduced)}, url, doc)
            for release in sorted(announced, key=version_key)]


def controller_floors(doc: Document) -> dict[str, str]:
    floors: dict[str, str] = {}
    seen: set[str] = set()
    for row in single(doc, ["cisco wireless controller platform", "first support"]):
        if len(row) != 2 or row[0] not in WLC_NAMES or row[0] in seen:
            raise ValueError("Unrecognized controller platform floor")
        seen.add(row[0])
        for pid in WLC_NAMES[row[0]]:
            floors[pid] = floor(row[1])
    if seen != set(WLC_NAMES):
        raise ValueError("Incomplete controller platform matrix")
    return floors


def controller_releases(doc: Document, url: str, matrix: Document, floors: dict[str, str],
                        expected: str) -> list[Release]:
    models = set()
    for row in single(doc, ["controller model", "description"]):
        if len(row) != 2 or row[0] not in floors or row[0] in models or not row[1]:
            raise ValueError("Unrecognized or duplicate controller PID")
        models.add(row[0])
    if expected == "17.15.x":
        history = single(doc, ["modification date", "modification details"])
        releases = {version(match[1]) for row in history if len(row) == 2 and
                    (match := re.fullmatch(r"Cisco IOS XE (17\.15\.[0-9]{1,3}[a-z]?) release", row[1]))}
    else:
        releases = {expected}
    title = re.compile(r"Release Notes for Cisco Catalyst 9800 Series Wireless Controller, Cisco IOS XE "
                       r"(?:Release )?" + re.escape(expected) + r"(?: - Cisco)?", re.I)
    if not any(title.fullmatch(label) for label in doc.headings) or not releases:
        raise ValueError("Controller release not independently identified")
    return [entry("9800", release,
                  {pid for pid in models if version_key(release) >= version_key(floors[pid])},
                  url, doc, matrix) for release in sorted(releases, key=version_key)]


def discover_from_documents(fetch: Callable[[str], bytes]) -> list[Release]:
    rows: list[Release] = []
    for (platform, branch), url in SWITCH_SOURCES.items():
        rows.extend(switch_releases(Document(fetch(url)), platform, branch, url))
    matrix = Document(fetch(WLC_MATRIX))
    floors = controller_floors(matrix)
    index = Document(fetch(WLC_INDEX))
    links: dict[str, str] = {}
    for href in index.links:
        url = urljoin(WLC_INDEX, href)
        match = WLC_LINK.fullmatch(url)
        if match is None:
            continue
        branch = match[1].replace("-", ".")
        if branch == "17.15" and match[2]:
            continue
        release = "17.15.x" if branch == "17.15" else branch + "." + (match[2] or "1")
        if release in links and links[release] != url:
            raise ValueError("Conflicting controller release links")
        links[release] = url
    if "17.15.x" not in links or "17.18.1" not in links or len(links) > 24:
        raise ValueError("Missing or oversized controller release index")
    for release, url in links.items():
        rows.extend(controller_releases(Document(fetch(url)), url, matrix, floors, release))
    return rows


def discover(client: httpx.Client) -> list[Release]:
    def fetch(url: str) -> bytes:
        if url not in {*SWITCH_SOURCES.values(), WLC_INDEX, WLC_MATRIX} and not WLC_LINK.fullmatch(url):
            raise ValueError("Unreviewed Cisco source URL")
        with client.stream("GET", url, headers={"Accept-Encoding": "identity"},
                           follow_redirects=False) as response:
            if (response.status_code != 200 or str(response.url) != url or
                    not response.headers.get("content-type", "").lower().startswith("text/html") or
                    response.headers.get("content-encoding", "identity").lower() != "identity"):
                raise ValueError("Unexpected Cisco documentation response")
            data = bytearray()
            for part in response.iter_bytes():
                if len(data) + len(part) > MAX_BYTES:
                    raise ValueError("Oversized Cisco document")
                data.extend(part)
            return bytes(data)
    return discover_from_documents(fetch)
