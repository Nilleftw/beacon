"""Public Cisco ASA compatibility metadata; never access inventory or download images."""

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

import httpx

from fortiwatch.fortios_releases import Release

SOURCE = "https://www.cisco.com/c/en/us/td/docs/security/asa/compatibility/asamatrx.html"
MAX_BYTES = 2_000_000
_TABLE_TITLE = re.compile(r"Table [0-9]+\. ASA and ASDM Compatibility: 9\.[0-9].*")
_VERSION = re.compile(
    r"9\.([0-9]{1,2})\(([0-9]{1,3})(?:\.([0-9]{1,5}))?\)([0-9]{1,5})?"
)
_ASDM = re.compile(r"7\.[0-9]{1,2}\([0-9]{1,3}(?:\.[0-9]{1,5})?\)[0-9]{0,5}")
_MODELS = {
    "ASA": r"5[0-9]{3}(?:[HW]?-X)?",
    "FIREPOWER": r"[0-9]{4}E?",
    "SECURE FIREWALL": r"[0-9]{3,4}(?:CE|CP|CX|P)?",
    "ISA": r"3000",
}
_PREFIX = {"ASA": "ASA", "FIREPOWER": "FPR", "SECURE FIREWALL": "SECUREFIREWALL", "ISA": "ISA"}


def sku(model: str | None) -> str:
    """Only explicit names from the guide and ASA-form hardware SKU aliases."""
    value = (model or "").strip().upper()
    value = value.removeprefix("CISCO ")
    compact = re.sub(r"\s+", "", value)
    if compact in {"ASAV", "ASAVIRTUAL"}:
        return "ASAV"
    if match := re.fullmatch(r"(?:FPR-?|FIREPOWER)([0-9]{4}E?)(?:-(?:ASA-)?K9)?", compact):
        return "FPR" + match[1]
    return compact


def _models(label: str) -> set[str]:
    label = label.upper()
    if label in {"ASA VIRTUAL", "ASAV", "ASASM"}:
        return {sku(label)}
    for group, model in _MODELS.items():
        if label.startswith(group + " "):
            parts = label.removeprefix(group + " ").split()
            if parts and all(re.fullmatch(model, part) for part in parts):
                return {_PREFIX[group] + part for part in parts}
    raise ValueError("Unrecognized Cisco ASA model column")


def _version(label: str) -> str:
    match = _VERSION.fullmatch(label)
    if not match or (match[3] and match[4]):
        raise ValueError("Unrecognized Cisco ASA release")
    return ".".join(part for part in ("9", match[1], match[2], match[3] or match[4]) if part)


@dataclass
class _Cell:
    tag: str
    rowspan: str
    colspan: str
    pieces: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return " ".join("".join(self.pieces).split())


@dataclass
class _Table:
    caption: list[str] = field(default_factory=list)
    rows: list[list[_Cell]] = field(default_factory=list)
    valid: bool = True


class _Document(HTMLParser):
    def __init__(self, html: str):
        super().__init__()
        self.tables: list[_Table] = []
        self.table: _Table | None = None
        self.row: list[_Cell] | None = None
        self.cell: _Cell | None = None
        self.depth = 0
        self.caption = False
        self.feed(html)
        self.close()
        if self.table is not None and _TABLE_TITLE.fullmatch("".join(self.table.caption).strip()):
            raise ValueError("Truncated Cisco ASA compatibility table")

    def handle_starttag(self, tag: str, values: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            self.depth += 1
            if self.depth == 1:
                self.table = _Table()
            elif self.table:
                self.table.valid = False
        if self.depth != 1 or self.table is None:
            return
        if tag == "caption":
            self.caption = True
        elif tag == "tr":
            self.table.valid &= self.row is None
            self.row = []
        elif tag in {"th", "td"}:
            self.table.valid &= self.row is not None and self.cell is None
            attrs = dict(values)
            self.cell = _Cell(tag, attrs.get("rowspan") or "1", attrs.get("colspan") or "1")
        elif tag in {"p", "br", "li"} and self.cell:
            self.cell.pieces.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if self.depth == 1 and self.table is not None:
            if tag == "caption":
                self.caption = False
            elif tag in {"th", "td"}:
                if self.row is not None and self.cell is not None and self.cell.tag == tag:
                    self.row.append(self.cell)
                else:
                    self.table.valid = False
                self.cell = None
            elif tag == "tr":
                if self.row is not None and self.cell is None:
                    self.table.rows.append(self.row)
                else:
                    self.table.valid = False
                self.row = None
            elif tag == "table":
                self.table.valid &= self.row is None and self.cell is None and not self.caption
                self.tables.append(self.table)
                self.table, self.row, self.cell = None, None, None
                self.caption = False
        if tag == "table" and self.depth:
            self.depth -= 1

    def handle_data(self, data: str) -> None:
        if self.depth == 1 and self.table is not None:
            if self.caption:
                self.table.caption.append(data)
            elif self.cell is not None:
                self.cell.pieces.append(data)


def parse_matrix(html: str) -> list[Release]:
    verified: dict[str, set[str]] = {}
    for table in _Document(html).tables:
        if not _TABLE_TITLE.fullmatch(" ".join("".join(table.caption).split())):
            continue
        if not table.valid or len(table.rows) < 3:
            raise ValueError("Incomplete Cisco ASA compatibility table")
        header, columns, *data_rows = table.rows
        expected = [
            ("th", "ASA", "2", "1"), ("th", "ASDM", "2", "1"),
            ("th", "ASA Model", "1", str(len(columns))),
        ]
        if (
            [(c.tag, c.text, c.rowspan, c.colspan) for c in header] != expected
            or not columns
            or any((c.tag, c.rowspan, c.colspan) != ("th", "1", "1") for c in columns)
        ):
            raise ValueError("Unknown Cisco ASA table layout")
        models = [_models(cell.text) for cell in columns]
        if len(set.union(*models)) != sum(map(len, models)):
            raise ValueError("Ambiguous Cisco ASA model columns")
        for row in data_rows:
            if len(row) != len(models) + 2 or any(
                (c.tag, c.rowspan, c.colspan) != ("td", "1", "1") for c in row
            ):
                raise ValueError("Unaligned Cisco ASA release row")
            tag, manager, *values = (cell.text for cell in row)
            if not _ASDM.fullmatch(manager) or not set(values) <= {"YES", "NO", "—", "–", "-", ""}:
                raise ValueError("Unknown Cisco ASA compatibility evidence")
            version = _version(tag)
            if version in verified:
                raise ValueError("Duplicate Cisco ASA release evidence")
            verified[version] = set.union(set(), *(group for group, value in zip(models, values, strict=True)
                                                    if value == "YES"))
    rows = [
        Release(version=version, build="", models=sorted(models), source=SOURCE, kind="standard")
        for version, models in sorted(
            verified.items(), key=lambda item: tuple(map(int, item[0].split("."))), reverse=True,
        )
        if models
    ]
    if not rows:
        raise ValueError("No explicitly compatible Cisco ASA releases")
    return rows


def discover(client: httpx.Client) -> list[Release]:
    """Fetch one fixed HTTPS vendor HTML page, with no redirects or images."""
    with client.stream(
        "GET", SOURCE, headers={"Accept-Encoding": "identity"}, follow_redirects=False,
    ) as response:
        if (
            response.status_code != 200
            or response.headers.get("content-encoding", "identity") != "identity"
            or not response.headers.get("content-type", "").startswith("text/html")
        ):
            raise ValueError("Unexpected Cisco ASA compatibility response")
        raw = bytearray()
        for chunk in response.iter_bytes():
            if len(raw) + len(chunk) > MAX_BYTES:
                raise ValueError("Oversized Cisco ASA compatibility matrix")
            raw.extend(chunk)
    return parse_matrix(raw.decode("utf-8"))
