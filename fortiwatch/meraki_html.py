"""Strict offline extraction of one observed Cisco Meraki fixed-release table.

This extracts evidence only. It does not evaluate assets or import findings.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.request
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path

from fortiwatch.source_sync import NoRedirect, _write_once

MAX_HTML_BYTES = 500_000
ADVISORY_ID = "cisco-sa-meraki-mx-vpn-dos-sM5GCfm7"
SOURCE_URL = f"https://www.cisco.com/c/en/us/support/docs/csa/{ADVISORY_ID}.html"
HEADERS = ("Cisco Meraki MX Firmware Release", "First Fixed Release")
EXPECTED_ROWS = (
    ("Earlier than 16.2", "Not affected."),
    ("16.2", "Migrate to a fixed release."),
    ("17", "Migrate to a fixed release."),
    ("18.1xx", "18.107.13"),
    ("18.2xx", "18.211.6"),
    ("19.1", "19.1.8"),
)
MODEL_EXCEPTION = (
    "Cisco Meraki MX64 and MX65 are affected only when they are running "
    "Cisco Meraki MX firmware releases 17.6 and later."
)
EOL_EXCEPTION = (
    "Cisco Meraki MX400 and MX600 support only firmware releases 16.16.9 and earlier. "
    "These models have entered the end-of-life process and will not receive a fix "
    "for this vulnerability."
)
CONFIGURATION_PREREQUISITE = (
    "This vulnerability affects the following Cisco Meraki products if they are running "
    "a vulnerable release of Cisco Meraki MX firmware and have Cisco AnyConnect VPN "
    "with client certificate authentication enabled:"
)


class _Tables(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.depth = 0
        self.tables: list[list[tuple[str, ...]]] = []
        self.rows: list[tuple[str, ...]] = []
        self.cells: list[str] | None = None
        self.cell: list[str] | None = None
        self.visible: list[str] = []
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style"}:
            self.hidden += 1
        if tag == "table":
            self.depth += 1
            if self.depth == 1:
                self.rows = []
        elif tag == "tr" and self.depth == 1:
            self.cells = []
        elif tag in {"th", "td"} and self.depth == 1 and self.cells is not None:
            self.cell = []

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"} and self.hidden:
            self.hidden -= 1
        if tag in {"th", "td"} and self.cell is not None and self.cells is not None:
            self.cells.append(" ".join(" ".join(self.cell).split()))
            self.cell = None
        elif tag == "tr" and self.depth == 1 and self.cells is not None:
            self.rows.append(tuple(self.cells))
            self.cells = None
        elif tag == "table" and self.depth:
            if self.depth == 1:
                self.tables.append(self.rows)
            self.depth -= 1

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            if self.cell is not None:
                self.cell.append(data)
            self.visible.append(data)


def extract_meraki_table(raw: bytes, source_url: str) -> dict[str, object]:
    if source_url != SOURCE_URL or not raw or len(raw) > MAX_HTML_BYTES:
        raise ValueError("unexpected Meraki source or size")
    try:
        parser = _Tables()
        parser.feed(raw.decode("utf-8"))
        parser.close()
    except (UnicodeError, ValueError) as exc:
        raise ValueError("invalid Meraki HTML") from exc
    visible = " ".join(" ".join(parser.visible).split())
    tables = [table for table in parser.tables if table and table[0] == HEADERS]
    if (ADVISORY_ID not in visible or len(tables) != 1
        or tuple(tables[0][1:]) != EXPECTED_ROWS
        or MODEL_EXCEPTION not in visible
        or EOL_EXCEPTION not in visible
        or CONFIGURATION_PREREQUISITE not in visible):
        raise ValueError("Meraki advisory structure or qualifiers changed")
    evidence = {"rows": EXPECTED_ROWS, "model_exceptions_present": True,
                "configuration_prerequisite_present": True}
    return {"advisory_id": ADVISORY_ID, "source_url": SOURCE_URL,
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
            "evidence_sha256": hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest(),
            "fixed_release_rows": [list(row) for row in EXPECTED_ROWS],
            "model_exceptions_present": True,
            "configuration_prerequisite_present": True,
            "coverage": "EVIDENCE_ONLY"}


def fetch_meraki_html() -> bytes:
    """Fetch only the fixed official source with bounded reads and no redirects."""
    opener = urllib.request.build_opener(NoRedirect)
    deadline = time.monotonic() + 15
    with opener.open(urllib.request.Request(SOURCE_URL), timeout=5) as response:
        if (response.status != 200 or response.geturl() != SOURCE_URL
            or response.headers.get_content_type() != "text/html"):
            raise ValueError("unexpected Meraki HTML response")
        body = bytearray()
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("Meraki HTML read deadline exceeded")
            chunk = response.read(min(65536, MAX_HTML_BYTES + 1 - len(body)))
            body.extend(chunk)
            if len(body) > MAX_HTML_BYTES:
                raise ValueError("Meraki HTML exceeds byte limit")
            if not chunk:
                return bytes(body)


def sync_meraki_html(root: Path, fetch: Callable[[], bytes] = fetch_meraki_html) -> dict[str, object]:
    raw = fetch()
    digest = hashlib.sha256(raw).hexdigest()
    archive = root / "meraki-html" / ADVISORY_ID / f"{digest}.html"
    try:
        evidence = extract_meraki_table(raw, SOURCE_URL)
    except ValueError:
        if raw and len(raw) <= MAX_HTML_BYTES:
            _write_once(root / "meraki-html" / "rejected" / f"{digest}.html", raw)
        raise
    created = _write_once(archive, raw)
    return {**evidence, "archive_path": str(archive), "new_capture": created}
