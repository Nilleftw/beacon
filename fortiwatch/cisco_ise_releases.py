"""Cisco ISE release history; publication is not model-specific compatibility."""

import re
from datetime import date

import httpx

from fortiwatch.cisco_asa_releases import MAX_BYTES, _Document
from fortiwatch.fortios_releases import Release

ROOT = "https://www.cisco.com/c/en/us/td/docs/security/ise/"
SOURCES = {
    "3.1": ROOT + "3-1/release_notes/b_ise_31_RN.html",
    "3.2": ROOT + "3-2/release_notes/b_ise_32_RN.html",
    "3.3": ROOT + "3-3/release_notes/b_ise_33_RN.html",
    "3.4": ROOT + "3-4/release_notes/cisco-identity-services-engine-release-notes-34.html",
    "3.5": ROOT + "3-5/release_notes/cisco-ise-release-notes-35.html",
}


def parse_history(html: str, branch: str) -> list[Release]:
    if branch not in SOURCES:
        raise ValueError("Unreviewed ISE branch")
    histories = [table for table in _Document(html).tables if table.rows
                 and [cell.text for cell in table.rows[0]] == ["Date", "Description"]]
    if len(histories) != 1 or not histories[0].valid:
        raise ValueError("Unrecognized ISE release history")
    result: dict[str, Release] = {}
    for row in histories[0].rows[1:]:
        if len(row) != 2 or any((cell.tag, cell.rowspan, cell.colspan) != ("td", "1", "1") for cell in row):
            raise ValueError("Unaligned ISE history row")
        published, description = (cell.text for cell in row)
        match = re.fullmatch(r"General availability of Cisco ISE release " + re.escape(branch)
                             + r"(?: cumulative patch ([1-9][0-9]?))?\.", description)
        if not match:
            continue  # Non-GA notes do not establish release publication.
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", published):
            raise ValueError("Unrecognized release date")
        date.fromisoformat(published)
        version = branch + (f" patch {match[1]}" if match[1] else "")
        if version in result:
            raise ValueError("Duplicate ISE patch release")
        result[version] = dict(version=version, build="", models=[], kind="family",
                               source=SOURCES[branch], published_at=published)
    if branch not in result or len(result) < 2:
        raise ValueError("Incomplete ISE release history")
    return list(result.values())


def discover(client: httpx.Client) -> list[Release]:
    rows: list[Release] = []
    for branch, source in SOURCES.items():
        try:
            with client.stream("GET", source, headers={"Accept-Encoding": "identity"},
                               follow_redirects=False) as response:
                if (response.status_code != 200 or
                    response.headers.get("content-encoding", "identity") != "identity" or
                    not response.headers.get("content-type", "").startswith("text/html")):
                    raise ValueError("Unexpected ISE document response")
                raw = bytearray()
                for chunk in response.iter_bytes():
                    if len(raw) + len(chunk) > MAX_BYTES:
                        raise ValueError("Oversized ISE release notes")
                    raw.extend(chunk)
            rows.extend(parse_history(raw.decode(), branch))
        except (ValueError, httpx.HTTPError):
            continue
    if not rows:
        raise ValueError("No verified ISE release history")
    return rows
