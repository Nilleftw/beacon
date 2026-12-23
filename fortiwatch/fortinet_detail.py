"""Narrow plain-text extraction from observed official Fortinet PSIRT HTML."""

from __future__ import annotations

import re
from html.parser import HTMLParser

from fortiwatch.fortinet import MAX_BYTES, advisory_url

SUMMARY = re.compile(
    r'<div lang="en" class="detail-item">\s*<h2(?:\s+[^>]*)?>\s*Summary\s*</h2>\s*<p>(.*?)</p>',
    re.DOTALL,
)
META_TABLE = re.compile(
    r'<table lang="en" class="table table-responsive table-borderless meta">(.*?)</table>',
    re.DOTALL,
)
META_ROW = re.compile(r"<tr>\s*<td>\s*([^<>]*?)\s*</td>\s*<td>\s*([^<>]*?)\s*</td>\s*</tr>", re.DOTALL)
OBSERVED_COMPONENTS = frozenset({"API", "CLI", "GUI", "OTHERS", "SSL-VPN"})


class _PlainText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.ignored = 0

    def handle_starttag(self, tag: str, _attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style"}:
            self.ignored += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"} and self.ignored:
            self.ignored -= 1

    def handle_data(self, data: str) -> None:
        if not self.ignored:
            self.parts.append(data)


def parse_summary(raw: bytes, source_url: str) -> str:
    """Return the first English Summary paragraph, never arbitrary page HTML."""
    advisory_id = advisory_url(source_url)
    if len(raw) > MAX_BYTES or b"\x00" in raw:
        raise ValueError("invalid PSIRT page size or content")
    text = raw.decode("utf-8-sig")
    if not re.search(rf"<td>\s*{re.escape(advisory_id)}\s*</td>", text):
        raise ValueError("PSIRT page advisory identity mismatch")
    matches = SUMMARY.findall(text)
    if len(matches) != 1:
        raise ValueError("PSIRT page English Summary paragraph unavailable")
    parser = _PlainText()
    parser.feed(matches[0])
    summary = " ".join(" ".join(parser.parts).split())
    if not 20 <= len(summary) <= 4_000:
        raise ValueError("PSIRT page Summary length invalid")
    return summary


def parse_component(raw: bytes, source_url: str) -> str | None:
    """Read only an unambiguous Component value from the observed English PSIRT sidebar."""
    advisory_id = advisory_url(source_url)
    if len(raw) > MAX_BYTES or b"\x00" in raw:
        return None
    try:
        html = raw.decode("utf-8-sig")
    except UnicodeError:
        return None
    tables = META_TABLE.findall(html)
    if len(tables) != 1:
        return None
    rows = META_ROW.findall(tables[0])
    if len(re.findall(r">\s*Component\s*<", tables[0])) != 1:
        return None
    identities = [value.strip() for label, value in rows if label.strip() == "IR Number"]
    components = [value.strip() for label, value in rows if label.strip() == "Component"]
    if identities != [advisory_id] or len(components) != 1:
        return None
    return components[0] if components[0] in OBSERVED_COMPONENTS else None


def parse_vendor_ratings(raw: bytes, source_url: str) -> tuple[str | None, float | None]:
    """Read the explicit English sidebar fields, never temporal scores or page prose."""
    advisory_id = advisory_url(source_url)
    if not raw or len(raw) > MAX_BYTES or b"\x00" in raw:
        return None, None
    try:
        tables = META_TABLE.findall(raw.decode("utf-8-sig"))
    except UnicodeError:
        return None, None
    if len(tables) != 1:
        return None, None
    table = tables[0]

    def field(name: str) -> str | None:
        if len(re.findall(rf">\s*{re.escape(name)}\s*<", table)) != 1:
            return None
        values = re.findall(
            rf"<tr>\s*<td>\s*{re.escape(name)}\s*</td>\s*<td>((?:(?!</?td\b).)*)</td>\s*</tr>",
            table, re.DOTALL,
        )
        if len(values) != 1:
            return None
        parser = _PlainText()
        parser.feed(values[0])
        return " ".join(" ".join(parser.parts).split())

    if field("IR Number") != advisory_id:
        return None, None
    severity = (field("Severity") or "").upper()
    base = field("CVSSv3 Score") or ""
    return (severity if severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"} else None,
            float(base) if re.fullmatch(r"(?:[0-9](?:\.[0-9])?|10(?:\.0)?)", base) else None)
