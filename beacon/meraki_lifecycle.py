"""Public Meraki hardware support dates, independent of firmware applicability."""
from __future__ import annotations

import fcntl
import json
import os
import re
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, date, datetime
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from typing import TypedDict
from urllib.request import Request, build_opener

from beacon.cisco_asa_releases import _Document

SOURCE = ("https://documentation.meraki.com/Platform_Management/Product_Information/"
          "End-of-Life_Notices/Meraki_End-of-Life_%28EOL%29_Products_and_Dates")
FAMILIES = {
    "Switches (MS)": "meraki_ms",
    "Wireless: Access Points (MR)": "meraki_mr",
    "Routers: MX": "meraki_mx",
    "Routers: Teleworker Gateways (Z-Series)": "meraki_z",
}
PRODUCTS = frozenset(FAMILIES.values())
HEADER = ["Product", "Announcement", "End-of-Sale Date", "End-of-Support Date"]
MAX_BYTES = 500_000
MAX_CACHE = 100_000

# Exact product identities only. No series/variant wildcard and no
# region-independent alias for a region-specific hardware SKU.
PATTERNS = {
    "meraki_ms": r"MS\d{2,3}(?:-\d{1,2}[A-Z0-9]*)?[A-Z0-9]*(?:-HW)?",
    "meraki_mr": r"MR\d{2}[A-Z]*(?:-HW|-CAR|-PRO)?",
    "meraki_mx": r"MX\d{2,3}[A-Z]*(?:-HW(?:-NA|-WW)?|-NA|-WW)?",
    "meraki_z": r"Z\d[A-Z]*(?:-HW(?:-NA|-WW)?)?",
}


class Dates(TypedDict):
    announcement: str
    sale: str
    support: str


Rows = dict[str, dict[str, Dates]]


class _LifecycleDocument(_Document):
    """Retain the actual section heading of each closed table."""
    def __init__(self, html: str):
        self.heading: str | None = None
        self.heading_parts: list[str] = []
        self.family: str | None = None
        self.sections: list[str | None] = []
        self.seen: set[str] = set()
        super().__init__(html)
        if self.table is not None or self.heading is not None:
            raise ValueError("Truncated Meraki document")

    def handle_starttag(self, tag: str, values: list[tuple[str, str | None]]) -> None:
        if tag in {"h2", "h3"} and self.depth == 0:
            self.heading, self.heading_parts = tag, []
            self.family = None
        super().handle_starttag(tag, values)

    def handle_data(self, data: str) -> None:
        if self.heading is not None:
            self.heading_parts.append(data)
        super().handle_data(data)

    def handle_endtag(self, tag: str) -> None:
        if self.heading == tag:
            self.heading = None
            self.family = FAMILIES.get(" ".join("".join(self.heading_parts).split()))
            if self.family:
                if self.family in self.seen:
                    raise ValueError("Duplicate Meraki product section")
                self.seen.add(self.family)
        if tag == "table" and self.depth == 1:
            self.sections.append(self.family)
        super().handle_endtag(tag)


def _date(value: str) -> str:
    # The source contains both "Oct, 29, 2026" and "Aug 8 2030".
    value = value.replace(",", "")
    for fmt in ("%b %d %Y", "%B %d %Y"):
        try:
            return datetime.strptime(value, fmt).date().isoformat()
        except ValueError:
            pass
    raise ValueError("Unexpected Meraki support date")


def _models(family: str, label: str) -> list[str]:
    # The MR table explicitly lists five individual access-point models
    # followed by "and Accessories". Do not create accessory identities.
    if family == "meraki_mr":
        label = label.removesuffix(" and Accessories")
    # Explicit regional *grouping*, not a guessed region-specific variant.
    if family == "meraki_z" and label == "Z1-HW (US, UK, EU, AU)":
        label = "Z1-HW"
    parts = [piece.strip() for piece in label.split(",")]
    if not parts or not all(re.fullmatch(PATTERNS[family], p) for p in parts):
        return []  # Series, licenses, modules, other ambiguous identities.
    # An unqualified -HW is the vendor orderable hardware identity of the
    # exact named device model. Do not remove any regional or other suffix.
    names = [name for p in parts for name in (p, p.removesuffix("-HW"))]
    return list(dict.fromkeys(names))


def parse_lifecycle(raw: bytes) -> Rows:
    if not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("Unexpected Meraki document size")
    document = _LifecycleDocument(raw.decode("utf-8"))
    if document.seen != PRODUCTS or len(document.sections) != len(document.tables):
        raise ValueError("Incomplete Meraki product sections")
    result: Rows = {family: {} for family in PRODUCTS}
    tables = dict.fromkeys(PRODUCTS, 0)
    for family, table in zip(document.sections, document.tables, strict=True):
        if family is None:
            continue
        if not table.valid or not table.rows or [c.text for c in table.rows[0]] != HEADER:
            raise ValueError("Unexpected Meraki lifecycle table")
        tables[family] += 1
        for row in table.rows[1:]:
            if len(row) != 4 or any((c.tag, c.rowspan, c.colspan) != ("td", "1", "1") for c in row):
                raise ValueError("Unaligned Meraki lifecycle row")
            label, announced, sold, supported = [cell.text for cell in row]
            models = _models(family, label)
            if not models:
                continue
            dates = Dates(announcement=_date(announced), sale=_date(sold), support=_date(supported))
            if not dates["announcement"] <= dates["sale"] <= dates["support"]:
                raise ValueError("Inconsistent Meraki lifecycle dates")
            for model in models:
                old = result[family].get(model)
                if old is not None and old != dates:
                    raise ValueError("Conflicting Meraki lifecycle identity")
                result[family][model] = dates
    if any(tables[family] != 2 or not result[family] for family in PRODUCTS):
        raise ValueError("Incomplete Meraki lifecycle evidence")
    return result


def cache_path() -> Path:
    from beacon.cisco_lifecycle import _cache
    return _cache().with_name("meraki-hardware-lifecycle.json")


def _read(path: Path) -> tuple[Rows, dict[str, dict[str, str]]]:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_CACHE + 1)
        if len(raw) > MAX_CACHE:
            return {}, {}
        snapshot = json.loads(raw)
        if snapshot.get("source") != SOURCE:
            return {}, {}
        rows = snapshot["rows"]
        evidence = snapshot["evidence"]
        if set(evidence) != set(rows):
            return {}, {}
        for source in evidence.values():
            if set(source) != {"sha256", "checked_at"} or not re.fullmatch(r"[a-f0-9]{64}", source["sha256"]):
                return {}, {}
            if datetime.fromisoformat(source["checked_at"]).tzinfo is None:
                return {}, {}
        if not isinstance(rows, dict) or not set(rows) <= PRODUCTS:
            return {}, {}
        result: Rows = {}
        for family, family_rows in rows.items():
            if not isinstance(family_rows, dict):
                return {}, {}
            result[family] = {}
            for model, record in family_rows.items():
                if (not re.fullmatch(PATTERNS[family], model)
                        or set(record) != {"announcement", "sale", "support"}):
                    return {}, {}
                dates = [record[k] for k in ("announcement", "sale", "support")]
                if any(date.fromisoformat(d).isoformat() != d for d in dates) or dates != sorted(dates):
                    return {}, {}
                result[family][model] = Dates(announcement=dates[0], sale=dates[1], support=dates[2])
        return result, evidence
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return {}, {}


@lru_cache(maxsize=4)
def _load_lookup(path: Path, mtime: int, inode: int, size: int) -> Rows:
    return _read(path)[0]


def lookup(product: str, model: str, *, path: Path | None = None) -> Dates | None:
    if product not in PRODUCTS:
        return None
    path = path or cache_path()
    try:
        stat = path.stat()
    except OSError:
        return None
    if stat.st_size > MAX_CACHE:
        return None
    # Atomic replacement changes inode or mtime; avoid parsing the snapshot
    # for every device in a page. Case only; no region inference at lookup.
    rows = _load_lookup(path, stat.st_mtime_ns, stat.st_ino, stat.st_size)
    value = rows.get(product, {}).get(model.strip().upper())
    return value.copy() if value is not None else None


def download() -> bytes:
    from beacon.cisco_lifecycle import _NoRedirect
    request = Request(SOURCE, headers={"Accept": "text/html", "Accept-Encoding": "identity"})
    with build_opener(_NoRedirect()).open(request, timeout=12) as response:
        if (response.status != 200 or
            not response.headers.get("Content-Type", "").lower().startswith("text/html") or
            response.headers.get("Content-Encoding", "identity") != "identity"):
            raise ValueError("Unexpected Meraki documentation response")
        raw = bytes(response.read(MAX_BYTES + 1))
    if len(raw) > MAX_BYTES:
        raise ValueError("Oversized Meraki documentation response")
    return raw


def refresh(selected: frozenset[str], *, still_selected: Callable[[], bool],
            path: Path | None = None, fetch: Callable[[], bytes] = download) -> None:
    if not selected or not selected <= PRODUCTS or not still_selected():
        return
    path = path or cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _refresh_locked(selected, still_selected=still_selected, path=path, fetch=fetch)


def _refresh_locked(selected: frozenset[str], *, still_selected: Callable[[], bool],
                    path: Path, fetch: Callable[[], bytes]) -> None:
    if not still_selected():
        return
    previous, evidence = _read(path)
    # A newly selected family needs an immediate refresh even if the existing
    # shared snapshot is fresh. Previously verified excluded rows are retained.
    now = datetime.now(UTC)
    if selected <= previous.keys() and all(
        0 <= (now - datetime.fromisoformat(evidence[family]["checked_at"])).total_seconds() < 86400
        for family in selected
    ):
        return
    attempt = path.with_suffix(".attempt")
    if attempt.exists() and time.time() - attempt.stat().st_mtime < 1800:
        return
    if not still_selected():
        return
    attempt.touch()
    raw = fetch()
    candidate = parse_lifecycle(raw)
    if not still_selected():
        attempt.unlink(missing_ok=True)
        return
    for family in selected:
        # Never erase formerly verified identities on a partial source.
        if not previous.get(family, {}).keys() <= candidate[family].keys():
            raise ValueError("Meraki lifecycle identities disappeared")
    rows = {**previous, **{family: candidate[family] for family in selected}}
    checked = {"sha256": sha256(raw).hexdigest(), "checked_at": now.isoformat()}
    payload = {"source": SOURCE, "evidence": {**evidence, **dict.fromkeys(selected, checked)},
               "rows": rows}
    name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as out:
            name = out.name
            json.dump(payload, out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
        if still_selected():
            os.replace(name, path)
        attempt.unlink(missing_ok=True)
    finally:
        if name is not None:
            Path(name).unlink(missing_ok=True)
