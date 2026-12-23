"""Bounded CISA KEV snapshot ingestion and exact-CVE enrichment."""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.request
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from fortiwatch.source_sync import NoRedirect, _write_once

KEV_URL = ("https://raw.githubusercontent.com/cisagov/kev-data/develop/"
           "known_exploited_vulnerabilities.json")
MAX_KEV_BYTES = 5_000_000
MAX_KEV_ENTRIES = 10_000
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")


def parse_kev(raw: bytes) -> dict[str, object]:
    """Validate a complete catalog; fail instead of silently dropping entries."""
    if not raw or len(raw) > MAX_KEV_BYTES:
        raise ValueError("invalid KEV size")
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object,
                             parse_constant=lambda _value: _reject_constant())
    except (UnicodeError, ValueError) as exc:
        raise ValueError("invalid KEV JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError("invalid KEV document")
    version = payload.get("catalogVersion")
    released = payload.get("dateReleased")
    count = payload.get("count")
    rows = payload.get("vulnerabilities")
    if (not isinstance(version, str) or not version or len(version) > 80
        or not isinstance(released, str) or not isinstance(count, int)
        or isinstance(count, bool) or not isinstance(rows, list)
        or count != len(rows) or not 1 <= count <= MAX_KEV_ENTRIES):
        raise ValueError("invalid KEV catalog metadata")
    if not released.endswith("Z"):
        raise ValueError("invalid KEV release time")
    try:
        release_time = datetime.fromisoformat(released.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("invalid KEV release time") from exc
    if release_time.tzinfo is None or release_time.utcoffset() is None:
        raise ValueError("KEV release time lacks timezone")
    entries: dict[str, dict[str, str]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("invalid KEV entry")
        cve = row.get("cveID")
        added = row.get("dateAdded")
        due = row.get("dueDate")
        required = ("vendorProject", "product", "vulnerabilityName",
                    "shortDescription", "requiredAction")
        if (not isinstance(cve, str) or not CVE_PATTERN.fullmatch(cve)
            or cve in entries or not isinstance(added, str) or not isinstance(due, str)
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", added)
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", due)
            or any(not isinstance(row.get(key), str) or not row[key]
                   or len(row[key]) > 10_000 for key in required)):
            raise ValueError("invalid or duplicate KEV entry")
        try:
            date.fromisoformat(added)
            date.fromisoformat(due)
        except ValueError as exc:
            raise ValueError("invalid KEV entry date") from exc
        ransomware = row.get("knownRansomwareCampaignUse")
        if ransomware is not None and ransomware not in {"Known", "Unknown"}:
            raise ValueError("invalid KEV ransomware value")
        entries[cve] = {"cve": cve, "date_added": added, "vendor": row["vendorProject"],
                        "product": row["product"], "ransomware_use": ransomware or "Unknown"}
    return {"catalog_version": version, "released_at": release_time.astimezone(UTC).isoformat(),
            "count": count, "sha256": hashlib.sha256(raw).hexdigest(), "entries": entries}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate KEV JSON key")
        result[key] = value
    return result


def _reject_constant() -> None:
    raise ValueError("invalid KEV JSON constant")


def match_kev(cves: list[str], catalog: dict[str, object]) -> list[dict[str, str]]:
    """Return only confirmed CVE joins; absence is not an exploitation verdict."""
    entries = catalog["entries"]
    if not isinstance(entries, dict):
        raise ValueError("invalid normalized KEV catalog")
    return [entries[cve] for cve in dict.fromkeys(cves) if cve in entries]


def fetch_kev(url: str = KEV_URL) -> bytes:
    if url != KEV_URL:
        raise ValueError("unexpected KEV URL")
    opener = urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": "Beacon-KEV-source-sync"})
    deadline = time.monotonic() + 15
    with opener.open(request, timeout=5) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected KEV response or redirect")
        if response.headers.get_content_type() not in {"application/json", "text/plain"}:
            raise ValueError("unexpected KEV content type")
        body = bytearray()
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("KEV read deadline exceeded")
            chunk = response.read(min(65536, MAX_KEV_BYTES + 1 - len(body)))
            body.extend(chunk)
            if len(body) > MAX_KEV_BYTES:
                raise ValueError("KEV response exceeds byte limit")
            if not chunk:
                return bytes(body)


def sync_kev(root: Path, fetch: Callable[[str], bytes] = fetch_kev) -> dict[str, object]:
    """Publish immutable source bytes only after full validation."""
    raw = fetch(KEV_URL)
    try:
        catalog = parse_kev(raw)
    except ValueError:
        if raw and len(raw) <= MAX_KEV_BYTES:
            rejected = root / "kev" / "rejected" / f"{hashlib.sha256(raw).hexdigest()}.json"
            _write_once(rejected, raw)
        raise
    digest = catalog["sha256"]
    location = root / "kev" / f"{digest}.json"
    created = _write_once(location, raw)
    sidecar = location.with_suffix(".meta.json")
    if not sidecar.exists():
        metadata: dict[str, Any] = {"source_url": KEV_URL, "sha256": digest,
                                    "fetched_at": datetime.now(UTC).isoformat(),
                                    "catalog_version": catalog["catalog_version"],
                                    "released_at": catalog["released_at"], "count": catalog["count"]}
        _write_once(sidecar, (json.dumps(metadata, sort_keys=True) + "\n").encode())
    return {"sha256": digest, "path": str(location), "new_snapshot": created,
            "catalog_version": catalog["catalog_version"], "released_at": catalog["released_at"],
            "count": catalog["count"], "source_url": KEV_URL}
