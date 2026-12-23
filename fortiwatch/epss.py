"""Bounded FIRST EPSS lookup snapshots for small public CVE batches."""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.request
from collections.abc import Callable
from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from fortiwatch.kev import CVE_PATTERN
from fortiwatch.source_sync import NoRedirect, _write_once

EPSS_BASE_URL = "https://api.first.org/data/v1/epss?cve="
MAX_EPSS_BYTES = 200_000
MAX_EPSS_CVES = 25
DECIMAL_PATTERN = re.compile(r"(?:0|1)\.[0-9]{1,9}\Z")


def epss_url(cves: list[str]) -> str:
    unique = sorted(set(cves))
    if (not unique or len(unique) != len(cves) or len(unique) > MAX_EPSS_CVES
        or any(not CVE_PATTERN.fullmatch(cve) for cve in unique)):
        raise ValueError("invalid EPSS CVE batch")
    parameter = ",".join(unique)
    if len(parameter) > 2000:
        raise ValueError("EPSS CVE batch exceeds API limit")
    return EPSS_BASE_URL + parameter


def requested_cves(source_url: str) -> list[str]:
    if not source_url.startswith(EPSS_BASE_URL):
        raise ValueError("unexpected EPSS source URL")
    cves = source_url[len(EPSS_BASE_URL):].split(",")
    if epss_url(cves) != source_url:
        raise ValueError("noncanonical EPSS source URL")
    return cves


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate EPSS JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("invalid EPSS JSON constant")


def parse_epss(raw: bytes, source_url: str) -> dict[str, object]:
    requested = set(requested_cves(source_url))
    if not raw or len(raw) > MAX_EPSS_BYTES:
        raise ValueError("invalid EPSS response size")
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object,
                             parse_constant=_reject_constant)
    except (UnicodeError, ValueError) as exc:
        raise ValueError("invalid EPSS JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError("invalid EPSS response")
    rows = payload.get("data")
    total = payload.get("total")
    offset = payload.get("offset")
    if (payload.get("status") != "OK" or payload.get("status-code") != 200
        or not isinstance(rows, list) or not isinstance(total, int) or isinstance(total, bool)
        or not isinstance(offset, int) or offset != 0 or total != len(rows)
        or len(rows) > len(requested)):
        raise ValueError("incomplete EPSS response")
    scores: dict[str, dict[str, str]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("invalid EPSS row")
        cve = row.get("cve")
        score = row.get("epss")
        percentile = row.get("percentile")
        day = row.get("date")
        if (not isinstance(cve, str) or cve not in requested or cve in scores
            or not isinstance(score, str) or not isinstance(percentile, str)
            or not isinstance(day, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", day)):
            raise ValueError("invalid EPSS row identity")
        try:
            date.fromisoformat(day)
            for value in (score, percentile):
                if not DECIMAL_PATTERN.fullmatch(value) or not Decimal(0) <= Decimal(value) <= Decimal(1):
                    raise ValueError("invalid EPSS decimal")
        except (ValueError, InvalidOperation) as exc:
            raise ValueError("invalid EPSS score or date") from exc
        scores[cve] = {"cve": cve, "epss": score, "percentile": percentile,
                       "score_date": day}
    return {"sha256": hashlib.sha256(raw).hexdigest(), "source_url": source_url,
            "requested_cves": sorted(requested), "scores": scores, "returned": len(scores)}


def fetch_epss(source_url: str) -> bytes:
    requested_cves(source_url)
    opener = urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request(source_url, headers={"User-Agent": "Beacon-EPSS-lookup"})
    deadline = time.monotonic() + 15
    with opener.open(request, timeout=5) as response:
        if response.status != 200 or response.geturl() != source_url:
            raise ValueError("unexpected EPSS response or redirect")
        if response.headers.get_content_type() != "application/json":
            raise ValueError("unexpected EPSS content type")
        body = bytearray()
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("EPSS read deadline exceeded")
            chunk = response.read(min(65536, MAX_EPSS_BYTES + 1 - len(body)))
            body.extend(chunk)
            if len(body) > MAX_EPSS_BYTES:
                raise ValueError("EPSS response exceeds byte limit")
            if not chunk:
                return bytes(body)


def sync_epss(root: Path, cves: list[str],
              fetch: Callable[[str], bytes] = fetch_epss) -> dict[str, object]:
    url = epss_url(cves)
    raw = fetch(url)
    try:
        normalized = parse_epss(raw, url)
    except ValueError:
        if raw and len(raw) <= MAX_EPSS_BYTES:
            rejected = root / "epss" / "rejected" / f"{hashlib.sha256(raw).hexdigest()}.json"
            _write_once(rejected, raw)
        raise
    digest = normalized["sha256"]
    location = root / "epss" / f"{digest}.json"
    created = _write_once(location, raw)
    sidecar = location.with_suffix(".meta.json")
    if not sidecar.exists():
        metadata = {"sha256": digest, "source_url": url,
                    "fetched_at": datetime.now(UTC).isoformat(),
                    "requested_cves": normalized["requested_cves"],
                    "returned": normalized["returned"]}
        _write_once(sidecar, (json.dumps(metadata, sort_keys=True) + "\n").encode())
    return {"sha256": digest, "path": str(location), "new_snapshot": created,
            "source_url": url, "requested": len(cves), "returned": normalized["returned"]}
