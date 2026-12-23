"""Opt-in, bounded current Fortinet RSS to immutable local raw archive.

Development transport only. No tenant data, database, scheduler or asset matching.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import tempfile
import time
import urllib.request
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from http.client import HTTPException, IncompleteRead
from pathlib import Path
from typing import Any, cast
from urllib.error import HTTPError, URLError
from xml.etree.ElementTree import ParseError

from fortiwatch.csaf import csaf_advisory_id, discover_csaf, normalize_csaf
from fortiwatch.cvrf import cvrf_advisory_id
from fortiwatch.fortinet import MAX_BYTES, advisory_url
from fortiwatch.fortinet_catalog import catalog_page_number

RSS_URL = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
MAX_CURRENT_ITEMS = 50
Fetcher = Callable[[str, str], bytes]


def _fetch_with_retry(fetch: Fetcher, url: str, kind: str) -> bytes:
    """Retry one transient connection or read failure."""
    try:
        return fetch(url, kind)
    except HTTPError:
        raise
    except OSError as exc:
        reason = exc.reason if isinstance(exc, URLError) else exc
        is_temporary_dns_failure = isinstance(reason, socket.gaierror) and reason.errno == socket.EAI_AGAIN
        if not isinstance(reason, (TimeoutError, ConnectionError)) and not is_temporary_dns_failure:
            raise
        return fetch(url, kind)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, request: urllib.request.Request, fp: Any, code: int, msg: str,
        headers: Any, newurl: str,
    ) -> None:
        return None


def fetch_official(url: str, kind: str) -> bytes:
    """Fetch one validated URL with TLS, no redirects and bounded response size/time."""
    if kind == "rss":
        if url != RSS_URL:
            raise ValueError("unexpected RSS URL")
        content_types = {"text/xml", "application/rss+xml", "application/xml"}
    elif kind == "csaf":
        csaf_advisory_id(url)
        content_types = {"application/json"}
    elif kind == "cvrf":
        cvrf_advisory_id(url)
        content_types = {"text/xml", "application/xml"}
    elif kind == "detail":
        if not url.startswith("https://fortiguard.fortinet.com/psirt/"):
            raise ValueError("unexpected PSIRT detail host")
        advisory_url(url)
        content_types = {"text/html"}
    elif kind == "catalog":
        catalog_page_number(url)
        content_types = {"text/html"}
    else:
        raise ValueError("unexpected source kind")
    opener = urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": "Beacon-P1-source-sync"})
    deadline = time.monotonic() + 15
    try:
        with opener.open(request, timeout=5) as response:
            if response.status != 200 or response.geturl() != url:
                raise ValueError("unexpected HTTP response or redirect")
            if response.headers.get_content_type() not in content_types:
                raise ValueError("unexpected content type")
            expected_length = response.length
            if expected_length is not None and expected_length > MAX_BYTES:
                raise ValueError("source response exceeds byte limit")
            body = bytearray()
            while True:
                chunk = response.read1(min(65536, MAX_BYTES + 1 - len(body)))
                if time.monotonic() > deadline:
                    raise TimeoutError("source read deadline exceeded")
                if not chunk:
                    if expected_length is not None and len(body) != expected_length:
                        raise ConnectionError("truncated source response")
                    return bytes(body)
                body.extend(chunk)
                if len(body) > MAX_BYTES:
                    raise ValueError("source response exceeds byte limit")
    except ConnectionError:
        raise
    except IncompleteRead as exc:
        raise ConnectionError("truncated source response") from exc
    except HTTPException as exc:
        raise OSError("invalid source HTTP response") from exc


def _write_once(path: Path, content: bytes) -> bool:
    """Publish a complete file atomically, never replacing an existing revision."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pending-", delete=False) as handle:
            temporary = handle.name
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
            return True
        except FileExistsError:
            if path.read_bytes() != content:
                raise ValueError("existing archive path has different content")
            return False
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def store_raw(
    root: Path, advisory_id: str, source_url: str, raw: bytes, kind: str,
    parse_status: str, issues: int = 0,
) -> tuple[str, bool]:
    if kind == "rss":
        if advisory_id != "rss" or source_url != RSS_URL:
            raise ValueError("invalid RSS archive identity")
        suffix = "xml"
    elif kind == "csaf":
        if csaf_advisory_id(source_url) != advisory_id:
            raise ValueError("invalid CSAF archive identity")
        suffix = "json"
    elif kind == "cvrf":
        if cvrf_advisory_id(source_url) != advisory_id:
            raise ValueError("invalid CVRF archive identity")
        suffix = "xml"
    elif kind == "detail":
        if (not source_url.startswith("https://fortiguard.fortinet.com/psirt/")
            or advisory_url(source_url) != advisory_id):
            raise ValueError("invalid PSIRT detail archive identity")
        suffix = "html"
    elif kind == "catalog":
        if advisory_id != f"page-{catalog_page_number(source_url)}":
            raise ValueError("invalid PSIRT catalog archive identity")
        suffix = "html"
    else:
        raise ValueError("unsupported archive kind")
    if len(raw) > MAX_BYTES:
        raise ValueError("archive input exceeds byte limit")
    digest = hashlib.sha256(raw).hexdigest()
    location = root / kind / advisory_id
    payload = location / f"{digest}.{suffix}"
    created = _write_once(payload, raw)
    metadata = {
        "advisory_id": advisory_id,
        "source_url": source_url,
        "sha256": digest,
        "fetched_at": datetime.now(UTC).isoformat(),
        "first_parse_status": parse_status,
        "issues": issues,
    }
    # Existing sidecars are immutable; a retry may fill one left absent by a crash.
    sidecar = location / f"{digest}.meta.json"
    if not sidecar.exists():
        _write_once(sidecar, (json.dumps(metadata, sort_keys=True) + "\n").encode())
    return digest, created


def sync_current(
    root: Path, limit: int = MAX_CURRENT_ITEMS, fetch: Fetcher = fetch_official,
    *, newest_first: bool = False,
) -> dict[str, object]:
    """Archive up to `limit` current RSS items; report every fetch/parse failure."""
    if not 1 <= limit <= MAX_CURRENT_ITEMS:
        raise ValueError("invalid current item limit")
    feed = _fetch_with_retry(fetch, RSS_URL, "rss")
    try:
        references = discover_csaf(feed, newest_first=newest_first)
        if not references:
            raise ValueError("empty current RSS")
    except (ValueError, UnicodeError, ParseError, RecursionError) as exc:
        store_raw(root, "rss", RSS_URL, feed, "rss", "PARSE_FAILED")
        raise ValueError("invalid current RSS") from exc
    feed_sha, _ = store_raw(root, "rss", RSS_URL, feed, "rss", "PARSED")
    results: list[dict[str, object]] = []
    failures: list[dict[str, str]] = []
    without_vulnerabilities: list[str] = []
    parsed_by_product: Counter[str] = Counter()
    unresolved_by_reason: Counter[str] = Counter()
    vulnerability_entries = 0
    for advisory_id, detail_url, csaf_url in references[:limit]:
        try:
            raw = _fetch_with_retry(fetch, csaf_url, "csaf")
        except (OSError, ValueError, TimeoutError) as exc:
            failures.append({"advisory_id": advisory_id, "stage": "FETCH", "type": type(exc).__name__})
            continue
        try:
            normalized = normalize_csaf(raw, csaf_url)
        except (ValueError, UnicodeError, RecursionError) as exc:
            store_raw(root, advisory_id, csaf_url, raw, "csaf", "PARSE_FAILED")
            failures.append({"advisory_id": advisory_id, "stage": "PARSE", "type": type(exc).__name__})
            continue
        digest, created = store_raw(
            root, advisory_id, csaf_url, raw, "csaf", "INCOMPLETE",
            len(cast(list[str], normalized["issues"])),
        )
        entries = cast(list[dict[str, object]], normalized["entries"])
        vulnerability_entries += len(entries)
        if not entries:
            without_vulnerabilities.append(advisory_id)
        for entry in entries:
            for rule in cast(list[dict[str, object]], entry["rules"]):
                issue = rule["issue"]
                if isinstance(issue, str):
                    unresolved_by_reason[issue] += 1
                elif rule["source_status"] not in ("known_affected", "known_not_affected"):
                    unresolved_by_reason["unreviewed CSAF product status"] += 1
                else:
                    parsed_by_product[cast(str, rule["product"])] += 1
        results.append({"advisory_id": advisory_id, "sha256": digest,
                        "advisory_url": detail_url, "new_revision": created})
    return {
        "feed_sha256": feed_sha,
        "discovered": len(references),
        "attempted": min(limit, len(references)),
        "archived": results,
        "failures": failures,
        "syntax_survey": {
            "vulnerability_entries": vulnerability_entries,
            "advisories_without_vulnerability_entries": sorted(without_vulnerabilities),
            "parsed_product_status_ids": dict(parsed_by_product),
            "unresolved_product_status_ids_by_reason": dict(unresolved_by_reason),
        },
        "coverage": "CURRENT_RSS_ONLY",
    }
