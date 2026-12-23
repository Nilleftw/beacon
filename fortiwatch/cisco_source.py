"""Public Cisco CSAF discovery and one-document verified archive.

This does not parse product applicability or touch customer inventory.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import time
import urllib.request
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any, cast

from fortiwatch.source_sync import NoRedirect, _write_once

BASE_URL = "https://www.cisco.com/.well-known/csaf/"
PROVIDER_URL = BASE_URL + "provider-metadata.json"
INDEX_URL = BASE_URL + "index.txt"
CHANGES_URL = BASE_URL + "changes.csv"
MAX_INDEX_BYTES = 2_000_000
MAX_DOCUMENT_BYTES = 4_000_000
MAX_ITEMS = 10_000
PUBLISHED_CSAF_STATES = ("final", "interim")
PATH_PATTERN = re.compile(r"20[0-9]{2}/cisco-[a-z0-9._-]+\.json\Z")
HASH_PATTERN = re.compile(r"([A-Fa-f0-9]{128})  ([a-z0-9._-]+\.json)\s*\Z")
Fetcher = Callable[[str], bytes]


class CiscoSourceSizeError(ValueError):
    """A Cisco response exceeded its bounded byte limit."""


class CiscoChecksumMismatchError(ValueError):
    """The sidecar does not authenticate these bytes for this indexed path."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate Cisco JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("invalid Cisco JSON constant")


def _json(raw: bytes, limit: int) -> object:
    if not raw or len(raw) > limit:
        raise ValueError("invalid Cisco source size")
    try:
        return json.loads(raw, object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError("invalid Cisco JSON") from exc


def parse_provider(raw: bytes) -> dict[str, str]:
    metadata = _json(raw, 100_000)
    if not isinstance(metadata, dict):
        raise ValueError("invalid Cisco provider")
    distributions = metadata.get("distributions")
    publisher = metadata.get("publisher")
    if (metadata.get("canonical_url") != PROVIDER_URL
        or metadata.get("role") != "csaf_trusted_provider"
        or not isinstance(distributions, list)
        or not any(isinstance(item, dict) and item.get("directory_url") == BASE_URL
                   for item in distributions)
        or not isinstance(publisher, dict) or publisher.get("name") != "Cisco PSIRT"):
        raise ValueError("unexpected Cisco provider identity")
    return {"canonical_url": PROVIDER_URL, "directory_url": BASE_URL,
            "publisher": "Cisco PSIRT"}


def valid_path(path: str) -> str:
    if not PATH_PATTERN.fullmatch(path) or ".." in path:
        raise ValueError("unsafe Cisco advisory path")
    return path


def parse_index(raw: bytes) -> list[str]:
    if not raw or len(raw) > MAX_INDEX_BYTES:
        raise ValueError("invalid Cisco index size")
    try:
        content = raw.decode("utf-8")
    except UnicodeError as exc:
        raise ValueError("invalid Cisco index encoding") from exc
    paths = content.splitlines()
    if not 1 <= len(paths) <= MAX_ITEMS or len(set(paths)) != len(paths):
        raise ValueError("invalid Cisco index count or duplicates")
    return [valid_path(path) for path in paths]


def parse_changes(raw: bytes) -> dict[str, str]:
    if not raw or len(raw) > MAX_INDEX_BYTES:
        raise ValueError("invalid Cisco changes size")
    try:
        reader = csv.reader(io.StringIO(raw.decode("utf-8")), strict=True)
        result: dict[str, str] = {}
        for row in reader:
            if len(row) != 2 or row[0] in result:
                raise ValueError("invalid Cisco changes row")
            path = valid_path(row[0])
            timestamp = row[1]
            if not timestamp.endswith("Z"):
                raise ValueError("Cisco change time lacks UTC")
            if datetime.fromisoformat(timestamp).utcoffset() is None:
                raise ValueError("Cisco change time lacks timezone")
            result[path] = timestamp
            if len(result) > MAX_ITEMS:
                raise ValueError("Cisco changes exceed item limit")
        if not result:
            raise ValueError("empty Cisco changes")
        return result
    except (UnicodeError, csv.Error, ValueError) as exc:
        raise ValueError("invalid Cisco changes") from exc


def verify_document(raw: bytes, checksum: bytes, path: str) -> dict[str, object]:
    identity, _ = _verified_document(raw, checksum, path)
    return identity


def _verified_document(
    raw: bytes, checksum: bytes, path: str,
) -> tuple[dict[str, object], dict[str, object]]:
    """Return identity and tracking from the same checksum-verified document."""
    valid_path(path)
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise CiscoSourceSizeError("Cisco source exceeds byte limit")
    if len(checksum) > 1000:
        raise ValueError("Cisco checksum is oversized")
    try:
        match = HASH_PATTERN.fullmatch(checksum.decode("ascii"))
    except UnicodeError as exc:
        raise ValueError("invalid Cisco checksum encoding") from exc
    name = path.rsplit("/", 1)[1]
    if match is None or match[2] != name or hashlib.sha512(raw).hexdigest() != match[1].lower():
        raise CiscoChecksumMismatchError("Cisco SHA-512 mismatch")
    header, tracking = cisco_tracking(raw, name[:-5])
    return {"advisory_id": tracking["id"], "category": header.get("category"),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sha512": hashlib.sha512(raw).hexdigest(), "coverage": "UNPARSED"}, tracking


def cisco_tracking(raw: bytes, expected_id: str) -> tuple[dict[str, object], dict[str, object]]:
    document = _json(raw, MAX_DOCUMENT_BYTES)
    if not isinstance(document, dict):
        raise ValueError("invalid Cisco CSAF document")
    header = document.get("document")
    tracking = header.get("tracking") if isinstance(header, dict) else None
    if (not isinstance(header, dict) or header.get("csaf_version") != "2.0"
        or not isinstance(tracking, dict) or not isinstance(tracking.get("id"), str)
        or tracking["id"].lower() != expected_id):
        raise ValueError("Cisco CSAF identity mismatch")
    if tracking.get("status") not in PUBLISHED_CSAF_STATES:
        raise ValueError("Cisco CSAF is not in a published tracking state")
    return header, tracking


def fetch_cisco(url: str) -> bytes:
    if url in {PROVIDER_URL, INDEX_URL, CHANGES_URL}:
        limit = MAX_INDEX_BYTES
        content_type = {PROVIDER_URL: "application/json", INDEX_URL: "text/plain",
                        CHANGES_URL: "text/csv"}[url]
    elif url.startswith(BASE_URL):
        suffix = url[len(BASE_URL):]
        path = suffix.removesuffix(".sha512")
        valid_path(path)
        if suffix not in {path, path + ".sha512"}:
            raise ValueError("unexpected Cisco source URL")
        limit = 1000 if suffix.endswith(".sha512") else MAX_DOCUMENT_BYTES
        content_type = ("application/octet-stream" if suffix.endswith(".sha512")
                        else "application/json")
    else:
        raise ValueError("unexpected Cisco source URL")
    opener = urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request(url)
    deadline = time.monotonic() + 15
    with opener.open(request, timeout=5) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected Cisco response or redirect")
        if response.headers.get_content_type() != content_type:
            raise ValueError("unexpected Cisco content type")
        body = bytearray()
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("Cisco source read deadline exceeded")
            chunk = response.read(min(65536, limit + 1 - len(body)))
            body.extend(chunk)
            if len(body) > limit:
                raise CiscoSourceSizeError("Cisco source exceeds byte limit")
            if not chunk:
                return bytes(body)


def discover_cisco(root: Path, fetch: Fetcher) -> tuple[dict[str, str], dict[str, str], str]:
    source_files = {
        "provider-metadata.json": (fetch(PROVIDER_URL), 100_000),
        "index.txt": (fetch(INDEX_URL), MAX_INDEX_BYTES),
        "changes.csv": (fetch(CHANGES_URL), MAX_INDEX_BYTES),
    }
    for name, (raw_source, limit) in source_files.items():
        if raw_source and len(raw_source) <= limit:
            digest = hashlib.sha256(raw_source).hexdigest()
            _write_once(root / "cisco" / "discovery" / name / f"{digest}.raw", raw_source)
    provider = parse_provider(source_files["provider-metadata.json"][0])
    index = parse_index(source_files["index.txt"][0])
    changes_raw = source_files["changes.csv"][0]
    changes = parse_changes(changes_raw)
    if set(index) != set(changes):
        raise ValueError("Cisco index and changes disagree")
    digest = hashlib.sha256(changes_raw).hexdigest()
    _write_once(root / "cisco" / "discovery" / "validated" / f"{digest}.csv", changes_raw)
    return provider, changes, digest


def load_cisco_scan(root: Path, cursor: str) -> tuple[dict[str, str], str, int]:
    match = re.fullmatch(r"([0-9a-f]{64}):([0-9]{1,5})", cursor)
    if not match:
        raise ValueError("invalid Cisco scan cursor")
    digest, offset_text = match.groups()
    with (root / "cisco" / "discovery" / "validated" / f"{digest}.csv").open("rb") as handle:
        raw = handle.read(MAX_INDEX_BYTES + 1)
    if len(raw) > MAX_INDEX_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("invalid Cisco scan snapshot")
    changes = parse_changes(raw)
    offset = int(offset_text)
    if offset >= len(changes):
        raise ValueError("Cisco scan cursor exceeds snapshot")
    return changes, digest, offset


def archive_cisco(
    root: Path, path: str, fetch: Fetcher,
) -> tuple[dict[str, object], bytes, bytes]:
    valid_path(path)
    raw = fetch(BASE_URL + path)
    checksum = fetch(BASE_URL + path + ".sha512")
    try:
        identity = verify_document(raw, checksum, path)
    except ValueError:
        if raw and len(raw) <= MAX_DOCUMENT_BYTES:
            rejected = root / "cisco" / "rejected" / f"{hashlib.sha256(raw).hexdigest()}.json"
            _write_once(rejected, raw)
            if checksum and len(checksum) <= 1000:
                _write_once(rejected.with_suffix(".sha512"), checksum)
        raise
    digest = cast(str, identity["sha256"])
    archive = root / "cisco" / path[:-5] / f"{digest}.json"
    created = _write_once(archive, raw)
    _write_once(archive.with_suffix(".sha512"), checksum)
    return ({**identity, "source_url": BASE_URL + path,
             "new_revision": created, "archive_path": str(archive),
             "signature_verified": False}, raw, checksum)


def sync_sample(root: Path, path: str, fetch: Fetcher = fetch_cisco) -> dict[str, object]:
    valid_path(path)
    provider, changes, _ = discover_cisco(root, fetch)
    if path not in changes:
        raise ValueError("Cisco advisory path is not indexed")
    archived, _, _ = archive_cisco(root, path, fetch)
    return {**provider, **archived, "change_time": changes[path], "indexed_count": len(changes)}
