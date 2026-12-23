"""Read-only FortiManager device-list transport and cautious source normalization.

No customer asset writes or device configuration operations occur here.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from fortiwatch.source_sync import NoRedirect

DEVICE_URL = "/dvmdb/device"
MAX_RESPONSE_BYTES = 2_000_000
MAX_DEVICES = 1_000


def read_request() -> bytes:
    """Fixed JSON-RPC GET; HTTP transport is POST /jsonrpc."""
    return json.dumps({"method": "get", "params": [{"option": ["extra info"],
                                                  "url": DEVICE_URL}], "id": 1},
                      separators=(",", ":")).encode()


def validate_origin(origin: str) -> str:
    parsed = urlsplit(origin)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
        or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
        or origin.endswith("/") or len(origin) > 300):
        raise ValueError("invalid FortiManager origin")
    return origin


def fetch_device_list(origin: str, api_key: str) -> bytes:
    """Opt-in HTTPS call with an operator-supplied read-only API key."""
    validate_origin(origin)
    if not 16 <= len(api_key) <= 4096 or "\n" in api_key or "\r" in api_key:
        raise ValueError("invalid FortiManager key")
    url = origin + "/jsonrpc"
    request = urllib.request.Request(url, data=read_request(), method="POST", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {api_key}",
        "User-Agent": "Beacon-FortiManager-read-only",
    })
    opener = urllib.request.build_opener(NoRedirect)
    deadline = time.monotonic() + 15
    with opener.open(request, timeout=5) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected FortiManager response or redirect")
        if response.headers.get_content_type() != "application/json":
            raise ValueError("unexpected FortiManager content type")
        body = bytearray()
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("FortiManager read deadline exceeded")
            chunk = response.read(min(65536, MAX_RESPONSE_BYTES + 1 - len(body)))
            body.extend(chunk)
            if len(body) > MAX_RESPONSE_BYTES:
                raise ValueError("FortiManager response exceeds byte limit")
            if not chunk:
                return bytes(body)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate FortiManager JSON key")
        result[key] = value
    return result


def parse_device_list(raw: bytes) -> dict[str, object]:
    """Preserve only source identity hints; version/product applicability stays UNKNOWN."""
    if not raw or len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("invalid FortiManager response size")
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object,
                             parse_constant=lambda _value: _reject_constant())
    except (UnicodeError, ValueError) as exc:
        raise ValueError("invalid FortiManager JSON") from exc
    if (not isinstance(payload, dict) or type(payload.get("id")) is not int
        or payload["id"] != 1):
        raise ValueError("unexpected FortiManager response ID")
    results = payload.get("result")
    if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
        raise ValueError("unexpected FortiManager result envelope")
    result = results[0]
    status = result.get("status")
    if (result.get("url") != DEVICE_URL or not isinstance(status, dict)
        or type(status.get("code")) is not int or status["code"] != 0):
        raise ValueError("FortiManager device query failed")
    data = result.get("data")
    if not isinstance(data, list) or len(data) > MAX_DEVICES:
        raise ValueError("unsupported FortiManager device list size")
    observations: list[dict[str, object]] = []
    issues: list[str] = []
    seen_serials: set[str] = set()
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            issues.append(f"/result/0/data/{index}: non-object device")
            continue
        name = item.get("name")
        serial = item.get("sn")
        os_type = item.get("os_type")
        extra_info = item.get("extra info")
        source_adom = None
        if extra_info is not None:
            if isinstance(extra_info, dict) and isinstance(extra_info.get("adom"), str):
                candidate = extra_info["adom"]
                if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", candidate):
                    source_adom = candidate
                else:
                    issues.append(f"/result/0/data/{index}/extra info/adom: unsupported ADOM")
            else:
                issues.append(f"/result/0/data/{index}/extra info: invalid ADOM evidence")
        if not isinstance(serial, str) or not re.fullmatch(r"[A-Za-z0-9-]{5,80}", serial):
            issues.append(f"/result/0/data/{index}/sn: missing or unsupported serial")
            serial = None
        elif serial in seen_serials:
            issues.append(f"/result/0/data/{index}/sn: duplicate serial")
            serial = None
        else:
            seen_serials.add(serial)
        if not isinstance(name, str) or not 1 <= len(name) <= 253:
            issues.append(f"/result/0/data/{index}/name: missing or unsupported name")
            name = None
        if not (isinstance(os_type, str) and len(os_type) <= 40
                or type(os_type) is int and 0 <= os_type <= 1000):
            os_type = None
        version_fields = {key: value for key in ("os_ver", "mr", "patch", "build")
                          if (value := item.get(key)) is not None
                          and (type(value) is int and 0 <= value <= 1_000_000
                               or isinstance(value, str) and 1 <= len(value) <= 80)}
        observations.append({"source_serial": serial, "source_name": name,
                             "source_adom": source_adom,
                             "source_os_type": os_type, "source_version_fields": version_fields,
                             "evidence_pointer": f"/result/0/data/{index}",
                             "version_status": "UNKNOWN"})
    return {"source": "FORTIMANAGER_DEVICE_LIST", "observations": observations,
            "issues": issues, "coverage": "UNVERIFIED_LIVE_SCHEMA",
            "asset_changes": 0}


def _reject_constant() -> None:
    raise ValueError("invalid FortiManager JSON constant")


def probe_device_list(origin: str, api_key: str,
                      fetch: Callable[[str, str], bytes] = fetch_device_list) -> dict[str, object]:
    """In-memory read-only probe; does not save or print raw inventory."""
    return parse_device_list(fetch(origin, api_key))
