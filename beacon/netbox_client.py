"""Bounded local NetBox REST transport. No automatic writes or remote discovery."""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

PAGE_SIZE = 100
MAX_RECORDS = 1000
MAX_PAGES = 10
MAX_RESPONSE = 4 * 1024 * 1024
REQUEST_SECONDS = 12.0
SCAN_SECONDS = 120.0
_NETWORKS = tuple(
    ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
_DNS_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="netbox-dns")
_DNS_SLOTS = threading.BoundedSemaphore(4)
_REQUEST_SLOTS = threading.BoundedSemaphore(4)
_DEVICES = "/api/dcim/devices/"
_FIELDS = "/api/extras/custom-fields/"
_FIELD = re.compile(r"[A-Za-z0-9_]{1,50}")
_DEVICE_FIELDS = "id,name,tenant,site,device_type,platform,custom_fields,last_updated,status"


class NetBoxError(Exception):
    """Only fixed error codes, never remote body, URL, credentials or identity."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class NetBoxDevice:
    id: int
    name: str
    tenant_id: int | None
    tenant_name: str | None
    site_id: int
    site_name: str
    device_type_id: int
    model: str
    manufacturer: str
    manufacturer_id: int
    platform: str | None
    platform_id: int | None
    firmware: str | None
    firmware_field: str
    last_updated: str
    status: str
    etag: str | None = None


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError()
        obj[key] = value
    return obj


def _integer(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= 2**63 - 1:
        raise NetBoxError("invalid_response")
    return value


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise NetBoxError("invalid_response")
    return value


def _text(value: Any, *, limit: int = 255, blank: bool = False) -> str:
    if (
        not isinstance(value, str)
        or len(value) > limit
        or (not blank and not value.strip())
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise NetBoxError("invalid_response")
    return value


def _choice(value: Any) -> str:
    return _text(_object(value).get("value"), limit=50)


def _related(value: Any, *, nullable: bool = False) -> tuple[int | None, str | None]:
    if nullable and value is None:
        return None, None
    obj = _object(value)
    return _integer(obj.get("id")), _text(obj.get("name"))


def _timestamp(value: Any) -> str:
    stamp = _text(value, limit=64)
    try:
        if datetime.fromisoformat(stamp).utcoffset() is None:
            raise ValueError()
    except ValueError:
        raise NetBoxError("invalid_response") from None
    return stamp


def _etag(value: str | None) -> str | None:
    if value is None:
        return None
    if not re.fullmatch(r'W/"[0-9T:.+Z-]{10,64}"', value):
        raise NetBoxError("invalid_response")
    return value


def _parse_device(data: Any, field: str, etag: str | None = None) -> NetBoxDevice:
    obj = _object(data)
    tenant_id, tenant_name = _related(obj.get("tenant"), nullable=True)
    platform_id, platform = _related(obj.get("platform"), nullable=True)
    site = _object(obj.get("site"))
    device_type = _object(obj.get("device_type"))
    manufacturer = _object(device_type.get("manufacturer"))
    fields = _object(obj.get("custom_fields"))
    if field not in fields:
        raise NetBoxError("firmware_field_missing")
    firmware = fields[field]
    return NetBoxDevice(
        id=_integer(obj.get("id")),
        name=_text(obj.get("name") or "", blank=True),
        tenant_id=tenant_id,
        tenant_name=tenant_name,
        site_id=_integer(site.get("id")),
        site_name=_text(site.get("name")),
        device_type_id=_integer(device_type.get("id")),
        model=_text(device_type.get("model")),
        manufacturer_id=_integer(manufacturer.get("id")),
        manufacturer=_text(manufacturer.get("name")),
        platform=platform,
        platform_id=platform_id,
        firmware=None if firmware is None else _text(firmware, limit=255, blank=True),
        firmware_field=field,
        last_updated=_timestamp(obj.get("last_updated")),
        status=_choice(obj.get("status")),
        etag=_etag(etag),
    )


def _safe_ip(raw: str) -> str:
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        raise NetBoxError("destination_denied") from None
    if not any(ip.version == net.version and ip in net for net in _NETWORKS):
        raise NetBoxError("destination_denied")
    return str(ip)


def normalize_origin(origin: str) -> str:
    if not isinstance(origin, str) or len(origin) > 512 or any(ord(c) < 33 or ord(c) > 126 for c in origin):
        raise NetBoxError("invalid_origin")
    try:
        parsed = urlsplit(origin)
        port = parsed.port or 443
        host = parsed.hostname
    except ValueError:
        raise NetBoxError("invalid_origin") from None
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or any(c in origin for c in ("?", "#", "%", "\\"))
        or not 1 <= port <= 65535
    ):
        raise NetBoxError("invalid_origin")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if (
            len(host) > 253
            or "." not in host
            or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")
            )
        ):
            raise NetBoxError("invalid_origin") from None
        authority = host
    else:
        _safe_ip(str(address))
        authority = f"[{address}]" if address.version == 6 else str(address)
    if parsed.netloc.lower() not in (authority, f"{authority}:{port}"):
        raise NetBoxError("invalid_origin")
    return f"https://{authority}" + (f":{port}" if port != 443 else "")


def validate_token(token: str) -> str:
    if not isinstance(token, str):
        raise NetBoxError("invalid_token")
    if re.fullmatch(r"nbt_[A-Za-z0-9_-]{1,128}\.[A-Za-z0-9_-]{16,256}", token):
        return token
    if re.fullmatch(r"[a-fA-F0-9]{40}", token):
        return token
    raise NetBoxError("invalid_token")


def validate_firmware_field(value: str) -> str:
    if not isinstance(value, str) or not _FIELD.fullmatch(value) or "__" in value:
        raise NetBoxError("invalid_firmware_field")
    return value


def _resolve(host: str, port: int, deadline: float) -> str:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return _safe_ip(str(address))
    if not _DNS_SLOTS.acquire(blocking=False):
        raise NetBoxError("busy")
    try:
        future = _DNS_POOL.submit(socket.getaddrinfo, host + ".", port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except RuntimeError:
        _DNS_SLOTS.release()
        raise NetBoxError("unavailable") from None
    future.add_done_callback(lambda _: _DNS_SLOTS.release())
    try:
        answers = future.result(timeout=max(0.01, deadline - time.monotonic()))
    except (OSError, FutureTimeout):
        future.cancel()
        raise NetBoxError("dns_failed") from None
    if not answers or len(answers) > 32:
        raise NetBoxError("destination_denied")
    # Reject the entire answer set if any address is outside the permitted networks.
    addresses = [_safe_ip(str(answer[4][0])) for answer in answers]
    return addresses[0]


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Connect to a previously validated numeric address, retain TLS SNI and Host."""

    def __init__(self, host: str, port: int, address: str, context: ssl.SSLContext, deadline: float):
        super().__init__(host, port, context=context, timeout=max(0.01, deadline - time.monotonic()))
        self.address = address
        self.context = context
        self.deadline = deadline
        self._active: socket.socket | None = None
        self._expired = threading.Event()
        self._timer = threading.Timer(max(0.01, deadline - time.monotonic()), self._abort)
        self._timer.daemon = True
        self._timer.start()

    def _abort(self) -> None:
        self._expired.set()
        if self._active is not None:
            try:
                self._active.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def connect(self) -> None:
        address = ipaddress.ip_address(self.address)
        raw = socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
        self._active = raw
        try:
            if self._expired.is_set():
                raise TimeoutError()
            raw.settimeout(max(0.01, self.deadline - time.monotonic()))
            raw.connect((self.address, self.port))
            secured = self.context.wrap_socket(raw, server_hostname=self.host, do_handshake_on_connect=False)
            self._active = secured
            if self._expired.is_set():
                secured.close()
                raise TimeoutError()
            secured.do_handshake()
            self.sock = secured
        except BaseException:
            if self._active is not None:
                self._active.close()
            raise

    def finish(self) -> None:
        self._timer.cancel()
        super().close()


class NetBoxClient:
    def __init__(self, origin: str, token: str, firmware_field: str, *, ca_file: str | None = None):
        self.origin = normalize_origin(origin)
        parsed = urlsplit(self.origin)
        assert parsed.hostname is not None
        self.host = parsed.hostname
        self.port = parsed.port or 443
        token = validate_token(token)
        self._token = token
        self._authorization = ("Bearer " if token.startswith("nbt_") else "Token ") + token
        self.firmware_field = validate_firmware_field(firmware_field)
        try:
            self._context = ssl.create_default_context()
            if ca_file:
                self._context.load_verify_locations(cafile=ca_file)
            self._context.minimum_version = ssl.TLSVersion.TLSv1_2
        except (OSError, ValueError):
            raise NetBoxError("invalid_ca") from None

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        etag: str | None = None,
        deadline: float | None = None,
    ) -> tuple[Any, str | None]:
        # No caller-supplied path, query or HTTP method can escape the fixed protocol surface.
        if not (
            method == "GET"
            and path in ("/api/status/", _DEVICES, _FIELDS)
            or method in ("GET", "PATCH")
            and re.fullmatch(r"/api/dcim/devices/[1-9][0-9]{0,18}/", path)
        ):
            raise NetBoxError("invalid_request")
        stop = min(deadline if deadline is not None else float("inf"), time.monotonic() + REQUEST_SECONDS)
        if stop <= time.monotonic():
            raise NetBoxError("scan_timeout")
        if not _REQUEST_SLOTS.acquire(blocking=False):
            raise NetBoxError("busy")
        connection = None
        try:
            address = _resolve(self.host, self.port, stop)
            connection = _PinnedHTTPS(self.host, self.port, address, self._context, stop)
            headers = {
                "Authorization": self._authorization,
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            }
            if body is not None:
                headers["Content-Type"] = "application/json"
            if etag:
                headers["If-Match"] = etag
            connection.request(
                method,
                path + ("?" + urlencode(params) if params else ""),
                body=json.dumps(body).encode() if body is not None else None,
                headers=headers,
            )
            response = connection.getresponse()
            if response.status != 200:
                code = {
                    400: "rejected",
                    401: "unauthorized",
                    403: "permission_denied",
                    404: "not_found",
                    409: "conflict",
                    412: "stale_device",
                    429: "busy",
                }.get(response.status, "unexpected_status")
                if method == "PATCH" and response.status not in (400, 401, 403, 404, 409, 412, 429):
                    code = "write_unconfirmed"
                raise NetBoxError(code)
            if response.getheader("Content-Encoding") not in (None, "identity"):
                raise NetBoxError("invalid_response")
            if (response.getheader("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                raise NetBoxError("invalid_response")
            raw = response.read(MAX_RESPONSE + 1)
            if self._token.encode() in raw:
                raise NetBoxError("invalid_response")
            if len(raw) > MAX_RESPONSE:
                raise NetBoxError("response_too_large")
            if connection._expired.is_set() or time.monotonic() > stop:
                raise NetBoxError("timeout")
            return json.loads(raw, object_pairs_hook=_json_object), response.getheader("ETag")
        except NetBoxError as exc:
            if method == "PATCH" and exc.code in ("invalid_response", "response_too_large", "timeout"):
                raise NetBoxError("write_unconfirmed") from None
            raise
        except (OSError, http.client.HTTPException, UnicodeError, ValueError, RecursionError):
            raise NetBoxError("write_unconfirmed" if method == "PATCH" else "unavailable") from None
        finally:
            if connection is not None:
                connection.finish()
            _REQUEST_SLOTS.release()

    def get_status(self, *, deadline: float | None = None) -> str:
        payload, _ = self._request("GET", "/api/status/", deadline=deadline)
        return _text(_object(payload).get("netbox-version"), limit=64)

    def get_custom_field(self, *, deadline: float | None = None) -> None:
        payload, _ = self._request(
            "GET", _FIELDS, params={"name": self.firmware_field, "limit": "2"}, deadline=deadline
        )
        result = _object(payload)
        rows = result.get("results")
        if (
            not isinstance(rows, list)
            or result.get("count") != 1
            or len(rows) != 1
            or result.get("next") is not None
        ):
            raise NetBoxError("firmware_field_missing")
        field = _object(rows[0])
        if (
            field.get("name") != self.firmware_field
            or _choice(field.get("type")) != "text"
            or not isinstance(field.get("object_types"), list)
            or "dcim.device" not in field["object_types"]
            or _choice(field.get("status")) != "active"
        ):
            raise NetBoxError("invalid_firmware_field")

    def _next(self, value: Any, offset: int, params: dict[str, str]) -> None:
        # Validate remote pagination metadata, never follow or execute the supplied URL.
        if not isinstance(value, str) or len(value) > 2048 or any(ord(c) < 33 or ord(c) > 126 for c in value):
            raise NetBoxError("invalid_pagination")
        try:
            parsed = urlsplit(value)
            origin = normalize_origin(f"{parsed.scheme}://{parsed.netloc}")
            pairs = parse_qsl(parsed.query, strict_parsing=True, max_num_fields=8)
        except (ValueError, NetBoxError):
            raise NetBoxError("invalid_pagination") from None
        expected = {**params, "offset": str(offset)}
        if (
            origin != self.origin
            or parsed.path != _DEVICES
            or parsed.fragment
            or len(pairs) != len(expected)
            or dict(pairs) != expected
        ):
            raise NetBoxError("invalid_pagination")

    def list_devices(self, *, deadline: float | None = None) -> list[NetBoxDevice]:
        deadline = min(deadline if deadline is not None else float("inf"), time.monotonic() + SCAN_SECONDS)
        rows: list[NetBoxDevice] = []
        last_id = 0
        count = None
        base = {"limit": str(PAGE_SIZE), "ordering": "id", "fields": _DEVICE_FIELDS}
        for _ in range(MAX_PAGES):
            obj, _ = self._request(
                "GET", _DEVICES, params={**base, "offset": str(len(rows))}, deadline=deadline
            )
            page = _object(obj)
            observed = page.get("count")
            results = page.get("results")
            if type(observed) is int and observed > MAX_RECORDS:
                raise NetBoxError("pagination_limit")
            if (
                type(observed) is not int
                or observed < 0
                or (count is not None and count != observed)
                or not isinstance(results, list)
                or len(results) > PAGE_SIZE
                or len(rows) + len(results) > observed
            ):
                raise NetBoxError("invalid_pagination")
            count = observed
            for raw in results:
                device = _parse_device(raw, self.firmware_field)
                if device.id <= last_id:
                    raise NetBoxError("invalid_pagination")
                last_id = device.id
                rows.append(device)
            if page.get("next") is None:
                if len(rows) != count:
                    raise NetBoxError("invalid_pagination")
                return rows
            if not results or len(rows) >= count:
                raise NetBoxError("invalid_pagination")
            self._next(page["next"], len(rows), base)
        raise NetBoxError("pagination_limit")

    def get_device(self, device_id: int, *, deadline: float | None = None) -> NetBoxDevice:
        result, etag = self._request("GET", f"{_DEVICES}{_integer(device_id)}/", deadline=deadline)
        device = _parse_device(result, self.firmware_field, etag)
        if device.id != device_id:
            raise NetBoxError("identity_mismatch")
        return device

    def patch_firmware(
        self, device_id: int, *, expected: NetBoxDevice, firmware: str, deadline: float | None = None
    ) -> NetBoxDevice:
        # The caller must pass the reviewed detail record, never an untrusted URL or field.
        if expected.id != device_id or expected.firmware_field != self.firmware_field:
            raise NetBoxError("identity_mismatch")
        if not expected.etag:
            raise NetBoxError("conditional_write_unavailable")
        _etag(expected.etag)
        firmware = _text(firmware, limit=255)
        deadline = min(deadline if deadline is not None else float("inf"), time.monotonic() + 30.0)
        version = self.get_status(deadline=deadline)
        match = re.fullmatch(r"4\.7\.([0-9]{1,3})", version)
        if not match or int(match.group(1)) < 8:
            raise NetBoxError("conditional_write_unavailable")
        self.get_custom_field(deadline=deadline)
        current = self.get_device(device_id, deadline=deadline)
        if current != expected or current.status != "active" or current.firmware == firmware:
            raise NetBoxError("stale_device")
        result, etag = self._request(
            "PATCH",
            f"{_DEVICES}{_integer(device_id)}/",
            body={"custom_fields": {self.firmware_field: firmware}},
            etag=current.etag,
            deadline=deadline,
        )
        try:
            updated = _parse_device(result, self.firmware_field, etag)
            if (
                updated.firmware != firmware
                or not updated.etag
                or updated.etag == current.etag
                or replace(
                    updated, firmware=current.firmware, last_updated=current.last_updated, etag=current.etag
                )
                != current
            ):
                raise NetBoxError("write_unconfirmed")
            return updated
        except NetBoxError:
            raise NetBoxError("write_unconfirmed") from None
