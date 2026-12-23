"""Outbound Cisco PSIRT transport. Called only by the optional timer worker."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from fortiwatch.cisco_firewall import canonical_firewall_release
from fortiwatch.cisco_first_fixed import ALIASES, Scope
from fortiwatch.cisco_source import _json

TOKEN = "https://id.cisco.com/oauth2/default/v1/token"
CHECKER = "https://apix.cisco.com/security/advisories/v2/OSType/"


def instant(value: object) -> datetime:
    if not isinstance(value, str) or "T" not in value:
        raise ValueError("missing timestamp")
    parsed = datetime.fromisoformat(value)
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


_REVISION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){1,2}")


def _revision_key(value: object) -> tuple[str, ...] | None:
    if not isinstance(value, str) or not _REVISION.fullmatch(value):
        return None
    components = tuple(value.split("."))
    return components + ("0",) * (3 - len(components))


def parse_answer(scope: Scope, tracking: dict[str, object], data: dict[str, Any]) -> str | None:
    entries = data.get("advisories")
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        return None
    item = entries[0]
    revision = _revision_key(tracking.get("version"))
    if (
        item.get("advisoryId") != scope.advisory
        or tracking.get("id") != scope.advisory
        or revision is None
        or _revision_key(item.get("version")) != revision
        or not isinstance(item.get("status"), str)
        or item.get("status", "").lower() not in ("final", "interim")
        or item["status"].lower() != tracking.get("status")
    ):
        return None
    try:
        if instant(item.get("lastUpdated")) != instant(tracking.get("current_release_date")):
            return None
    except (ValueError, OverflowError):
        return None
    platforms = item.get("platforms")
    if not isinstance(platforms, list) or len(platforms) != 1 or not isinstance(platforms[0], dict):
        return None
    platform = platforms[0]
    if any("version" in part and part["version"] != scope.installed for part in (data, platform)):
        return None
    alias = ALIASES[scope.hardware]
    names = (scope.hardware, scope.hardware.removeprefix("Cisco "), alias)
    if not any(k in platform for k in ("name", "platformName", "alias", "platformAlias")):
        return None
    for part in (data, item, platform):
        if any(part[k] != alias for k in ("platformAlias", "alias") if k in part):
            return None
        if any(part[k] not in names for k in ("platformName",) if k in part):
            return None
        if any(
            part[k] != scope.installed
            for k in ("osVersion", "softwareVersion", "installedVersion")
            if k in part
        ):
            return None
        if "iosRelease" in part:
            releases = part["iosRelease"]
            if (
                not isinstance(releases, list)
                or len(releases) != 1
                or not isinstance(releases[0], str)
                or len(releases[0]) > 40
                or canonical_firewall_release(scope.os, releases[0]) != scope.installed
            ):
                return None
        if any(str(part[k]).lower() != scope.os for k in ("OSType", "osType") if k in part):
            return None
    if "name" in platform and platform["name"] not in names:
        return None
    fixes = platform.get("firstFixes")
    if not isinstance(fixes, list) or len(fixes) != 1 or not isinstance(fixes[0], dict):
        return None
    return scope.fix(fixes[0].get("name"))


class Deferred(Exception):
    def __init__(self, delay: int = 0):
        self.delay = delay


class Checker:
    def __init__(self, client: httpx.Client, credentials: tuple[str, str]):
        self.client = client
        self.credentials = credentials
        self.token = ""

    def _request(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        limit = 16384 if method == "POST" else 1_000_000
        end = time.monotonic() + 10
        with self.client.stream(method, url, follow_redirects=False, timeout=5, **kwargs) as result:
            if result.status_code != 200:
                retry = result.headers.get("retry-after", "")
                raise Deferred(min(int(retry), 86400) if retry.isdecimal() and len(retry) < 9 else 0)
            if result.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                raise Deferred()
            body = bytearray()
            if result.headers.get("content-encoding", "identity") != "identity":
                raise Deferred()
            for chunk in result.iter_bytes():
                if len(body) + len(chunk) > limit or time.monotonic() > end:
                    raise Deferred()
                body.extend(chunk)
            obj = _json(bytes(body), limit)
            if not isinstance(obj, dict):
                raise Deferred()
            return obj

    def lookup(self, scope: Scope, tracking: dict[str, object]) -> str | None:
        if not self.token:
            token = self._request(
                "POST",
                TOKEN,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.credentials[0],
                    "client_secret": self.credentials[1],
                },
            ).get("access_token")
            if not isinstance(token, str) or not token.isascii() or not token.isprintable() or not token:
                raise Deferred()
            self.token = token
        data = self._request(
            "GET",
            CHECKER + scope.os,
            params={
                "platformAlias": ALIASES[scope.hardware],
                "version": scope.installed,
                "advisoryId": scope.advisory,
            },
            headers={"Authorization": "Bearer " + self.token, "Accept": "application/json"},
        )
        return parse_answer(scope, tracking, data)
