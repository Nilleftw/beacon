"""Bounded, opt-out release notices. No installation data leaves this process."""

from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import re
import tempfile
import threading
import time
import tomllib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from beacon import build_info

API_URL = "https://api.github.com/repos/Nilleftw/beacon/releases/latest"
INTERVAL = 24 * 60 * 60
FRESHNESS = 7 * INTERVAL
POLL_INTERVAL = 60
MAX_RESPONSE = 512 * 1024
MAX_STATE = 1024**2
MAX_ACCOUNTS = 4096
VERSION_PATTERN = r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})"
Version = Annotated[str, Field(pattern=f"^{VERSION_PATTERN}$", max_length=29, strict=True)]
Kind = Literal["patch", "feature", "major", "unclassified"]
NoticeKind = Literal["available", "installed"]
LOG = logging.getLogger(__name__)


class ReleaseNoticeError(ValueError):
    """Invalid, unavailable or stale local release-notice state."""


def version_parts(value: str | None) -> tuple[int, int, int] | None:
    if value is None or re.fullmatch(VERSION_PATTERN, value) is None:
        return None
    a, b, c = value.split(".")
    return int(a), int(b), int(c)


def newer(candidate: str | None, previous: str | None) -> bool:
    a, b = version_parts(candidate), version_parts(previous)
    return a is not None and b is not None and a > b


class Acknowledged(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    available: Version | None = None
    installed: Version | None = None


class State(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal[1] = 1
    enabled: bool = False
    highest_version: Version | None = None
    updated_version: Version | None = None
    latest_version: Version | None = None
    attempted_at: int | None = Field(default=None, ge=0, le=253402300799)
    successful_at: int | None = Field(default=None, ge=0, le=253402300799)
    result: Literal["checking", "success", "failed"] | None = None
    accounts: dict[str, Acknowledged] = Field(default_factory=dict, max_length=MAX_ACCOUNTS)


class DismissNotice(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: NoticeKind
    version: Version


class ConfigureNotice(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool


def release_classification(version: str | None) -> tuple[Kind, list[str]]:
    """Use explicit metadata shipped with this version, never infer from SemVer."""
    try:
        with build_info.PROJECT_MANIFEST.open("rb") as stream:
            raw = stream.read(65_537)
        if len(raw) > 65_536:
            return "unclassified", []
        entry = tomllib.loads(raw.decode("utf-8"))["tool"]["beacon"]["release"]
        if entry["version"] != version or entry["kind"] not in ("patch", "feature", "major"):
            return "unclassified", []
        summary = entry.get("summary", [])
        if (not isinstance(summary, list) or len(summary) > 6 or any(
            not isinstance(item, str) or not item.isprintable() or not 1 <= len(item) <= 180
            for item in summary
        )):
            return "unclassified", []
        kind: Kind = entry["kind"]
        return kind, summary
    except (OSError, UnicodeError, KeyError, TypeError, tomllib.TOMLDecodeError):
        return "unclassified", []


def configured_directory() -> Path | None:
    raw = os.environ.get("BEACON_RUNTIME_RELEASE_NOTICE_DIR")
    return Path(raw) if raw else None


def host_allows_check() -> bool:
    # Unexpected values fail closed. Offline override never changes the saved preference.
    return os.environ.get("BEACON_RELEASE_CHECK_ENABLED", "1") == "1"


def account_key(principal: UUID) -> str:
    return hashlib.sha256(principal.bytes).hexdigest()


def read(directory: Path) -> State:
    try:
        fd = os.open(directory / "state.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            raw = stream.read(MAX_STATE + 1)
    except FileNotFoundError:
        return State()
    if len(raw) > MAX_STATE:
        raise ReleaseNoticeError("release state exceeds limit")
    try:
        state = State.model_validate_json(raw)
    except ValidationError as exc:
        raise ReleaseNoticeError("invalid release state") from exc
    if any(re.fullmatch(r"[0-9a-f]{64}", key) is None for key in state.accounts):
        raise ReleaseNoticeError("invalid release account key")
    return state


@contextmanager
def edit(directory: Path) -> Iterator[State]:
    fd = os.open(directory / "state.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = read(directory)
        before = state.model_dump_json()
        yield state
        after = state.model_dump_json().encode()
        if before.encode() == after and (directory / "state.json").exists():
            return
        if len(after) > MAX_STATE or len(state.accounts) > MAX_ACCOUNTS:
            raise ReleaseNoticeError("release state exceeds limit")
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as file:
            try:
                file.write(after)
                file.flush()
                os.fsync(file.fileno())
                os.replace(file.name, directory / "state.json")
                dir_fd = os.open(directory, os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            finally:
                Path(file.name).unlink(missing_ok=True)


def observe(state: State, running: str | None) -> None:
    """First observed version establishes a baseline. Never celebrate a rollback."""
    if version_parts(running) is None:
        return
    if state.highest_version is None:
        state.highest_version = running
    elif newer(running, state.highest_version):
        state.highest_version = running
        state.updated_version = running


def display(state: State, principal: UUID, running: str | None, now: int,
            *, host_enabled: bool, configured: bool = True) -> dict[str, object]:
    enabled = configured and host_enabled and state.enabled
    checked = state.successful_at is not None and 0 <= now - state.successful_at <= FRESHNESS
    latest = state.latest_version
    ack = state.accounts.get(account_key(principal), Acknowledged())
    avail = latest if (enabled and checked and newer(latest, running)
                       and (ack.available is None or newer(latest, ack.available))) else None
    installed = running if (configured and running is not None and running == state.updated_version
                            and (ack.installed is None or newer(running, ack.installed))) else None
    kind, summary = release_classification(running)
    if not configured:
        phase = "not_configured"
    elif not host_enabled:
        phase = "deployment_disabled"
    elif not state.enabled:
        phase = "disabled"
    elif version_parts(running) is None:
        phase = "version_unknown"
    elif not checked:
        phase = "unavailable" if state.result == "failed" or state.successful_at is not None else "pending"
    elif state.result == "failed":
        phase = "stale"
    else:
        phase = "available" if newer(latest, running) else "current"
    return {
        "configured": configured, "can_configure": configured and host_enabled,
        "enabled": enabled, "phase": phase, "running_version": running,
        "latest_version": latest, "last_checked_at": (
            datetime.fromtimestamp(state.successful_at, UTC).isoformat()
            if state.successful_at is not None else None
        ), "available_notice": avail, "installed_notice": installed,
        "release_kind": kind, "release_summary": summary, "interactive_demo": False,
    }


def status(directory: Path | None, principal: UUID, running: str | None, now: int,
           *, host_enabled: bool) -> dict[str, object]:
    if directory is None:
        return display(State(), principal, running, now, host_enabled=False, configured=False)
    with edit(directory) as state:
        observe(state, running)
        return display(state, principal, running, now, host_enabled=host_enabled)


def configure(directory: Path, principal: UUID, running: str | None, now: int,
              *, enabled: bool, host_enabled: bool) -> dict[str, object]:
    if not host_enabled:
        raise ReleaseNoticeError("release check disabled by deployment")
    with edit(directory) as state:
        observe(state, running)
        state.enabled = enabled
        return display(state, principal, running, now, host_enabled=host_enabled)


def dismiss(directory: Path, principal: UUID, running: str | None, now: int,
            notice: DismissNotice, *, host_enabled: bool) -> dict[str, object]:
    with edit(directory) as state:
        observe(state, running)
        current = display(state, principal, running, now, host_enabled=host_enabled)
        key = account_key(principal)
        ack = state.accounts.get(key, Acknowledged())
        previous = ack.available if notice.kind == "available" else ack.installed
        if previous == notice.version:
            return current  # idempotent concurrent/retried dismissal
        if current[f"{notice.kind}_notice"] != notice.version:
            raise ReleaseNoticeError("release notice changed")
        if key not in state.accounts and len(state.accounts) >= MAX_ACCOUNTS:
            raise ReleaseNoticeError("release notice account limit")
        if notice.kind == "available":
            ack.available = notice.version
        else:
            ack.installed = notice.version
        state.accounts[key] = ack
        return display(state, principal, running, now, host_enabled=host_enabled)


def latest_stable(client: httpx.Client) -> str:
    """Fetch GitHub's latest stable release; no auth, redirects, local version or notes."""
    deadline = time.monotonic() + 15
    with client.stream("GET", API_URL, headers={
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2026-03-10",
        "User-Agent": "Beacon-release-check", "Accept-Encoding": "identity",
    }) as response:
        response.raise_for_status()
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ReleaseNoticeError("unexpected release response encoding")
        body = bytearray()
        for chunk in response.iter_bytes():
            body.extend(chunk)
            if len(body) > MAX_RESPONSE or time.monotonic() > deadline:
                raise ReleaseNoticeError("release response limit")
    payload = json.loads(body)
    if (not isinstance(payload, dict) or payload.get("draft") is not False
        or payload.get("prerelease") is not False):
        raise ReleaseNoticeError("not a stable release")
    tag = payload.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("v") or version_parts(tag[1:]) is None:
        raise ReleaseNoticeError("invalid release tag")
    return tag[1:]


def fetch_latest() -> str:
    with httpx.Client(timeout=httpx.Timeout(5.0), follow_redirects=False, trust_env=False) as client:
        return latest_stable(client)


def check_once(directory: Path, running: str | None, now: int, *, host_enabled: bool,
               fetch: Callable[[], str] = fetch_latest) -> None:
    """Claim before network access, so concurrent starts and failures honor the daily limit."""
    with edit(directory) as state:
        observe(state, running)
        if (not host_enabled or not state.enabled or version_parts(running) is None
            or (state.attempted_at is not None and now - state.attempted_at < INTERVAL)):
            return
        state.attempted_at = now
        state.result = "checking"
    try:
        latest = fetch()
        if version_parts(latest) is None:
            raise ReleaseNoticeError("invalid release version")
    except (httpx.HTTPError, OSError, ValueError):
        latest = None
    with edit(directory) as state:
        if state.attempted_at != now or not state.enabled or not host_enabled:
            return
        state.result = "success" if latest is not None else "failed"
        if latest is not None:
            state.latest_version = latest
            state.successful_at = now


def worker(directory: Path, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            check_once(directory, build_info.running_version(), int(time.time()),
                       host_enabled=host_allows_check())
        except (OSError, ValueError, OverflowError):
            # Local state and network errors must not affect login or advisory operations.
            LOG.warning("Release notice check unavailable; no release was applied.")
        stop.wait(POLL_INTERVAL)
