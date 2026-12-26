"""Private, installation-wide SMTP relay configuration managed by Operators."""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import cast
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request
from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from beacon.smtp_delivery import SMTPConfigurationError, SMTPSettings, TLSMode, _relay_host, valid_mailbox

MAX_BYTES = 8192
ENV_PATH = "BEACON_RUNTIME_SMTP_SETTINGS_DIR"
FILENAME = "settings.json"


def _validated(data: dict[str, object]) -> tuple[bool, SMTPSettings]:
    if set(data) != {"enabled", "host", "port", "tls", "sender", "username", "password"}:
        raise SMTPConfigurationError("SMTP_INVALID_SETTINGS")
    enabled, host, port, tls, sender, username, password = (
        data[key] for key in ("enabled", "host", "port", "tls", "sender", "username", "password")
    )
    if not (
        isinstance(enabled, bool) and isinstance(host, str) and _relay_host(host)
        and isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
        and isinstance(tls, str) and tls in {"starttls", "implicit"}
        and isinstance(sender, str) and valid_mailbox(sender)
        and isinstance(username, str) and len(username) <= 256
        and all(33 <= ord(char) <= 126 for char in username)
        and isinstance(password, str) and len(password) <= 1024
        and all(32 <= ord(char) <= 126 for char in password) and bool(username) == bool(password)
    ):
        raise SMTPConfigurationError("SMTP_INVALID_SETTINGS")
    return enabled, SMTPSettings(host, port, cast(TLSMode, tls), sender, username, password)


def _path(env: Mapping[str, str]) -> Path | None:
    value = env.get(ENV_PATH)
    if not value:
        return None
    directory = Path(value)
    if not directory.is_absolute() or not directory.is_dir():
        raise SMTPConfigurationError("SMTP_SETTINGS_UNAVAILABLE")
    return directory / FILENAME


def read_config(path: Path | None) -> tuple[bool, SMTPSettings] | None:
    if path is None:
        return None
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError
        return _validated(data)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        raise SMTPConfigurationError("SMTP_SETTINGS_UNAVAILABLE") from None


def load_smtp_settings(env: Mapping[str, str]) -> SMTPSettings | None:
    stored = read_config(_path(env))
    if stored is None:
        return SMTPSettings.from_env(env)
    enabled, settings = stored
    return settings if enabled else None


def load_gui_smtp_settings(env: Mapping[str, str]) -> SMTPSettings | None:
    """Recovery auto mode uses an explicitly enabled GUI relay, not env fallback."""
    stored = read_config(_path(env))
    return stored[1] if stored and stored[0] else None


def _write(path: Path, data: dict[str, object]) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="wb", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(json.dumps(data).encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


@contextmanager
def _save_lock(path: Path) -> Iterator[None]:
    # The lock file is private, not part of backup configuration or SMTP data.
    fd = os.open(path.parent / ".save.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _save(data: dict[str, object], audit: Callable[[str, UUID], None]) -> dict[str, object]:
    path = _path(os.environ)
    if path is None:
        raise OSError
    with _save_lock(path):
        previous = read_config(path)
        if "password" not in data:
            data["password"] = ""
            if previous and data.get("username"):
                old = previous[1]
                if (data.get("host"), data.get("port"), data.get("tls"), data.get("username")) == (
                    old.host, old.port, old.tls, old.username,
                ):
                    data["password"] = old.password
        candidate = _validated(data)
        if candidate == previous:
            return _status(path, True)
        operation = uuid4()
        # Commit a secret-free, actor-attributed intent before any file mutation.
        # PostgreSQL and the filesystem cannot be one atomic transaction. A crash
        # between replacement and outcome is visible as an unmatched request.
        audit("SMTP_SETTINGS_CHANGE_REQUESTED", operation)
        try:
            _write(path, data)
        except OSError:
            audit("SMTP_SETTINGS_CHANGE_FAILED", operation)
            raise
        audit("SMTP_SETTINGS_CHANGED", operation)
        return _status(path, True)


def diagnostic_worker_ready() -> bool | None:
    directory = os.environ.get("BEACON_RUNTIME_SMTP_HEARTBEAT_DIR")
    if not directory:  # Older deployments have no heartbeat volume.
        return None
    try:
        return 0 <= time.time() - (Path(directory) / "ready").stat().st_mtime < 45
    except OSError:
        return False


def _status(path: Path | None, operator: bool) -> dict[str, object]:
    stored = read_config(path)
    response: dict[str, object] = {"managed": path is not None, "can_manage": operator and path is not None}
    if operator:
        response["worker_ready"] = diagnostic_worker_ready()
        response["can_manage_alerts"] = True
    if stored is None:
        return {**response, "source": "deployment"}
    enabled, config = stored
    response.update(source="settings", enabled=enabled)
    if operator:
        response.update(host=config.host, port=config.port, tls=config.tls,
                        sender=config.sender, username=config.username, secret_set=bool(config.password))
    return response


async def _body(request: Request) -> dict[str, object]:
    raw = bytearray()
    try:
        async for part in request.stream():
            if len(raw) + len(part) > MAX_BYTES:
                raise ValueError
            raw.extend(part)
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError
        return data
    except (ValueError, RecursionError):
        raise HTTPException(422, detail={"code": "SMTP_INVALID_SETTINGS"}) from None


def install_routes(
    app: FastAPI, engine: Engine, can_manage: Callable[[Request], bool],
    require_operator: Callable[[Request], None],
    audit_writer: Callable[[Request], Callable[[str, UUID], None]],
) -> None:
    @app.get("/api/settings/smtp")
    def smtp_status(request: Request) -> dict[str, object]:
        operator = can_manage(request)
        try:
            return _status(_path(os.environ), operator)
        except SMTPConfigurationError:
            raise HTTPException(503, detail={"code": "SMTP_SETTINGS_UNAVAILABLE"}) from None

    @app.put("/api/settings/smtp")
    async def save_smtp(request: Request) -> dict[str, object]:
        require_operator(request)
        audit = audit_writer(request)
        data = await _body(request)
        try:
            return await run_in_threadpool(_save, data, audit)
        except SMTPConfigurationError as exc:
            status = 503 if str(exc) == "SMTP_SETTINGS_UNAVAILABLE" else 422
            raise HTTPException(status, detail={"code": str(exc)}) from None
        except (OSError, SQLAlchemyError):
            raise HTTPException(503, detail={"code": "SMTP_SETTINGS_UNAVAILABLE"}) from None


    @app.post("/api/settings/smtp/test", status_code=202)
    async def request_test(request: Request) -> dict[str, object]:
        require_operator(request)
        data = await _body(request)
        recipient, message_id = data.get("recipient"), data.get("id")
        kind = data.get("kind", "smtp")
        if (set(data) - {"recipient", "id", "kind"} or kind not in ("smtp", "notification")
                or not isinstance(recipient, str)
                or not valid_mailbox(recipient) or not isinstance(message_id, str)):
            raise HTTPException(422, detail={"code": "SMTP_INVALID_RECIPIENT"})
        try:
            key = UUID(message_id)
            config = read_config(_path(os.environ))
            if config is None or not config[0]:
                raise HTTPException(409, detail={"code": "SMTP_ENABLE_FIRST"})
        except ValueError:
            raise HTTPException(422, detail={"code": "SMTP_INVALID_TEST"}) from None
        if diagnostic_worker_ready() is False:
            raise HTTPException(503, detail={"code": "SMTP_WORKER_UNAVAILABLE"})
        with engine.begin() as conn:
            function = ("request_notification_test" if kind == "notification" else "request_smtp_test")
            status = conn.scalar(text(f"SELECT public.{function}(:key, :recipient)"),
                                 {"key": key, "recipient": recipient})
        if status != "QUEUED":
            raise HTTPException(429, detail={"code": "SMTP_TEST_THROTTLED"})
        return {"id": key, "status": "QUEUED"}

    @app.get("/api/settings/smtp/test/{key}")
    def test_status(key: UUID, request: Request) -> dict[str, object]:
        if not can_manage(request):
            raise PermissionError("Operator required")
        with engine.connect() as conn:
            status = conn.scalar(text("SELECT public.smtp_test_status(:key)"), {"key": key})
        if status is None:
            raise HTTPException(404, detail={"code": "SMTP_TEST_NOT_FOUND"})
        return {"status": status}
