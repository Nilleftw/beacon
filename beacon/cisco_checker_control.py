"""Private persistent enable flag; credentials stay in the separate Checker worker."""

from __future__ import annotations

import fcntl
import json
import math
import os
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict, StrictBool

from beacon.cisco_first_fixed import cache_dir

HEARTBEAT_TTL = 120
VALID_WORKER_PHASES = {
    "disabled", "unconfigured", "invalid configuration", "waiting for fresh assessment",
    "idle", "active", "retry scheduled", "deferred", "vendor paused",
}


def configured_directory() -> Path | None:
    setting = os.environ.get("BEACON_RUNTIME_CISCO_CHECKER_DIR")
    return Path(setting) if setting else None


def credential_file() -> Path | None:
    directory = os.environ.get("BEACON_RUNTIME_CISCO_CHECKER_CREDENTIALS_DIR")
    if not directory or not Path(directory).is_dir():
        return None
    return Path(directory) / "credentials.json"


def store_credentials(path: Path, payload: object) -> None:
    if (not isinstance(payload, dict) or set(payload) != {"client_id", "client_secret"}
        or not all(isinstance(value, str) and 1 <= len(value) <= 1024
                   and value.isascii() and value.isprintable() and not any(str.isspace(c) for c in value)
                   for value in payload.values())):
        raise ValueError("invalid Checker credentials")
    encoded = json.dumps([payload["client_id"], payload["client_secret"]])
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            # NamedTemporaryFile is created with mode 0600. Never echo this content.
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def read_small(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as file:
            raw = file.read(4097)
        if len(raw) > 4096:
            return {}
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def legacy_enabled() -> bool:
    """Preserve pre-GUI opt-in for previously active Compose Checker workers only."""
    heartbeat = read_small(cache_dir() / "status")
    return heartbeat.get("legacy_enabled") is True or (
        "configured" not in heartbeat
        and heartbeat.get("at") is not None
        and heartbeat.get("state") in ("active", "idle", "waiting for fresh assessment", "retry scheduled")
    )


def enabled(directory: Path | None) -> bool:
    if directory is None or not directory.is_dir():
        return False
    flag = directory / "enabled.json"
    try:
        # Legacy fallback is only for a genuinely absent flag. Corrupt or
        # unreadable explicit settings fail closed instead of restoring egress.
        flag.lstat()
    except FileNotFoundError:
        return legacy_enabled()
    except OSError:
        return False
    return read_small(flag).get("enabled") is True


def _timestamp(value: object, now: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not 0 < value <= now or not math.isfinite(value):
        return None
    return float(value)


def status(directory: Path | None, now: float) -> dict[str, object]:
    directory_ready = directory is not None and directory.is_dir()
    requested = enabled(directory) if directory_ready else False
    heartbeat = read_small(cache_dir() / "status")
    success = read_small(cache_dir() / "success")
    at = _timestamp(heartbeat.get("at"), now)
    fresh = at is not None and now - at < HEARTBEAT_TTL
    configured = fresh and heartbeat.get("configured") is True
    is_on = bool(configured and requested)
    observed = heartbeat.get("state")
    if not directory_ready:
        phase = "not_configured"
    elif not fresh:
        phase = "unavailable"
    elif not configured:
        phase = "unconfigured"
    elif not requested:
        phase = "disabled"
    elif not isinstance(observed, str) or observed not in VALID_WORKER_PHASES:
        phase = "unavailable"
    elif observed == "disabled":
        phase = "starting"
    else:
        phase = observed
    success_at = _timestamp(success.get("at"), now)
    confirmed = success.get("confirmed")
    return {
        "enabled": is_on,
        "requested": requested,
        "can_enable": bool(directory_ready and configured),
        "can_disable": bool(directory_ready and requested),
        "phase": phase,
        "last_lookup_at": datetime.fromtimestamp(success_at, UTC).isoformat() if success_at else None,
        "last_lookup_confirmed": confirmed if success_at and isinstance(confirmed, bool) else None,
    }


def set_enabled(directory: Path, value: bool, now: float) -> dict[str, object]:
    with (directory / "enabled.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if value and not status(directory, now)["can_enable"]:
            raise ValueError("Checker is not provisioned")
        with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as file:
            try:
                json.dump({"enabled": value}, file)
                file.flush()
                os.fsync(file.fileno())
                os.replace(file.name, directory / "enabled.json")
            finally:
                Path(file.name).unlink(missing_ok=True)
        return status(directory, now)


class CheckerEnabled(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool


def install_routes(
    app: FastAPI, read_scope: Callable[[Request], object], operator_scope: Callable[[Request], object],
    can_manage: Callable[[Request], bool],
    module_paused: Callable[[], bool] = lambda: False,
) -> None:
    """Callers supply the existing authenticated read and Operator+CSRF guards."""
    def controls(operator: bool) -> dict[str, object]:
        file = credential_file() if operator else None
        state = status(configured_directory(), time.time())
        if module_paused():
            state["phase"] = "vendor paused"
        return {
            **state,
            "can_manage": operator,
            "can_configure": file is not None,
            "credentials_saved": bool(file and file.is_file()),
        }

    @app.get("/api/cisco-checker")
    def checker_status(request: Request) -> dict[str, object]:
        read_scope(request)
        return controls(can_manage(request))

    @app.put("/api/cisco-checker/credentials", status_code=201)
    async def checker_credentials(request: Request) -> dict[str, object]:
        operator_scope(request)
        file = credential_file()
        if file is None:
            raise HTTPException(503, detail={"code": "CISCO_CHECKER_UNAVAILABLE"})
        if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/json":
            raise HTTPException(415, detail={"code": "CONTENT_TYPE_DENIED"})
        raw = bytearray()
        try:
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 4096:
                    raise HTTPException(413, detail={"code": "CISCO_CHECKER_CREDENTIALS_TOO_LARGE"})
                raw.extend(chunk)
            store_credentials(file, json.loads(raw))
        except (ValueError, RecursionError):
            raise HTTPException(422, detail={"code": "CISCO_CHECKER_INVALID_CREDENTIALS"}) from None
        except OSError:
            raise HTTPException(503, detail={"code": "CISCO_CHECKER_UNAVAILABLE"}) from None
        return controls(True)

    @app.put("/api/cisco-checker")
    def checker_toggle(request: Request, body: CheckerEnabled) -> dict[str, object]:
        operator_scope(request)
        directory = configured_directory()
        if directory is None:
            raise HTTPException(status_code=503, detail={"code": "CISCO_CHECKER_UNAVAILABLE"})
        try:
            set_enabled(directory, body.enabled, time.time())
            return controls(True)
        except ValueError:
            raise HTTPException(status_code=409, detail={"code": "CISCO_CHECKER_UNCONFIGURED"}) from None
        except OSError:
            raise HTTPException(status_code=503, detail={"code": "CISCO_CHECKER_UNAVAILABLE"}) from None
