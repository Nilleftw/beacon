"""One bounded request slot shared only by the API and the FortiOS worker."""

import fcntl
import json
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict

COOLDOWN = 5 * 60
HEARTBEAT_TTL = 60
RUN_TTL = 31 * 60


class State(TypedDict, total=False):
    enabled: bool
    heartbeat: float
    requested: bool
    started: float | None
    finished: float
    result: str
    last_success: float
    operator_override: bool
    product_generation: int
    catalog_generation: int
    catalog_selected: bool


def configured_directory() -> Path | None:
    setting = os.environ.get("BEACON_RUNTIME_FORTIOS_SYNC_DIR")
    return Path(setting) if setting else None


def read(directory: Path | None) -> State:
    if directory is not None:
        try:
            with (directory / "state.json").open() as file:
                return json.load(file)  # type: ignore[no-any-return]
        except FileNotFoundError:
            pass
    return {}


@contextmanager
def edit(directory: Path) -> Iterator[State]:
    with (directory / "state.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = read(directory)
        before = state.copy()
        yield state
        if before == state:
            return
        with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as file:
            try:
                json.dump(state, file)
                file.flush()
                os.replace(file.name, directory / "state.json")
            finally:
                Path(file.name).unlink(missing_ok=True)


def status(state: State, now: float, *, effective_enabled: bool | None = None) -> dict[str, object]:
    started = state.get("started")
    running = started is not None and 0 <= now - started < RUN_TTL
    heartbeat = state.get("heartbeat")
    online = running or (heartbeat is not None and 0 <= now - heartbeat < HEARTBEAT_TTL)
    finished = state.get("finished")
    enabled = state.get("enabled", True) if effective_enabled is None else effective_enabled
    phase = (
        "disabled" if not enabled else "unavailable" if not online else "running" if running else
        "queued" if state.get("requested") else
        "cooldown" if finished is not None and now - finished < COOLDOWN else "ready"
    )

    def iso(value: float | None) -> str | None:
        return None if value is None else datetime.fromtimestamp(value, UTC).isoformat()

    return {
        "phase": phase,
        "enabled": enabled,
        "running": running,
        "last_result": state.get("result"),
        "last_finished_at": iso(finished),
        "last_success_at": iso(state.get("last_success")),
    }


def catalog_status(
    state: State, now: float, generation: int, *, paused: bool, excluded: bool,
    available: bool, configured: bool,
) -> dict[str, object]:
    """Native catalog state, deriving activation exclusively from source policy."""
    enabled = available and configured and not paused and not excluded
    actual = status(state, now, effective_enabled=enabled)
    if paused:
        actual["phase"] = "paused"
    elif not available:
        actual["phase"] = "unavailable"
    elif excluded:
        actual["phase"] = "excluded"
    elif not configured:
        actual["phase"] = "not_configured"
    elif actual["phase"] in {"ready", "cooldown"} and (
        state.get("catalog_generation") != generation or not state.get("catalog_selected")
    ):
        actual["phase"] = "queued"
    return actual


def request_refresh(
    directory: Path, now: float, *, effective_enabled: bool | None = None,
) -> dict[str, object]:
    with edit(directory) as state:
        current = status(state, now, effective_enabled=effective_enabled)
        if current["phase"] != "ready":
            return current
        state["requested"] = True
        return status(state, now, effective_enabled=effective_enabled)


def configure(directory: Path, enabled: bool, now: float) -> dict[str, object]:
    with edit(directory) as state:
        state["enabled"] = enabled
        state["operator_override"] = enabled
        if not enabled:
            state["requested"] = False
        return status(state, now)
