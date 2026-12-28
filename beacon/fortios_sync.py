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


def selection_opted_out(state: State) -> bool:
    """Preserve explicit Off and conservatively infer legacy Off after a run."""
    return state.get("operator_override") is False or (
        "operator_override" not in state and not state.get("enabled", True) and "finished" in state
    )


def status(state: State, now: float) -> dict[str, object]:
    started = state.get("started")
    running = started is not None and 0 <= now - started < RUN_TTL
    heartbeat = state.get("heartbeat")
    online = running or (heartbeat is not None and 0 <= now - heartbeat < HEARTBEAT_TTL)
    finished = state.get("finished")
    enabled = state.get("enabled", True)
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


def request_refresh(directory: Path, now: float) -> dict[str, object]:
    with edit(directory) as state:
        current = status(state, now)
        if current["phase"] != "ready":
            return current
        state["requested"] = True
        return status(state, now)


def configure(directory: Path, enabled: bool, now: float) -> dict[str, object]:
    with edit(directory) as state:
        state["enabled"] = enabled
        state["operator_override"] = enabled
        if not enabled:
            state["requested"] = False
        return status(state, now)
