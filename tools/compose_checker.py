"""Private, one-way handoff between the offline evaluator and the Cisco client."""

from __future__ import annotations

import json
import logging
import sys
import time
from collections.abc import Iterator
from dataclasses import asdict
from datetime import UTC, datetime
from itertools import islice
from pathlib import Path

import httpx
from sqlalchemy import Engine, create_engine

from beacon.cisco_checker import Checker
from beacon.cisco_checker_control import (
    configured_directory,
    credential_file,
    enabled,
    legacy_enabled,
    read_small,
)
from beacon.cisco_first_fixed import Scope, cache_dir
from beacon.production_guard import verify_production_database
from beacon.vendor_modules import native_enabled, projected_enabled, projected_state
from tools.run_cisco_checker import authorized_pending, consume, save
from tools.run_prod_worker import WorkerSettings

PLAN = Path("/var/lib/beacon/plan/scopes")
SECRET = Path("/run/beacon/beacon-cisco")
INTERVAL = 300


def publish(engine: Engine, settings: WorkerSettings) -> None:
    pending = authorized_pending(engine, settings, time.monotonic() + 45)
    fields = ("id", "status", "version", "current_release_date")
    rows = [(asdict(scope), {k: tracking.get(k) for k in fields})
            for scope, tracking in islice(pending, 8)]
    temporary = PLAN.with_suffix(".pending")
    temporary.write_text(json.dumps({"at": time.time(), "rows": rows}))
    temporary.replace(PLAN)




def _credentials() -> tuple[str, str] | None:
    try:
        saved = credential_file()
        try:
            if saved is not None:
                saved.lstat()
        except FileNotFoundError:
            saved = None
        path = saved if saved is not None else SECRET
        if not path.is_file():
            return None
        with path.open("rb") as stream:
            raw = stream.read(8193)
        if len(raw) > 8192:
            return None
        values = json.loads(raw)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(values, list) or len(values) != 2 or not all(
        isinstance(v, str) and v.strip() and len(v) <= 4096 for v in values
    ):
        return None
    return values[0], values[1]


def _cycle() -> tuple[str, bool]:
    values = _credentials()
    if values is None:
        return "unconfigured", False
    module = projected_state("cisco")
    if module is not True:
        return ("vendor paused" if module is False else "deferred"), True
    directory = configured_directory()
    if not enabled(directory):
        return "disabled", True
    root = cache_dir()
    if read_small(root / "retry").get("after", 0) > time.time():
        return "retry scheduled", True
    plan = read_small(PLAN)
    if not 0 <= time.time() - plan.get("at", 0) < 150:
        return "waiting for fresh assessment", True
    if not plan["rows"]:
        return "idle", True

    def candidates(end: float) -> Iterator[tuple[Scope, dict[str, object]]]:
        for scope, tracking in plan["rows"]:
            if not enabled(directory) or not projected_enabled("cisco"):
                return
            yield Scope(**scope), tracking

    if not enabled(directory) or not projected_enabled("cisco"):
        return "disabled", True

    with httpx.Client(trust_env=False, headers={"Accept-Encoding": "identity"}) as client:
        calls = consume(candidates, Checker(client, values), interval=INTERVAL)
    if read_small(root / "retry").get("after", 0) > time.time():
        return "retry scheduled", True
    if not enabled(directory):
        return "disabled", True
    return ("active" if calls else "idle"), True


def cycle() -> str:
    return _cycle()[0]


def status() -> str:
    root = cache_dir()
    heartbeat = read_small(root / "status")
    success = read_small(root / "success")
    state = heartbeat.get("state", "off or unconfigured")
    if heartbeat and not 0 <= time.time() - heartbeat["at"] < 120:
        state = "stale or stopped"
    last = "none recorded"
    if success:
        at = datetime.fromtimestamp(success["at"], UTC).isoformat(timespec="seconds")
        result = "fix confirmed" if success["confirmed"] else "fix not confirmed"
        last = f"{at} ({result})"
    return f"Cisco Software Checker — {state}. Last successful lookup — {last}."


def main() -> None:
    logging.disable(logging.CRITICAL)
    if sys.argv[1:] == ["checker-status"]:
        print(status())
    elif sys.argv[1:] == ["checker"]:
        while True:
            legacy = legacy_enabled()
            try:
                state, configured = _cycle()
            except (ValueError, PermissionError):
                state, configured = "invalid configuration", False
            except Exception:
                state, configured = "deferred", False
            save("status", {"state": state, "configured": configured, "at": time.time(),
                            "legacy_enabled": legacy})
            time.sleep(10)
    else:
        settings = WorkerSettings.from_env()
        engine = create_engine(
            settings.database_url, hide_parameters=True, pool_pre_ping=True,
            connect_args={"options": "-c default_transaction_read_only=on"},
        )
        verify_production_database(engine)
        next_publish = 0.0
        while True:
            now = time.monotonic()
            if not native_enabled(engine, "cisco") or not enabled(configured_directory()):
                next_publish = 0.0
            elif now >= next_publish:
                publish(engine, settings)
                next_publish = now + 60
            time.sleep(10)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Cisco Checker unavailable. Check configuration and storage.") from None
