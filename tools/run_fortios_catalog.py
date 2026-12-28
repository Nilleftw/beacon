"""Periodic release-metadata refresh for deployments without systemd."""

import fcntl
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from functools import partial
from pathlib import Path

from beacon.fortios_sync import COOLDOWN, configured_directory, edit
from beacon.vendor_modules import projected_enabled

REFRESH_INTERVAL = 6 * 60 * 60
REFRESH_TIMEOUT = 30 * 60


def run(
    refresh: Callable[[], object],
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> None:
    while True:
        started = monotonic()
        try:
            refresh()
        except (OSError, subprocess.SubprocessError) as exc:
            print(
                f"FortiOS catalog refresh failed ({type(exc).__name__}); retained verified data.",
                flush=True,
            )
        sleep(max(0, REFRESH_INTERVAL - (monotonic() - started)))


def refresh_once() -> None:
    subprocess.run(
        [sys.executable, "-m", "beacon.fortios_releases"],
        check=True,
        timeout=REFRESH_TIMEOUT,
    )


def poll(
    directory: Path, refresh: Callable[[], object],
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time, *,
    interval: int = REFRESH_INTERVAL,
    enabled_by_default: bool = True,
    label: str = "FortiOS catalog",
    module_enabled: Callable[[], bool] = lambda: True,
) -> None:
    with (directory / "worker.lock").open("a") as leader:
        # A second replica/restart must not run a concurrent outbound refresh.
        fcntl.flock(leader, fcntl.LOCK_EX)
        with edit(directory) as state:
            state.setdefault("enabled", enabled_by_default)
            if state.get("started") is not None:
                state.update({"started": None, "finished": clock(), "result": "interrupted"})
        while True:
            now = clock()
            with edit(directory) as state:
                state["heartbeat"] = now
                finished = state.get("finished")
                due = finished is None or now - finished >= interval
                allowed = finished is None or now - finished >= COOLDOWN
                should_run = (module_enabled() and allowed and state.get("enabled", True)
                              and (due or state.get("requested", False)))
                if should_run:
                    state.update({"started": now, "requested": False})
            if should_run:
                result = "success"
                try:
                    refresh()
                except (OSError, subprocess.SubprocessError) as exc:
                    result = "failed"
                    print(f"{label} refresh failed ({type(exc).__name__}); retained verified data.",
                          flush=True)
                now = clock()
                with edit(directory) as state:
                    state.update({"started": None, "finished": now, "result": result, "heartbeat": now})
                    if result == "success":
                        state["last_success"] = now
            sleep(10)


def _product_refresh(key: str, directory: Path) -> None:
    subprocess.run(
        [sys.executable, "-m", "tools.run_product_catalog_once", key, str(directory)],
        check=True, timeout=REFRESH_TIMEOUT,
    )


if __name__ == "__main__":
    directory = configured_directory()
    if directory is not None:
        from beacon.product_releases import PRODUCTS, directories

        for key, product_directory in directories().items():
            product_directory.mkdir(mode=0o700, exist_ok=True)
            threading.Thread(
                target=poll, args=(product_directory, partial(_product_refresh, key, product_directory)),
                kwargs={
                    "interval": REFRESH_INTERVAL, "enabled_by_default": False, "label": PRODUCTS[key].name,
                    "module_enabled": partial(projected_enabled, PRODUCTS[key].vendor.lower()),
                },
                daemon=True,
            ).start()
        poll(directory, refresh_once, module_enabled=partial(projected_enabled, "fortinet"))
    else:
        run(refresh_once)
