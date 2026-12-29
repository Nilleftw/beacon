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
from beacon.vendor_modules import native_available, projected_product_generation, projection_directory
from beacon.vendor_products import NATIVE_CATALOG_PRODUCTS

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
    product_generation: Callable[[], int | None] | None = None,
) -> None:
    with (directory / "worker.lock").open("a") as leader:
        # A second replica/restart must not run a concurrent outbound refresh.
        fcntl.flock(leader, fcntl.LOCK_EX)
        with edit(directory) as state:
            # Shared legacy poller still supports independent KEV settings.
            # Native catalog callers always provide a product-policy callback;
            # old preference fields are then retained but never read or changed.
            if product_generation is None:
                state.setdefault("enabled", enabled_by_default)
            if state.get("started") is not None:
                state.update({"started": None, "finished": clock(), "result": "interrupted"})
        previously_selected = None
        while True:
            now = clock()
            with edit(directory) as state:
                state["heartbeat"] = now
                finished = state.get("finished")
                due = finished is None or now - finished >= interval
                allowed = finished is None or now - finished >= COOLDOWN
                if product_generation is not None:
                    generation = product_generation() if module_enabled() else None
                    selected = generation is not None  # generation zero is a valid selection
                    if selected and (state.get("catalog_generation") != generation
                                     or not state.get("catalog_selected")):
                        state["requested"] = True
                    if generation is not None:
                        state["catalog_generation"] = generation
                    state["catalog_selected"] = selected
                    should_run = selected and allowed and (due or state.get("requested", False))
                else:
                    selected = module_enabled()
                    if selected and previously_selected is False:
                        state["requested"] = True
                    previously_selected = selected
                    should_run = (selected and allowed and state.get("enabled", True)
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
                    "interval": REFRESH_INTERVAL, "label": PRODUCTS[key].name,
                    "product_generation": partial(projected_product_generation,
                        PRODUCTS[key].vendor.lower(), NATIVE_CATALOG_PRODUCTS[key]),
                },
                daemon=True,
            ).start()
        poll(directory, refresh_once,
             product_generation=partial(projected_product_generation, "fortinet", "fortios"))
    elif projection_directory() is None and native_available():
        # Explicit standalone use; a managed deployment missing its catalog
        # directory or an offline worker must never bypass the source gate.
        run(refresh_once)
