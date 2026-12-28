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
from beacon.vendor_modules import projected_product_enabled, projected_product_generation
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
    product_generation: Callable[[], int | None] = lambda: None,
) -> None:
    with (directory / "worker.lock").open("a") as leader:
        # A second replica/restart must not run a concurrent outbound refresh.
        fcntl.flock(leader, fcntl.LOCK_EX)
        with edit(directory) as state:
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
                selected = module_enabled()
                generation = product_generation() if selected else None
                if generation and generation != state.get("product_generation"):
                    # Prior disabled catalogs with a completed run may have been
                    # deliberately stopped; preserve those legacy choices.
                    if "operator_override" not in state and not state["enabled"] and "finished" in state:
                        state["operator_override"] = False
                    if state.get("operator_override") is not False:
                        state.update({"enabled": True, "requested": True})
                    state["product_generation"] = generation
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
                    "interval": REFRESH_INTERVAL, "enabled_by_default": False, "label": PRODUCTS[key].name,
                    "module_enabled": partial(projected_product_enabled, PRODUCTS[key].vendor.lower(),
                                              NATIVE_CATALOG_PRODUCTS[key]),
                    "product_generation": partial(projected_product_generation,
                        PRODUCTS[key].vendor.lower(), NATIVE_CATALOG_PRODUCTS[key]),
                },
                daemon=True,
            ).start()
        poll(directory, refresh_once,
             module_enabled=partial(projected_product_enabled, "fortinet", "fortios"),
             product_generation=partial(projected_product_generation, "fortinet", "fortios"))
    else:
        run(refresh_once)
