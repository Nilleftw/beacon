"""Installation-wide native feed policy and a non-sensitive egress-only projection."""

from __future__ import annotations

import fcntl
import json
import logging
import os
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid5

from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import SQLAlchemyError

NATIVE = frozenset({"fortinet", "cisco", "microsoft"})
ARCHIVE = frozenset({"palo_alto", "ubiquiti", "juniper"})
POLL_SECONDS = 5
PROJECTION_TTL = 30
LOG = logging.getLogger(__name__)


def module_audit_id(vendor: str) -> UUID:
    if vendor not in NATIVE | ARCHIVE:
        raise ValueError("Unknown vendor module")
    return uuid5(NAMESPACE_URL, "beacon:vendor-module:" + vendor)


def archive_configured() -> bool:
    return os.environ.get("BEACON_VENDOR_MODULES_ARCHIVE") == "1"


def archive_catalog_visible() -> bool:
    return archive_configured() or os.environ.get("BEACON_CVE_LIST_LAB") == "1"


def native_available() -> bool:
    return os.environ.get("BEACON_VENDOR_MODULES_NATIVE_AVAILABLE", "1") == "1"


def initial_selection(value: str, *, archive: bool) -> frozenset[str] | None:
    """An omitted setting keeps defaults; 'none' is an explicit empty selection."""
    if not value.strip():
        return None
    if value.strip() == "none":
        return frozenset()
    selected = frozenset(part.strip() for part in value.split(","))
    allowed = NATIVE | (ARCHIVE if archive else frozenset())
    if not selected <= allowed:
        raise ValueError("Invalid initial vendor modules for this deployment")
    return selected


def native_state(connection: Connection) -> dict[str, bool]:
    return dict(connection.execute(text("SELECT vendor,enabled FROM native_vendor_modules")).tuples().all())


def native_enabled(engine: Engine, vendor: str) -> bool:
    if vendor not in NATIVE:
        raise ValueError("Unknown native vendor")
    try:
        with engine.begin() as conn:
            return (
                conn.scalar(
                    text("SELECT enabled FROM native_vendor_modules WHERE vendor=:vendor"),
                    {"vendor": vendor},
                )
                is True
            )
    except SQLAlchemyError:
        # Never use a stale enabled value when the authoritative state is unavailable.
        return False


def wait_enabled(engine: Engine, vendor: str, *, once: bool = False) -> bool:
    while not native_enabled(engine, vendor):
        if once:
            return False
        time.sleep(POLL_SECONDS)
    return True


def wait_interval(engine: Engine, vendor: str, seconds: int) -> None:
    deadline = time.monotonic() + seconds
    while (remaining := deadline - time.monotonic()) > 0:
        time.sleep(min(POLL_SECONDS, remaining))
        if not native_enabled(engine, vendor):
            return


def projection_directory() -> Path | None:
    value = os.environ.get("BEACON_RUNTIME_VENDOR_MODULES_DIR")
    return Path(value) if value else None


def publish(engine: Engine, directory: Path) -> None:
    """Only three public on/off flags and a freshness timestamp leave the DB boundary."""
    with (directory / "state.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with engine.begin() as connection:
            state = native_state(connection)
        if set(state) != NATIVE:
            raise ValueError("Incomplete native vendor module state")
        with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as file:
            try:
                json.dump({"at": time.time(), "enabled": state}, file)
                file.flush()
                os.replace(file.name, directory / "state.json")
            finally:
                Path(file.name).unlink(missing_ok=True)


def projected_state(vendor: str, *, now: float | None = None) -> bool | None:
    if vendor not in NATIVE:
        raise ValueError("Unknown native vendor")
    directory = projection_directory()
    if directory is None:
        # Standalone commands outside the Compose module-managed deployment.
        return True
    try:
        with (directory / "state.json").open() as file:
            value = json.loads(file.read(1024))
        age = (time.time() if now is None else now) - value["at"]
        enabled = value["enabled"][vendor]
        if 0 <= age < PROJECTION_TTL and isinstance(enabled, bool):
            return enabled
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        pass
    return None


def projected_enabled(vendor: str, *, now: float | None = None) -> bool:
    return projected_state(vendor, now=now) is True


def publish_if_configured(engine: Engine) -> None:
    directory = projection_directory()
    if directory is not None:
        try:
            publish(engine, directory)
        except (OSError, ValueError, SQLAlchemyError) as exc:
            LOG.warning("Vendor module projection deferred: %s", type(exc).__name__)


@contextmanager
def projection_worker(engine: Engine) -> Iterator[None]:
    """Run within the existing authenticated web service; no new container or DB grant."""
    if projection_directory() is None:
        yield
        return
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            publish_if_configured(engine)
            stop.wait(POLL_SECONDS)

    thread = threading.Thread(target=loop, name="vendor-module-projection", daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(timeout=1)
