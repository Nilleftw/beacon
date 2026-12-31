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
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid5

from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import SQLAlchemyError

NATIVE = frozenset({"fortinet", "cisco", "microsoft"})
ARCHIVE = frozenset({"palo_alto", "ubiquiti", "juniper", "mikrotik"})
DIRECT = frozenset({"hpe", "netgate"})
PUBLIC = ARCHIVE | DIRECT
POLL_SECONDS = 5
PROJECTION_TTL = 30
LOG = logging.getLogger(__name__)


def module_audit_id(vendor: str) -> UUID:
    if vendor not in NATIVE | PUBLIC:
        raise ValueError("Unknown vendor module")
    return uuid5(NAMESPACE_URL, "beacon:vendor-module:" + vendor)


def archive_configured() -> bool:
    return os.environ.get("BEACON_VENDOR_MODULES_ARCHIVE") == "1"


def archive_auto_configured() -> bool:
    return archive_configured() and os.environ.get("BEACON_CVE_ARCHIVE_MODE") == "auto"


def archive_available() -> bool:
    return os.environ.get("BEACON_CVE_ARCHIVE_AVAILABLE", "1") == "1"


def archive_catalog_visible() -> bool:
    return archive_configured() or os.environ.get("BEACON_CVE_LIST_LAB") == "1"


def native_available() -> bool:
    return os.environ.get("BEACON_VENDOR_MODULES_NATIVE_AVAILABLE", "1") == "1"


def archive_recovery_audit_id() -> UUID:
    return uuid5(NAMESPACE_URL, "beacon:cve-archive:full-resync")


def archive_download_status(connection: Connection) -> dict[str, object] | None:
    if not archive_auto_configured():
        return None
    row = (
        connection.execute(
            text("""
        SELECT state,checked_at,last_success_at,release_tag,published_at,
            git_commit,git_tree,git_cache,recovery_requested,recovery_completed,error_code
        FROM cve_archive_download WHERE singleton
    """)
        )
        .mappings()
        .one()
    )
    active = bool(
        connection.scalar(
            text("SELECT EXISTS (SELECT FROM cve_selection WHERE enabled AND vendor=ANY(:vendors))"),
            {"vendors": sorted(ARCHIVE)},
        )
    )
    # A parser cannot attribute an unreadable record to any one vendor. Report
    # the union once, including retained warnings until active cursors catch up.
    parse_failures = connection.scalar(text("""
        SELECT greatest(
            (SELECT count(DISTINCT failure.value)
             FROM cve_selection s CROSS JOIN LATERAL jsonb_array_elements_text(
                s.archive_git_parse_failures) AS failure(value)
             WHERE s.enabled AND s.vendor=ANY(:vendors)),
            coalesce((SELECT max(coalesce(s.archive_baseline_failures,0)+
                coalesce(s.archive_delta_failures,0)) FROM cve_selection s
                WHERE s.enabled AND s.vendor=ANY(:vendors) AND s.archive_git_commit IS NULL),0))
    """), {"vendors": sorted(ARCHIVE)})
    # At most ten validated public CVE IDs; no vendor attribution or raw
    # parser exception text is exposed. Older archive formats only have counts.
    failure_ids = connection.execute(text("""
        SELECT DISTINCT failure.value
        FROM cve_selection s CROSS JOIN LATERAL
            jsonb_array_elements_text(s.archive_git_parse_failures) AS failure(value)
        WHERE s.enabled AND s.vendor=ANY(:vendors)
            AND length(failure.value) <= 32
            AND failure.value ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
        ORDER BY failure.value LIMIT 10
    """), {"vendors": sorted(ARCHIVE)}).scalars().all() if parse_failures else []
    recovery_pending = row["recovery_requested"] > row["recovery_completed"]
    status = row["state"]
    if not archive_available():
        status = "disabled"
    elif not active:
        status = "paused"
    elif status in {"paused", "idle"} or (status == "success" and
            (not row["git_commit"] or recovery_pending)):
        status = "pending"
    elif status in {"success", "syncing"}:
        now = datetime.now(UTC)
        # A Git head can legitimately be old when the upstream has no updates.
        # A successful recent check, not the age of that commit, establishes freshness.
        if ((row["published_at"] is not None and row["published_at"] - now > timedelta(minutes=10))
                or (row["checked_at"] is not None and now - row["checked_at"] > timedelta(minutes=45))):
            status = "stale"
    return {"state": status, "checked_at": row["checked_at"], "last_success_at": row["last_success_at"],
            "release_tag": row["release_tag"], "published_at": row["published_at"],
            "git_commit": row["git_commit"], "git_tree": row["git_tree"],
            "recovery_pending": recovery_pending, "error_code": row["error_code"],
            "parse_failures": int(parse_failures or 0),
            **({"parse_failure_ids": list(failure_ids)} if failure_ids else {})}


def initial_selection(value: str, *, archive: bool) -> frozenset[str] | None:
    """An omitted setting keeps defaults; 'none' is an explicit empty selection."""
    if not value.strip():
        return None
    if value.strip() == "none":
        return frozenset()
    selected = frozenset(part.strip() for part in value.split(","))
    allowed = NATIVE | (PUBLIC if archive else frozenset())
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


def wait_interval(engine: Engine, vendor: str, seconds: int, *, years: int | None = None,
                  generation: int | None = None) -> None:
    deadline = time.monotonic() + seconds
    while (remaining := deadline - time.monotonic()) > 0:
        time.sleep(min(POLL_SECONDS, remaining))
        if not native_enabled(engine, vendor):
            return
        if years is not None or generation is not None:
            from beacon.source_settings import history_years
            from beacon.vendor_products import policy

            try:
                with engine.begin() as conn:
                    if years is not None and history_years(conn, fallback=years) != years:
                        return
                    if generation is not None and policy(conn, vendor).generation != generation:
                        return
            except SQLAlchemyError:
                return


def projection_directory() -> Path | None:
    value = os.environ.get("BEACON_RUNTIME_VENDOR_MODULES_DIR")
    return Path(value) if value else None


def publish(engine: Engine, directory: Path) -> None:
    """Only public module flags, product IDs and a freshness timestamp leave the DB boundary."""
    with (directory / "state.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with engine.begin() as connection:
            from beacon.vendor_products import all_policies

            state = native_state(connection)
            selected = all_policies(connection)
        if set(state) != NATIVE:
            raise ValueError("Incomplete native vendor module state")
        with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as file:
            try:
                json.dump({"at": time.time(), "enabled": state,
                           "native_catalog_available": native_available(), "products": {
                    v: None if selected[v].products is None else sorted(selected[v].products or ())
                    for v in NATIVE
                }, "generation": {v: selected[v].generation for v in NATIVE}}, file)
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
            value = json.loads(file.read(4096))
        age = (time.time() if now is None else now) - value["at"]
        enabled = value["enabled"][vendor]
        if 0 <= age < PROJECTION_TTL and isinstance(enabled, bool):
            return enabled
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        pass
    return None


def projected_enabled(vendor: str, *, now: float | None = None) -> bool:
    return projected_state(vendor, now=now) is True


def projected_product_enabled(vendor: str, product: str) -> bool:
    return projected_product_generation(vendor, product) is not None


def projected_product_generation(vendor: str, product: str) -> int | None:
    selection = projected_catalog_selection(vendor)
    if selection is None:
        return None
    products, generation = selection
    return generation if products is None or product in products else None


def projected_catalog_selection(vendor: str) -> tuple[frozenset[str] | None, int] | None:
    # One atomic projection read supplies both the source gate and generation.
    # Missing, stale, offline or excluded projections cannot start requests.
    if vendor not in NATIVE or not native_available():
        return None
    directory = projection_directory()
    if directory is None:
        return None, 0
    try:
        with (directory / "state.json").open() as file:
            value = json.loads(file.read(4096))
        if not (0 <= time.time() - value["at"] < PROJECTION_TTL
                and value["native_catalog_available"] is True
                and value["enabled"][vendor] is True):
            return None
        selected = value["products"][vendor]
        generation = value["generation"][vendor]
        if type(generation) is not int or generation < 0:
            return None
        if selected is None:
            return None, generation
        if isinstance(selected, list) and all(isinstance(item, str) for item in selected):
            return frozenset(selected), generation
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        pass
    return None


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
