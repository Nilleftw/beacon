"""Advance one bounded pass of the opt-in Fortinet historical catalog import."""

from __future__ import annotations

import fcntl
import json
import sqlite3
import time
from collections import Counter
from contextlib import closing
from datetime import UTC, date
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.error import HTTPError

from sqlalchemy import Engine

from beacon.fortinet_catalog import catalog_url, parse_catalog_page
from beacon.fortinet_history import backfill_historical
from beacon.source_sync import Fetcher, fetch_official, store_raw

MIN_REQUEST_INTERVAL = 1.0
MAX_BATCH = 50
MAX_REFRESH_ATTEMPTS = 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    database_identity TEXT NOT NULL,
    page INTEGER NOT NULL DEFAULT 1,
    products TEXT,
    total INTEGER,
    discovered INTEGER NOT NULL DEFAULT 0,
    next_request REAL NOT NULL DEFAULT 0,
    paused_until REAL NOT NULL DEFAULT 0,
    catalog_attempts INTEGER NOT NULL DEFAULT 0,
    catalog_error TEXT
);
CREATE TABLE IF NOT EXISTS items (
    advisory_id TEXT PRIMARY KEY,
    status TEXT,
    format TEXT,
    digest TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    retry_after REAL NOT NULL DEFAULT 0,
    error_stage TEXT,
    error_type TEXT
);
CREATE TABLE IF NOT EXISTS refresh (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    finished_at REAL
);
"""


def _retry_after(attempts: int) -> float:
    return time.time() + min(3600, 30 * (1 << min(attempts - 1, 7)))


def _read_retry_after(exc: HTTPError) -> float:
    value = str(exc.headers.get("Retry-After", "")).strip() if exc.headers is not None else ""
    now = time.time()
    if value.isascii() and value.isdigit() and len(value) <= 10:
        return now + max(30, int(value))
    if value:
        try:
            timestamp = parsedate_to_datetime(value)
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=UTC)
            return max(now + 30, timestamp.timestamp())
        except (ValueError, TypeError, OverflowError):
            pass
    return now + 60


def _paced_fetch(state: sqlite3.Connection, fetch: Fetcher) -> Fetcher:
    def request(url: str, kind: str) -> bytes:
        previous = state.execute("SELECT next_request FROM scan WHERE id = 1").fetchone()[0]
        time.sleep(max(0, previous - time.time()))
        with state:
            state.execute("UPDATE scan SET next_request = ? WHERE id = 1",
                          (time.time() + MIN_REQUEST_INTERVAL,))
        try:
            return fetch(url, kind)
        except HTTPError as exc:
            if exc.code == 429 or (exc.code == 503 and exc.headers and exc.headers.get("Retry-After")):
                with state:
                    state.execute("UPDATE scan SET paused_until = ? WHERE id = 1", (_read_retry_after(exc),))
            raise

    return request


def _discover(state: sqlite3.Connection, archive: Path, fetch: Fetcher, limit: int) -> None:
    for _ in range(limit):
        scan = state.execute("SELECT * FROM scan WHERE id = 1").fetchone()
        if scan["discovered"] or scan["paused_until"] > time.time():
            return
        page = scan["page"]
        products = tuple(json.loads(scan["products"])) if scan["products"] is not None else ()
        url = catalog_url(page, products)
        try:
            raw = fetch(url, "catalog")
            store_raw(archive, f"page-{page}", url, raw, "catalog", "CAPTURED")
            parsed = parse_catalog_page(raw, page)
            if scan["total"] is not None and (scan["total"], products) != (parsed.total, parsed.products):
                raise ValueError("PSIRT catalog scope changed during discovery")
            with state:
                state.executemany("INSERT INTO items (advisory_id) VALUES (?)",
                                  ((advisory_id,) for advisory_id in parsed.ids))
                count = state.execute("SELECT count(*) FROM items").fetchone()[0]
                if (count < parsed.total) != parsed.has_next or count > parsed.total:
                    raise ValueError("PSIRT catalog count does not match pagination")
                state.execute("""
                    UPDATE scan SET page = ?, products = ?, total = ?, discovered = ?,
                        catalog_attempts = 0, catalog_error = NULL WHERE id = 1
                    """, (page + 1, json.dumps(parsed.products), parsed.total, not parsed.has_next))
        except (OSError, RecursionError, ValueError, sqlite3.IntegrityError) as exc:
            attempts = scan["catalog_attempts"] + 1
            with state:
                state.execute("""
                    UPDATE scan SET catalog_attempts = ?, catalog_error = ?,
                        paused_until = max(paused_until, ?) WHERE id = 1
                    """, (attempts, type(exc).__name__, _retry_after(attempts)))
            return


def _import_batch(
    engine: Engine, state: sqlite3.Connection, archive: Path, fetch: Fetcher, limit: int,
    *, reconcile: bool, cutoff: date | None,
) -> int:
    ready = state.execute("""
        SELECT advisory_id, attempts FROM items WHERE status IS NULL AND retry_after <= ?
        ORDER BY attempts, rowid LIMIT ?
        """, (time.time(), limit)).fetchall()
    attempted = 0
    for item in ready:
        advisory_id, attempts = item
        outcome = backfill_historical(engine, archive, [advisory_id], fetch,
                                      reconcile=reconcile, cutoff=cutoff)
        result = outcome["items"]
        failures = outcome["failures"]
        assert isinstance(result, list) and isinstance(failures, list)
        with state:
            if result:
                row = result[0]
                state.execute("""
                    UPDATE items SET status = ?, format = ?, digest = ?, attempts = attempts + 1,
                        retry_after = 0, error_stage = NULL, error_type = NULL WHERE advisory_id = ?
                    """, (row["status"], row.get("source_format"), row.get("observed_sha256"), advisory_id))
            else:
                row = failures[0]
                state.execute("""
                    UPDATE items SET attempts = attempts + 1, retry_after = ?, error_stage = ?,
                        error_type = ?, status = ? WHERE advisory_id = ?
                    """, (_retry_after(attempts + 1), row["stage"], row["type"],
                          "FAILED" if reconcile and attempts + 1 >= MAX_REFRESH_ATTEMPTS else None,
                          advisory_id))
        attempted += 1
        if state.execute("SELECT paused_until FROM scan WHERE id = 1").fetchone()[0] > time.time():
            break
    return attempted


def _prepare_refresh(state: sqlite3.Connection, refresh_seconds: int) -> None:
    finished = state.execute("SELECT finished_at FROM refresh WHERE id = 1").fetchone()
    scan = state.execute("SELECT * FROM scan WHERE id = 1").fetchone()
    pending = state.execute("SELECT 1 FROM items WHERE status IS NULL LIMIT 1").fetchone()
    due = scan["discovered"] and pending is None and (
        finished is None or finished[0] is not None and time.time() >= finished[0] + refresh_seconds
    )
    interrupted = scan["page"] > 1 and scan["catalog_attempts"] >= MAX_REFRESH_ATTEMPTS
    with state:
        state.execute("INSERT OR IGNORE INTO refresh (id) VALUES (1)")
        if due or interrupted:
            state.execute("DELETE FROM items")
            state.execute("""
                UPDATE scan SET page = 1, products = NULL, total = NULL, discovered = 0,
                    catalog_attempts = 0 WHERE id = 1
                """)
            state.execute("UPDATE refresh SET finished_at = NULL WHERE id = 1")


def sync_historical_catalog(
    engine: Engine, archive: Path, limit: int, fetch: Fetcher = fetch_official,
    *, refresh_seconds: int | None = None, cutoff: date | None = None, generation: int = 0,
) -> dict[str, object]:
    """Perform at most limit catalog pages or limit advisory imports in this pass."""
    if not 1 <= limit <= MAX_BATCH:
        raise ValueError("historical batch limit must be 1–50")
    if refresh_seconds is not None and refresh_seconds <= 0:
        raise ValueError("historical refresh interval must be positive")
    archive.mkdir(mode=0o700, parents=True, exist_ok=True)
    checkpoint = "catalog-checkpoint" + (f"-since-{cutoff.isoformat()}" if cutoff else "")
    if generation:
        checkpoint += f"-products-{generation}"
    with ((archive / "catalog.lock").open("a+b") as lock,
          closing(sqlite3.connect(archive / f"{checkpoint}.sqlite3")) as state):
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state.row_factory = sqlite3.Row
        state.executescript(SCHEMA)
        identity = engine.url.render_as_string(hide_password=True).split("?", 1)[0]
        with state:
            state.execute("INSERT OR IGNORE INTO scan (id, database_identity) VALUES (1, ?)", (identity,))
        scan = state.execute("SELECT * FROM scan WHERE id = 1").fetchone()
        if scan["database_identity"] != identity:
            raise ValueError("historical checkpoint belongs to another database")
        if refresh_seconds is not None:
            _prepare_refresh(state, refresh_seconds)
            scan = state.execute("SELECT * FROM scan WHERE id = 1").fetchone()
        paced = _paced_fetch(state, fetch)
        attempted = 0
        if scan["paused_until"] <= time.time():
            if scan["discovered"]:
                attempted = _import_batch(engine, state, archive, paced, limit,
                                          reconcile=refresh_seconds is not None, cutoff=cutoff)
            else:
                _discover(state, archive, paced, limit)
        scan = state.execute("SELECT * FROM scan WHERE id = 1").fetchone()
        rows = state.execute("SELECT * FROM items ORDER BY rowid").fetchall()
        counts = Counter(row["status"] or "PENDING" for row in rows)
        complete = bool(scan["discovered"]) and not counts["PENDING"]
        if refresh_seconds is not None and complete:
            with state:
                state.execute("UPDATE refresh SET finished_at = coalesce(finished_at, ?) WHERE id = 1",
                              (time.time(),))
        failures = [{key: row[key] for key in ("advisory_id", "error_stage", "error_type", "attempts")}
                    for row in rows if row["error_type"] is not None]
        return {
            "coverage": "FORTINET_FILTERED_PSIRT_CATALOG_SNAPSHOT",
            "products": json.loads(scan["products"]) if scan["products"] is not None else [],
            "catalog_total": scan["total"],
            **({"history_cutoff": cutoff.isoformat()} if cutoff else {}), "catalog_pages": scan["page"] - 1,
            "product_generation": generation,
            "catalog_discovered": bool(scan["discovered"]),
            "catalog_error": scan["catalog_error"], "discovered_ids": len(rows),
            "attempted": attempted, "outcomes": dict(counts),
            "source_formats": dict(Counter(row["format"] for row in rows if row["format"])),
            "complete": complete,
            "paused_until": scan["paused_until"] if scan["paused_until"] > time.time() else None,
            "failures": failures,
        }
