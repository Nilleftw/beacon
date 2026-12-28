"""Shared public catalog worker's automatic archive acquisition loop."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

import httpx
from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from beacon.cve_archive import ArchivePaused, Cache, Snapshot, publication_time
from beacon.vendor_modules import ARCHIVE, archive_auto_configured

CHECK_INTERVAL = 15 * 60
POLL_INTERVAL = 5


def enabled(engine: Engine) -> bool:
    with engine.begin() as conn:
        return bool(
            conn.scalar(
                text("SELECT EXISTS (SELECT FROM cve_selection WHERE enabled AND vendor=ANY(:vendors))"),
                {"vendors": sorted(ARCHIVE)},
            )
        )


def state(engine: Engine, value: str, snapshot: Snapshot | None = None) -> None:
    with engine.begin() as conn:
        if snapshot is not None:
            conn.execute(
                text("""
                UPDATE cve_archive_download SET state=:state, checked_at=now(), last_success_at=now(),
                    release_tag=:tag, published_at=:published_at,
                    baseline_sha256=:baseline, delta_sha256=:delta
                WHERE singleton
            """),
                dict(
                    state=value,
                    tag=snapshot.tag,
                    published_at=publication_time(snapshot.published_at),
                    baseline=snapshot.baseline_digest,
                    delta=snapshot.delta_digest,
                ),
            )
        else:
            conn.execute(
                text("""
                UPDATE cve_archive_download SET state=:state, checked_at=now()
                WHERE singleton AND (state<>:state OR :state IN ('syncing','failed'))
            """),
                {"state": value},
            )


def refresh_once(engine: Engine, cache: Cache, client: httpx.Client) -> Snapshot | None:
    if not enabled(engine):
        state(engine, "paused")
        return None
    state(engine, "syncing")
    try:
        # If the importer rejected a local file, re-hash cached assets before
        # trusting them. Healthy hourly checks reuse verified file metadata.
        with engine.begin() as conn:
            rejected = conn.scalar(
                text("""
                SELECT status='FAILED' AND coverage_details->>'archive_kind'='automatic'
                FROM ingestion_runs WHERE source='CVE_LIST_LAB'
                ORDER BY completed_at DESC,id DESC LIMIT 1
            """)
            )
        if rejected:
            cache.verified.clear()
        snapshot = cache.refresh(client, lambda: enabled(engine))
    except ArchivePaused:
        state(engine, "paused")
        return None
    except Exception as exc:
        # No tokens, CDN signatures, paths or source contents enter logs.
        state(engine, "failed")
        print("CVE archive refresh failed:", type(exc).__name__, flush=True)
        return None
    state(engine, "success", snapshot)
    print("CVE archive verified:", snapshot.tag, flush=True)
    return snapshot


def run(engine: Engine, stop: threading.Event) -> None:
    directory = Path(os.environ.get("BEACON_CVE_ARCHIVE_DIR", "/var/lib/beacon/cvelist"))
    cache = Cache(directory)
    due = 0.0
    while not stop.is_set():
        try:
            if not enabled(engine):
                state(engine, "paused")
                due = 0.0
            elif time.monotonic() >= due:
                try:
                    with httpx.Client(
                        timeout=httpx.Timeout(connect=15, read=60, write=15, pool=15),
                        follow_redirects=False,
                        headers={"User-Agent": "Beacon-CVE-Archive", "X-GitHub-Api-Version": "2022-11-28"},
                    ) as client:
                        refresh_once(engine, cache, client)
                except (ImportError, ValueError, OSError) as exc:
                    state(engine, "failed")
                    print("CVE archive transport unavailable:", type(exc).__name__, flush=True)
                due = time.monotonic() + CHECK_INTERVAL
        except SQLAlchemyError as exc:
            # A DB outage must not cause any unauthorised download.
            print("CVE archive selection unavailable:", type(exc).__name__, flush=True)
        stop.wait(POLL_INTERVAL)


def start(engine: Engine, stop: threading.Event) -> threading.Thread | None:
    if not archive_auto_configured():
        return None
    thread = threading.Thread(target=run, args=(engine, stop), daemon=True, name="cve-archive")
    thread.start()
    return thread
