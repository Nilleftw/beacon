"""Shared public catalog worker's automatic archive acquisition loop."""

from __future__ import annotations

import os
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from beacon.cve_archive import ArchivePaused, Cache, Snapshot, publication_time
from beacon.cve_git_cache import GitCache, GitFailure, GitSnapshot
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


def recovery_request(engine: Engine) -> tuple[int, int]:
    with engine.begin() as conn:
        row = conn.execute(
            text("SELECT recovery_requested,recovery_completed FROM cve_archive_download WHERE singleton")
        ).one()
        return row.recovery_requested, row.recovery_completed


def git_state(
    engine: Engine,
    value: str,
    snapshot: GitSnapshot | None = None,
    *,
    completed: int | None = None,
    error: str | None = None,
) -> None:
    with engine.begin() as conn:
        if snapshot is not None:
            conn.execute(
                text("""
                UPDATE cve_archive_download SET state=:state,checked_at=now(),last_success_at=now(),
                    git_commit=:commit,git_tree=:tree,git_cache=:cache,published_at=:published,
                    recovery_completed=greatest(recovery_completed,coalesce(:completed,recovery_completed)),
                    error_code=NULL WHERE singleton
            """),
                {
                    "state": value,
                    "commit": snapshot.commit,
                    "tree": snapshot.tree,
                    "cache": snapshot.repo,
                    "published": publication_time(snapshot.published_at),
                    "completed": completed,
                },
            )
        else:
            conn.execute(
                text("""
                UPDATE cve_archive_download SET state=:state,checked_at=now(),
                    error_code=CASE WHEN :state='failed' THEN :error ELSE error_code END
                WHERE singleton AND (state<>:state OR :state IN ('syncing','failed'))
            """),
                {"state": value, "error": error},
            )


def refresh_git_once(engine: Engine, cache: GitCache) -> GitSnapshot | None:
    if not enabled(engine):
        git_state(engine, "paused")
        return None
    git_state(engine, "syncing")
    try:
        with engine.begin() as conn:
            status = conn.execute(
                text("""
                SELECT git_commit,git_tree,git_cache,published_at,recovery_requested,recovery_completed,
                    automatic_recovery_at
                FROM cve_archive_download WHERE singleton
            """)
            ).one()
            prior = (
                GitSnapshot(
                    status.git_commit, status.git_tree,
                    status.published_at.astimezone(UTC).isoformat(), status.git_cache
                )
                if status.git_commit and status.git_tree and status.git_cache and status.published_at
                else None
            )
            cursors = list(
                conn.scalars(
                    text("""
                SELECT DISTINCT archive_git_commit FROM cve_selection
                WHERE enabled AND vendor=ANY(:vendors) AND archive_git_cache=:cache
                    AND archive_git_commit IS NOT NULL
            """),
                    {"vendors": sorted(ARCHIVE), "cache": status.git_cache},
                )
            )
            # A local-integrity failure is reported by the DB-only importer.
            # Retry a complete verified clone only if the failed run refers to
            # the currently served repo generation, never based on older runs.
            rejected = conn.scalar(
                text("""
                SELECT EXISTS (SELECT 1 FROM (
                    SELECT DISTINCT ON (coverage_details->>'vendor') status,coverage_details
                    FROM ingestion_runs WHERE source='CVE_LIST_LAB'
                    ORDER BY coverage_details->>'vendor',completed_at DESC,id DESC
                ) recent WHERE status='FAILED' AND coverage_details->>'archive_kind'='automatic_git'
                    AND coverage_details->>'cache'=:cache AND coverage_details->>'fault'='integrity'
                    AND coverage_details->>'vendor' IN (SELECT vendor FROM cve_selection
                        WHERE enabled AND vendor=ANY(:vendors)))
            """),
                {"cache": status.git_cache, "vendors": sorted(ARCHIVE)},
            )
            requested = status.recovery_requested > status.recovery_completed
            # A persistent unrecognised upstream structural change must not
            # trigger full clones every fifteen minutes. Actual cache/ref
            # corruption still triggers immediate recovery inside GitCache.
            automatic = bool(
                rejected
                and (
                    status.automatic_recovery_at is None
                    or datetime.now(UTC) - status.automatic_recovery_at >= timedelta(days=1)
                )
            )
            if rejected and (requested or automatic):
                conn.execute(
                    text("UPDATE cve_archive_download SET automatic_recovery_at=now() WHERE singleton")
                )
        snapshot = cache.refresh(
            lambda: enabled(engine), force=bool(requested or automatic), cursors=cursors, prior=prior
        )
        if rejected and not requested and not automatic and snapshot == prior:
            git_state(engine, "failed", error="integrity")
            return None
    except ArchivePaused:
        git_state(engine, "paused")
        return None
    except (GitFailure, OSError, ValueError, UnicodeError) as exc:
        error = exc.reason if isinstance(exc, GitFailure) else "integrity"
        git_state(engine, "failed", error=error)
        print("CVE Git refresh failed:", error, flush=True)
        return None
    git_state(engine, "success", snapshot, completed=status.recovery_requested if requested else None)
    print("CVE Git revision verified:", snapshot.commit, flush=True)
    return snapshot


def run(engine: Engine, stop: threading.Event) -> None:
    directory = Path(os.environ.get("BEACON_CVE_ARCHIVE_DIR", "/var/lib/beacon/cvelist"))
    cache = GitCache(directory)
    due, attempted_request = 0.0, -1
    while not stop.is_set():
        try:
            if not enabled(engine):
                git_state(engine, "paused")
                due, attempted_request = 0.0, -1
            else:
                requested, completed = recovery_request(engine)
                if time.monotonic() >= due or (requested > completed and requested != attempted_request):
                    attempted_request = requested
                    refresh_git_once(engine, cache)
                    due = time.monotonic() + CHECK_INTERVAL
        except SQLAlchemyError as exc:
            # A DB outage must not cause any unauthorised download.
            print("CVE Git selection unavailable:", type(exc).__name__, flush=True)
        stop.wait(POLL_INTERVAL)


def start(engine: Engine, stop: threading.Event) -> threading.Thread | None:
    if not archive_auto_configured():
        return None
    thread = threading.Thread(target=run, args=(engine, stop), daemon=True, name="cve-archive")
    thread.start()
    return thread
