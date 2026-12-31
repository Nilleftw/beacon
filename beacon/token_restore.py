"""Fail-closed bearer credential quarantine for host-managed cold recovery.

The fixed marker lives on the existing TLS volume: setup owns writes, web mounts
it read-only. The host writes pending before copying PostgreSQL data and ready
only after successful recovery. The database owner clears ready after commit.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

import psycopg

TLS_DIRECTORY = Path("/run/beacon/tls")
MARKER = ".api-token-restore"
PENDING = b"pending\n"
READY = b"ready\n"


def marker_state(directory: Path | None = None) -> bytes | None:
    path = (TLS_DIRECTORY if directory is None else directory) / MARKER
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError("Invalid cold recovery credential marker") from exc
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Invalid cold recovery credential marker")
        value = stream.read(16)
    if value not in (PENDING, READY):
        raise ValueError("Invalid cold recovery credential marker")
    return value


def require_setup_ready(directory: Path) -> bool:
    state = marker_state(directory)
    if state == PENDING:
        raise ValueError("Cold recovery incomplete; do not start the restored project")
    return state == READY


def revoke_restored_tokens(connection: psycopg.Connection[tuple[object, ...]]) -> None:
    """Caller owns the database transaction and must commit before clearing."""
    connection.execute(
        "UPDATE public.api_tokens SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL"
    )


def clear_ready_marker(directory: Path) -> None:
    if marker_state(directory) != READY:
        raise ValueError("Cold recovery credential marker changed")
    (directory / MARKER).unlink()
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
