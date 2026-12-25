"""Read only non-sensitive metadata written by the host backup command."""

import fcntl
import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID


def maintenance_status(directory: Path | None) -> dict[str, object]:
    if directory is None:
        return {"available": False, "last_operation": None}
    try:
        with (directory / "status.json").open("rb") as stream:
            raw = stream.read(4097)
        if len(raw) > 4096:
            raise ValueError
        row = json.loads(raw)
        status = row["status"]
        if status not in {"backup_saved", "restored", "backup_failed"}:
            raise ValueError
        stamp = datetime.fromisoformat(row["at"])
        if stamp.tzinfo is None:
            raise ValueError
        image = row.get("image")
        if image is not None and not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise ValueError
        # Never pass filename, credentials, command arguments or arbitrary host text.
        return {
            "available": True,
            "last_operation": {"status": status, "at": stamp.isoformat(), "image": image},
        }
    except FileNotFoundError:
        return {"available": True, "last_operation": None}
    except (OSError, ValueError, TypeError, KeyError):
        return {"available": False, "last_operation": None}


# One pending request; no destination, arguments, script or secret may be supplied by the UI.


@contextmanager
def request_lock(directory: Path) -> Iterator[None]:
    descriptor = os.open(directory / "request.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    with os.fdopen(descriptor, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def pending_request(directory: Path | None) -> dict[str, object] | None:
    if directory is None:
        return None
    try:
        with (directory / "request.json").open("rb") as stream:
            raw = stream.read(1025)
        if len(raw) > 1024:
            raise ValueError
        row = json.loads(raw)
        if set(row) != {"id", "at", "actor"}:
            raise ValueError
        identifier = UUID(row["id"])
        actor = UUID(row["actor"])
        at = datetime.fromisoformat(row["at"])
        if at.tzinfo is None or at > datetime.now(UTC) + timedelta(minutes=1):
            raise ValueError
        return {
            "id": str(identifier),
            "at": at.isoformat(),
            "actor": str(actor),
            "expired": at < datetime.now(UTC) - timedelta(hours=24),
        }
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise ValueError("Invalid pending maintenance request") from exc


def write_request(directory: Path, identifier: UUID, actor: UUID) -> None:
    temporary = directory / "request.new"
    temporary.unlink(missing_ok=True)
    with temporary.open("x") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump({"id": str(identifier), "actor": str(actor), "at": datetime.now(UTC).isoformat()}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(directory / "request.json")
