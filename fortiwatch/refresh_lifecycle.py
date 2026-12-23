"""Run once under the pilot's bounded daily systemd timer."""

import fcntl
import json
import os
import tempfile
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import httpx

from fortiwatch.fortinet_feed import (
    HARDWARE_SOURCE,
    LIMIT,
    SOFTWARE_SOURCE,
    candidate,
    lifecycle_path,
    reference,
)


def _download(url: str, transport: httpx.BaseTransport | None) -> bytes:
    # Separate clients prevent even a vendor cookie crossing between feeds.
    with httpx.Client(timeout=12, trust_env=False, follow_redirects=False, transport=transport) as client:
        with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as response:
            if (
                response.status_code != 200
                or response.headers.get("content-encoding", "identity") != "identity"
            ):
                raise ValueError("Unexpected RSS response")
            data = bytearray()
            for chunk in response.iter_raw():
                if len(data) + len(chunk) > LIMIT:
                    raise ValueError("Oversized feed")
                data.extend(chunk)
            return bytes(data)


def refresh(path: Path | None = None, transport: httpx.BaseTransport | None = None) -> None:
    if path is None:
        path = lifecycle_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = reference(path)
        feeds = {url: _download(url, transport) for url in (HARDWARE_SOURCE, SOFTWARE_SOURCE)}
        rows = candidate(feeds[HARDWARE_SOURCE], feeds[SOFTWARE_SOURCE], previous)
        payload = {
            **rows,
            "checked_at": datetime.now(UTC).isoformat(),
            "sources": {url: sha256(raw).hexdigest() for url, raw in feeds.items()},
        }
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as pending:
            try:
                json.dump(payload, pending, sort_keys=True)
                pending.flush()
                os.fsync(pending.fileno())
                os.replace(pending.name, path)
            finally:
                Path(pending.name).unlink(missing_ok=True)
        print(
            "Verified models:", len(rows["hardware"]), "branches:", sum(map(len, rows["software"].values()))
        )


if __name__ == "__main__":
    refresh()
