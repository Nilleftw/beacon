"""Run once under the pilot's bounded daily systemd timer."""

import fcntl
import json
import os
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import httpx

from beacon.fortinet_feed import (
    HARDWARE_SOURCE,
    LIFECYCLE_PRODUCTS,
    LIMIT,
    SOFTWARE_SOURCE,
    candidate,
    lifecycle_path,
    reference,
    retain_excluded_lifecycle,
)
from beacon.vendor_modules import projected_catalog_selection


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


def lifecycle_selection() -> tuple[frozenset[str], int] | None:
    scope = projected_catalog_selection("fortinet")
    if scope is None:
        return None
    products, generation = scope
    selected = (frozenset(LIFECYCLE_PRODUCTS) if products is None
                else products.intersection(LIFECYCLE_PRODUCTS))
    return (selected, generation) if selected else None


def refresh(path: Path | None = None, transport: httpx.BaseTransport | None = None, *,
            selected: frozenset[str] | None = None,
            still_selected: Callable[[], bool] = lambda: True) -> None:
    if not still_selected():
        return
    if path is None:
        path = lifecycle_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = reference(path)
        feeds = {}
        for url in (HARDWARE_SOURCE, SOFTWARE_SOURCE):
            if not still_selected():
                return
            feeds[url] = _download(url, transport)
        rows = candidate(feeds[HARDWARE_SOURCE], feeds[SOFTWARE_SOURCE], previous)
        if selected is not None:
            rows = retain_excluded_lifecycle(rows, previous, selected)
        if not still_selected():
            return
        payload = {
            **rows,
            "checked_at": datetime.now(UTC).isoformat(),
            "updated_products": sorted(LIFECYCLE_PRODUCTS if selected is None else selected),
            "sources": {url: sha256(raw).hexdigest() for url, raw in feeds.items()},
        }
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as pending:
            try:
                json.dump(payload, pending, sort_keys=True)
                pending.flush()
                os.fsync(pending.fileno())
                if not still_selected():
                    return
                os.replace(pending.name, path)
            finally:
                Path(pending.name).unlink(missing_ok=True)
        print(
            "Verified models:", len(rows["hardware"]), "branches:", sum(map(len, rows["software"].values()))
        )


if __name__ == "__main__":
    selection = lifecycle_selection()
    if selection is not None:
        refresh(selected=selection[0], still_selected=lambda: lifecycle_selection() == selection)
