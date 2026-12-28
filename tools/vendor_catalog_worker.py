"""One catalogue worker for opted-in public vendor sources; never contacts devices."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from sqlalchemy import Engine, text

from beacon.importer import engine_from_env
from beacon.vendor_catalog import MAX_BYTES, PAN_URLS, build_panos

INTERVAL = 24 * 3600
RETRY = 15 * 60


def fetch(client: httpx.Client, url: str) -> bytes:
    allowed = {urlsplit(value).netloc for value in PAN_URLS}
    current = url
    for _ in range(4):
        parsed = urlsplit(current)
        if parsed.scheme != "https" or parsed.netloc not in allowed or parsed.username or parsed.password:
            raise ValueError("Unapproved catalog URL")
        with client.stream("GET", current, headers={"Accept-Encoding": "identity"}) as response:
            if response.is_redirect:
                current = urljoin(current, response.headers.get("location", ""))
                continue
            response.raise_for_status()
            chunks = bytearray()
            for chunk in response.iter_bytes():
                chunks.extend(chunk)
                if len(chunks) > MAX_BYTES:
                    raise ValueError("Public catalog source too large")
            return bytes(chunks)
    raise ValueError("Catalog redirect limit exceeded")


def retrieve() -> dict[str, Any]:
    with httpx.Client(timeout=httpx.Timeout(30, connect=10), follow_redirects=False) as client:
        return build_panos(*(fetch(client, url) for url in PAN_URLS))


def synchronize(engine: Engine, retrieve_catalog: Callable[[], dict[str, Any]] = retrieve) -> bool:
    # Each refresh is atomic, and deliberately leaves previous verified data and
    # manually recorded model identities intact on failure.
    with engine.begin() as conn:
        if not conn.scalar(text("SELECT enabled FROM cve_selection WHERE vendor='palo_alto'")):
            return False
        due = conn.scalar(
            text("""
            SELECT NOT EXISTS (SELECT FROM vendor_catalog_snapshots WHERE vendor='palo_alto'
              AND attempted_at > now() - make_interval(
                  secs=>CASE WHEN state='failed' THEN :retry ELSE :interval END))
            """),
            {"retry": RETRY, "interval": INTERVAL},
        )
        if not due:
            return False
        conn.execute(
            text("""
            INSERT INTO vendor_catalog_snapshots(vendor,state) VALUES ('palo_alto','syncing')
            ON CONFLICT(vendor) DO UPDATE SET state='syncing', attempted_at=now()
        """)
        )
    try:
        catalog = retrieve_catalog()
        with engine.begin() as conn:
            # Operator may pause while a request is in flight; no new publication.
            if not conn.scalar(text("SELECT enabled FROM cve_selection WHERE vendor='palo_alto' FOR SHARE")):
                conn.execute(
                    text("UPDATE vendor_catalog_snapshots SET state='failed' WHERE vendor='palo_alto'")
                )
                return False
            conn.execute(
                text("SELECT public.seed_public_panos_models(CAST(:models AS jsonb))"),
                {"models": json.dumps([model["name"] for model in catalog["models"]])},
            )
            conn.execute(
                text("""
                UPDATE vendor_catalog_snapshots SET state='success', success_at=now(),
                payload=CAST(:data AS jsonb) WHERE vendor='palo_alto'
            """),
                {"data": json.dumps(catalog)},
            )
        print(
            "PAN-OS catalog refreshed:",
            len(catalog["models"]),
            "models,",
            len(catalog["releases"]),
            "documented releases",
            flush=True,
        )
        return True
    except Exception as exc:
        # Keep last-known-good payload; never expose raw HTTP/DB exception text.
        with engine.begin() as conn:
            conn.execute(text("UPDATE vendor_catalog_snapshots SET state='failed' WHERE vendor='palo_alto'"))
        print("Catalog refresh failed:", type(exc).__name__, flush=True)
        return False


def main() -> None:
    engine = engine_from_env()
    # Only one active catalog worker may take the lease. Public metadata only;
    # no customer inventory or tenant credential is passed to the HTTP client.
    try:
        with engine.connect() as leader:
            if not leader.scalar(text("SELECT pg_try_advisory_lock(1180126531, 1128354866)")):
                print("Another catalog worker holds the lease.", flush=True)
                return
            leader.commit()
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE vendor_catalog_snapshots SET state='failed', "
                        "attempted_at=now()-interval '16 minutes' WHERE state='syncing'"
                    )
                )
            while True:
                synchronize(engine)
                time.sleep(10)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
