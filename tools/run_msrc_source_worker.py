"""Consume operator requests and bounded opted-in MSRC history as the source database role."""

import os
import time
from uuid import uuid4

from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from beacon.importer import engine_from_env
from beacon.msrc import automatic_cycle, sync
from beacon.vendor_modules import native_enabled


def consume(engine: Engine) -> bool:
    token = uuid4()
    with engine.begin() as connection:
        month = connection.scalar(text(
            "UPDATE msrc_requests SET lease_id=:token, lease_until=now()+interval '10 minutes' "
            "WHERE lease_until IS NULL OR lease_until <= now() RETURNING month"
        ), {"token": token})
        if not month:
            return False
    try:
        sync(engine, month)
    except ValueError:
        pass  # Failed attempts are retained by sync. Explicit retry permits offline operation.
    finally:
        with engine.begin() as connection:
            connection.execute(text("DELETE FROM msrc_requests WHERE lease_id=:token"), {"token": token})
    return True


def step(engine: Engine, *, auto: bool = True) -> bool:
    if not native_enabled(engine, "microsoft"):
        return False
    # No overlapping source cycles even when a service is accidentally duplicated.
    # This session lock differs from the short transaction lock used by store().
    with engine.connect() as lock:
        if not lock.scalar(text("SELECT pg_try_advisory_lock(250084)")):
            return False
        try:
            if consume(engine):
                return True
            return automatic_cycle(engine) if auto else False
        finally:
            lock.execute(text("SELECT pg_advisory_unlock(250084)"))


if __name__ == "__main__":
    if os.environ.get("BEACON_ENABLE_MSRC_WORKER") != "1":
        raise SystemExit("MSRC worker is disabled")
    database = engine_from_env()
    while True:
        try:
            worked = step(database)
        except (ValueError, SQLAlchemyError):
            worked = False  # A failed index attempt is already recorded; next run observes retry timing.
        time.sleep(60 if worked else 5)
