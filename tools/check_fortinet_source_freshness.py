"""Check the age of the last complete Fortinet RSS sync for monitoring."""

import argparse
import json
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

from fortiwatch.importer import engine_from_env
from fortiwatch.source_health import last_complete_fortinet_sync


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-age-seconds", type=int, default=7200)
    args = parser.parse_args()
    if not 1 <= args.max_age_seconds <= 31_536_000:
        parser.error("--max-age-seconds must be between 1 and 31536000")

    try:
        engine = engine_from_env()
        try:
            with engine.connect() as connection:
                last_complete = last_complete_fortinet_sync(connection)
                now = connection.execute(select(func.now())).scalar_one()
        finally:
            engine.dispose()
    except (ValueError, SQLAlchemyError):
        print(json.dumps({"status": "UNAVAILABLE"}))
        return 2

    if last_complete is None:
        status = "NO_COMPLETE_SYNC"
    elif now - last_complete > timedelta(seconds=args.max_age_seconds):
        status = "STALE"
    else:
        status = "FRESH"
    print(json.dumps({
        "status": status,
        "last_complete_sync": last_complete.isoformat() if last_complete else None,
        "max_age_seconds": args.max_age_seconds,
    }))
    return 0 if status == "FRESH" else 1


if __name__ == "__main__":
    raise SystemExit(main())
