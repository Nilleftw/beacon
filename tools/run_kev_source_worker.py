"""Opt-in recurring import of CISA's official KEV mirror."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from beacon.importer import engine_from_env
from beacon.kev import KEV_URL, sync_kev
from beacon.kev_db import import_kev


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval-seconds", type=int, default=21600)
    args = parser.parse_args()
    if os.environ.get("BEACON_ENABLE_KEV_WORKER") != "1":
        parser.error("set BEACON_ENABLE_KEV_WORKER=1 to enable KEV imports")
    if not args.archive.is_absolute() or not 300 <= args.interval_seconds <= 86400:
        parser.error("archive must be absolute and interval must be 300–86400 seconds")
    engine = engine_from_env()

    def refresh() -> None:
        archived = sync_kev(args.archive)
        raw = Path(str(archived["path"])).read_bytes()
        imported = import_kev(engine, raw, KEV_URL)
        print(json.dumps({"status": "COMPLETE", "sha256": imported["sha256"],
                          "catalog_version": imported["catalog_version"],
                          "released_at": imported["released_at"],
                          "new_snapshot": imported["new_snapshot"]}), flush=True)

    def try_refresh() -> bool:
        try:
            refresh()
        except (OSError, ValueError, TimeoutError, SQLAlchemyError) as exc:
            print(json.dumps({"status": "FAILED", "error_type": type(exc).__name__}), flush=True)
            return False
        return True

    try:
        directory = os.environ.get("BEACON_RUNTIME_KEV_SYNC_DIR")
        if directory and not args.once:
            from tools.run_fortios_catalog import poll

            default = os.environ.get("BEACON_RUNTIME_KEV_SYNC_DEFAULT", "1")
            if default not in {"0", "1"}:
                parser.error("BEACON_RUNTIME_KEV_SYNC_DEFAULT must be 0 or 1")

            def controlled_refresh() -> None:
                if not try_refresh():
                    raise OSError("CISA KEV refresh did not succeed")

            poll(Path(directory), controlled_refresh, interval=args.interval_seconds,
                 enabled_by_default=default == "1", label="CISA KEV")
        else:
            while True:
                success = try_refresh()
                if args.once:
                    return 0 if success else 1
                time.sleep(args.interval_seconds)
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
