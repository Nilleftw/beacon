"""Offline normalization and explicit opt-in source synchronization CLI."""

import argparse
import json
import sys
from pathlib import Path
from xml.etree.ElementTree import ParseError

from fortiwatch.cisco_source import MAX_DOCUMENT_BYTES, sync_sample
from fortiwatch.csaf import discover_csaf, normalize_csaf
from fortiwatch.epss import MAX_EPSS_BYTES, sync_epss
from fortiwatch.fortinet import MAX_BYTES, normalize, parse_rss
from fortiwatch.kev import MAX_KEV_BYTES, parse_kev, sync_kev
from fortiwatch.meraki_html import sync_meraki_html
from fortiwatch.source_sync import sync_current


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=[
        "normalize", "rss", "rss-csaf", "csaf", "sync-current", "import-csaf", "sync-current-db",
        "kev", "sync-kev", "import-kev", "sync-epss", "import-epss",
        "sync-cisco-sample", "import-cisco-sample", "sync-cisco-ios-xe-db", "sync-meraki-html",
        "backfill-fortinet",
    ])
    parser.add_argument("input", type=Path)
    parser.add_argument("--source-url")
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--cve", action="append", default=[])
    parser.add_argument("--advisory-path")
    parser.add_argument("--advisory-id", action="append", default=[])
    parser.add_argument("--cursor", help="Resume an IOS XE scan in the same archive")
    args = parser.parse_args()
    if args.cursor is not None and args.command != "sync-cisco-ios-xe-db":
        parser.error("--cursor is only supported by sync-cisco-ios-xe-db")
    if bool(args.advisory_id) != (args.command == "backfill-fortinet"):
        parser.error("--advisory-id is required for backfill-fortinet only")
    try:
        result: object
        if args.command == "sync-kev":
            result = sync_kev(args.input)
        elif args.command == "sync-meraki-html":
            result = sync_meraki_html(args.input)
        elif args.command == "sync-cisco-sample":
            if not args.advisory_path:
                raise ValueError("Cisco advisory path is required")
            result = sync_sample(args.input, args.advisory_path)
        elif args.command == "sync-epss":
            result = sync_epss(args.input, args.cve)
        elif args.command == "sync-current":
            result = sync_current(args.input, args.limit)
        elif args.command in {"sync-current-db", "sync-cisco-ios-xe-db", "backfill-fortinet"}:
            from sqlalchemy.exc import SQLAlchemyError

            from fortiwatch.importer import engine_from_env, sync_current_to_db

            engine = engine_from_env()
            try:
                try:
                    if args.command == "sync-cisco-ios-xe-db":
                        from fortiwatch.cisco_db import sync_recent_ios_xe

                        result = sync_recent_ios_xe(engine, args.input, args.limit, cursor=args.cursor)
                    elif args.command == "backfill-fortinet":
                        from fortiwatch.fortinet_history import backfill_historical

                        result = backfill_historical(engine, args.input, args.advisory_id)
                    else:
                        result = sync_current_to_db(engine, args.input, args.limit)
                except SQLAlchemyError as exc:
                    error = {"error": "DATABASE_ERROR", "type": type(exc).__name__}
                    print(json.dumps(error), file=sys.stderr)
                    return 3
            finally:
                engine.dispose()
        else:
            with args.input.open("rb") as handle:
                read_limit = (MAX_KEV_BYTES if args.command in {"kev", "import-kev"}
                              else MAX_EPSS_BYTES if args.command == "import-epss"
                              else MAX_DOCUMENT_BYTES if args.command == "import-cisco-sample"
                              else MAX_BYTES)
                raw = handle.read(read_limit + 1)
            if args.command == "normalize":
                result = normalize(raw)
            elif args.command == "import-cisco-sample":
                if not args.advisory_path:
                    raise ValueError("Cisco advisory path is required")
                from sqlalchemy.exc import SQLAlchemyError

                from fortiwatch.cisco_db import import_cisco
                from fortiwatch.importer import engine_from_env

                with args.input.with_suffix(".sha512").open("rb") as handle:
                    checksum = handle.read(1001)
                engine = engine_from_env()
                try:
                    try:
                        result = import_cisco(engine, raw, checksum, args.advisory_path)
                    except SQLAlchemyError as exc:
                        print(json.dumps({"error": "DATABASE_ERROR", "type": type(exc).__name__}),
                              file=sys.stderr)
                        return 3
                finally:
                    engine.dispose()
            elif args.command == "kev":
                catalog = parse_kev(raw)
                result = {key: value for key, value in catalog.items() if key != "entries"}
            elif args.command == "import-kev":
                if not args.source_url:
                    raise ValueError("KEV source URL is required")
                from sqlalchemy.exc import SQLAlchemyError

                from fortiwatch.importer import engine_from_env
                from fortiwatch.kev_db import import_kev

                engine = engine_from_env()
                try:
                    try:
                        result = import_kev(engine, raw, args.source_url)
                    except SQLAlchemyError as exc:
                        error = {"error": "DATABASE_ERROR", "type": type(exc).__name__}
                        print(json.dumps(error), file=sys.stderr)
                        return 3
                finally:
                    engine.dispose()
            elif args.command == "import-epss":
                if not args.source_url:
                    raise ValueError("EPSS source URL is required")
                from sqlalchemy.exc import SQLAlchemyError

                from fortiwatch.epss_db import import_epss
                from fortiwatch.importer import engine_from_env

                engine = engine_from_env()
                try:
                    try:
                        result = import_epss(engine, raw, args.source_url)
                    except SQLAlchemyError as exc:
                        error = {"error": "DATABASE_ERROR", "type": type(exc).__name__}
                        print(json.dumps(error), file=sys.stderr)
                        return 3
                finally:
                    engine.dispose()
            elif args.command == "rss":
                result = parse_rss(raw)
            elif args.command == "rss-csaf":
                result = discover_csaf(raw)
            elif args.command == "csaf":
                if not args.source_url:
                    raise ValueError("CSAF source URL is required")
                result = normalize_csaf(raw, args.source_url)
            else:
                if not args.source_url:
                    raise ValueError("CSAF source URL is required")
                from sqlalchemy.exc import SQLAlchemyError

                from fortiwatch.importer import engine_from_env, import_csaf

                engine = engine_from_env()
                try:
                    try:
                        result = import_csaf(engine, raw, args.source_url)
                    except SQLAlchemyError as exc:
                        error = {"error": "DATABASE_ERROR", "type": type(exc).__name__}
                        print(json.dumps(error), file=sys.stderr)
                        return 3
                finally:
                    engine.dispose()
        print(json.dumps(result, indent=2, sort_keys=True))
        if (
            args.command in {"sync-current", "sync-current-db", "sync-cisco-ios-xe-db", "backfill-fortinet"}
            and isinstance(result, dict) and result["failures"]
        ):
            return 1
        return 0
    except (ValueError, OSError, ParseError, RecursionError) as exc:
        # Do not echo untrusted raw input or source exception text.
        print(json.dumps({"error": "INVALID_EVIDENCE", "type": type(exc).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
