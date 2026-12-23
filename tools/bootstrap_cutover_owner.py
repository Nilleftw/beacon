"""Private stdin-only owner transaction runner for a pinned, isolated cutover helper."""

from __future__ import annotations

import json
import re
import sys
from uuid import UUID

from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError

from fortiwatch.bootstrap_credential import activate_cutover, begin_cutover
from fortiwatch.local_auth import LocalAuthSettings
from tools.compose_service import OWNER, db_url


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(8193)
        if not raw or len(raw) > 8192:
            raise ValueError
        data = json.loads(raw)
        password = data["database_password"]
        if not isinstance(password, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", password):
            raise ValueError
        mode = data["mode"]
        if mode not in ("local", "hybrid"):
            raise ValueError
        operation = data["operation"]
        if operation not in ("prepare", "activate"):
            raise ValueError
        local = LocalAuthSettings(
            "https://offline.invalid",
            "",
            data["username"],
            data["configured_hash"],
            UUID(data["principal"]),
            UUID(data["workspace"]),
            bootstrap_database_credential=operation == "activate",
        )
        backup = UUID(data["backup"])
        engine = create_engine(
            db_url(OWNER, password), hide_parameters=True, connect_args={"connect_timeout": 5}
        )
        try:
            with engine.begin() as conn:
                if operation == "prepare":
                    begin_cutover(
                        conn,
                        local,
                        mode=mode,
                        verified_backup_id=backup,
                        current_password=data["current_password"],
                        new_password=data["new_password"],
                    )
                else:
                    activate_cutover(conn, local, mode=mode, verified_backup_id=backup)
        finally:
            engine.dispose()
        return 0
    except (ValueError, KeyError, TypeError, SQLAlchemyError, PermissionError, OSError):
        # The host reports a stable failure without copying helper stdout/stderr.
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
