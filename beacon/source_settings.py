"""Installation-wide calendar-year window, with a deployment default for unconfigured databases."""
from __future__ import annotations

import os
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, UUID, uuid5

from sqlalchemy import Connection, text


def deployment_years() -> int:
    value = os.environ.get("BEACON_ADVISORY_HISTORY_YEARS", "3")
    if value not in {"1", "2", "3"}:
        raise ValueError("BEACON_ADVISORY_HISTORY_YEARS must be 1, 2 or 3")
    return int(value)


def history_years(connection: Connection, *, fallback: int | None = None) -> int:
    configured = connection.scalar(text("SELECT years FROM source_history_settings WHERE singleton"))
    if configured is not None:
        return int(configured)
    return fallback if fallback is not None else deployment_years()


def history_cutoff_year(connection: Connection) -> int:
    return datetime.now(UTC).year - history_years(connection) + 1


def history_audit_id(years: int) -> UUID:
    if years not in (1, 2, 3):
        raise ValueError("Invalid history window")
    return uuid5(NAMESPACE_URL, f"beacon:advisory-history:{years}")
