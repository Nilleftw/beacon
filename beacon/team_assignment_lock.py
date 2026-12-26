"""Serialize writes to the same team label without requiring registry membership."""
from sqlalchemy import Connection, func, select


def lock_team_assignment(connection: Connection, name: str | None) -> None:
    if name is not None:
        # Use the same PostgreSQL case mapping as the unique registry index.
        connection.execute(select(func.pg_advisory_xact_lock(
            func.hashtextextended(func.lower(name), 0x46575445414D),
        )))
