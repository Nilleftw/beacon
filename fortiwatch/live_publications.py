"""Record first observations of recent vendor publications, not historical imports."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import Connection, text


def record_live_publication(
    conn: Connection,
    vendor: str,
    advisory: str,
    initial: object,
    source: str,
) -> None:
    if not isinstance(initial, str) or len(initial) > 64:
        return
    try:
        timestamp = datetime.fromisoformat(initial.replace("Z", "+00:00"))
    except ValueError:
        return
    now = datetime.now(UTC)
    # Midnight or a timezone-free value is treated as date precision, not an
    # invented exact instant. Recent source acquisition is additionally required.
    exact = timestamp.tzinfo is not None and bool(
        timestamp.hour or timestamp.minute or timestamp.second or timestamp.microsecond
    )
    day = timestamp.astimezone(UTC).date() if exact else timestamp.date()
    if not now.date() - timedelta(days=7) <= day <= now.date():
        return
    if exact and timestamp > now:
        return
    conn.execute(
        text("""
        INSERT INTO advisory_live_publications
          (vendor,vendor_advisory_id,published_date,published_at,source_kind)
        VALUES (:vendor,:advisory,:day,:exact,:source) ON CONFLICT DO NOTHING
    """),
        {
            "vendor": vendor,
            "advisory": advisory,
            "day": day,
            "exact": timestamp if exact else None,
            "source": source,
        },
    )
