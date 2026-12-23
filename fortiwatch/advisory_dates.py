"""Calendar dates from a vendor's published advisory tracking metadata."""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import NamedTuple

ADVISORY_DATE_SORTS = ("published", "updated")
_ISO_DATE_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?"
)


class AdvisoryDates(NamedTuple):
    published: date | None
    updated: date | None


def _vendor_day(value: object, *, allow_naive: bool) -> date | None:
    if not isinstance(value, str) or len(value) > 64 or not _ISO_DATE_TIME.fullmatch(value):
        return None
    try:
        timestamp = datetime.fromisoformat(value.upper())
    except ValueError:
        return None
    if timestamp.tzinfo is None and not allow_naive:
        return None
    return timestamp.date()


def advisory_dates(initial: object, current: object, *, allow_naive: bool) -> AdvisoryDates:
    published = _vendor_day(initial, allow_naive=allow_naive)
    updated = _vendor_day(current, allow_naive=allow_naive)
    if published is not None and updated is not None and updated < published:
        updated = None
    return AdvisoryDates(published, updated)


def csaf_dates(tracking: dict[str, object], *, allow_naive: bool = False) -> AdvisoryDates:
    return advisory_dates(tracking.get("initial_release_date"), tracking.get("current_release_date"),
                          allow_naive=allow_naive)
