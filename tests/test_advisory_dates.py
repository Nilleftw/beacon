from datetime import date
from pathlib import Path

import pytest

from fortiwatch.advisory_dates import advisory_dates, csaf_dates
from fortiwatch.cvrf import normalize_cvrf

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(("value", "allow_naive", "expected"), [
    ("2024-02-29T00:00:00", True, date(2024, 2, 29)),
    ("2024-02-29T00:00:00", False, None),
    ("2024-06-01T23:59:59.123-04:00", False, date(2024, 6, 1)),
    ("2024-06-01T00:00:00Z", False, date(2024, 6, 1)),
    ("2023-02-29T00:00:00Z", True, None),
    ("2024-02-29T25:00:00Z", True, None),
    ("2024-02-29T00:00:00+01:99", True, None),
    ("2024-02-29", True, None),
    ("2024-02-29T00:00:00Z extra", True, None),
    (20240229, True, None),
    (None, True, None),
])
def test_csaf_calendar_date(value, allow_naive, expected):
    assert csaf_dates({"initial_release_date": value}, allow_naive=allow_naive) == (expected, None)


def test_release_days_validate_independently():
    published = "2024-06-01T00:00:00Z"
    day = date(2024, 6, 1)
    assert advisory_dates(published, "unavailable", allow_naive=False) == (day, None)
    assert advisory_dates(None, published, allow_naive=False) == (None, day)
    assert advisory_dates(published, published, allow_naive=False) == (day, day)
    assert advisory_dates(published, "2024-05-31T00:00:00Z", allow_naive=False) == (day, None)


def test_cvrf_reads_unique_namespaced_tracking_fields():
    raw = (ROOT / "tests/fixtures/fortinet-cvrf/synthetic-fg-ir-21-165.xml").read_bytes()
    url = "https://fortiguard.fortinet.com/psirt/cvrf/FG-IR-21-165"
    initial = b"<cvrf:InitialReleaseDate>2021-03-01T00:00:00</cvrf:InitialReleaseDate>"
    current = b"<cvrf:CurrentReleaseDate>2021-03-02T00:00:00</cvrf:CurrentReleaseDate>"
    close = b"</cvrf:DocumentTracking>"
    advisory = normalize_cvrf(raw.replace(close, initial + current + close), url)
    assert advisory_dates(advisory.initial_release_date, advisory.current_release_date, allow_naive=True) == (
        date(2021, 3, 1), date(2021, 3, 2),
    )
    ambiguous = normalize_cvrf(raw.replace(close, initial + initial + close), url)
    assert ambiguous.initial_release_date is None
    assert ambiguous.current_release_date is None
