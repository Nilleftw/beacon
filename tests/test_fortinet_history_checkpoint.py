from email.message import Message
from urllib.error import HTTPError

import pytest
from sqlalchemy import create_engine

from fortiwatch.fortinet_catalog import catalog_page_number, parse_catalog_page
from fortiwatch.fortinet_history_checkpoint import sync_historical_catalog

FIRST = "FG-IR-24-120"
SECOND = "FG-IR-21-165"


def catalog(ids, *, total=2, next_page=False):
    rows = "".join(f"<b>{advisory_id} Advisory title</b>" for advisory_id in ids)
    link = '<a href="/psirt?page=2&amp;product=FortiOS" aria-label="Next"></a>' if next_page else ""
    return (
        '<select id="product_filter"><option selected value="FortiOS">FortiOS</option></select>'
        f"<p>Total: <b>{total}</b></p>"
        f'<section class="table-body">{rows}</section>{link}'
    ).encode()


def test_catalog_rejects_unexpected_pagination():
    raw = catalog([FIRST], next_page=True)
    assert parse_catalog_page(raw, 1).has_next
    for target in (b"/psirt?page=3", b"https://other.example/psirt?page=2",
                   b"/psirt?page=2&amp;component=API", b"/psirt?page=2&amp;product=Other"):
        with pytest.raises(ValueError):
            parse_catalog_page(raw.replace(b"/psirt?page=2", target), 1)
    with pytest.raises(ValueError):
        catalog_page_number("https://other.example/psirt")


def test_catalog_checkpoint_resumes_batches_and_honors_retry_after(tmp_path, monkeypatch):
    engine = create_engine("postgresql+psycopg://localhost/unused")
    calls = []
    now = [1000.0]
    monkeypatch.setattr("fortiwatch.fortinet_history_checkpoint.time.time", lambda: now[0])
    monkeypatch.setattr("fortiwatch.fortinet_history_checkpoint.time.sleep",
                        lambda seconds: now.__setitem__(0, now[0] + seconds))

    def fetch(url, kind):
        calls.append((url, kind, now[0]))
        if kind == "catalog":
            if catalog_page_number(url) == 1:
                return catalog([FIRST], next_page=True)
            return catalog([SECOND])
        if url.endswith(FIRST) and now[0] < 1005:
            headers = Message()
            headers["Retry-After"] = "120"
            raise HTTPError(url, 429, "Rate limited", headers, None)
        advisory_id = url.rsplit("/", 1)[1]
        return f"<table><tr><td>IR Number</td><td>{advisory_id}</td></tr></table>".encode()

    try:
        first = sync_historical_catalog(engine, tmp_path, 1, fetch)
        assert first["catalog_pages"] == 1 and first["catalog_discovered"] is False
        second = sync_historical_catalog(engine, tmp_path, 1, fetch)
        assert second["catalog_pages"] == 2 and second["catalog_discovered"] is True
        assert second["outcomes"] == {"PENDING": 2}
        failure = sync_historical_catalog(engine, tmp_path, 2, fetch)
        assert failure["attempted"] == 1 and failure["paused_until"] == 1122.0
        assert failure["failures"] == [
            {"advisory_id": FIRST, "error_stage": "DETAIL", "error_type": "HTTPError", "attempts": 1},
        ]
        assert sync_historical_catalog(engine, tmp_path, 2, fetch)["attempted"] == 0
        now[0] = 1122.0
        completed = sync_historical_catalog(engine, tmp_path, 2, fetch)
        assert completed["complete"] is True and completed["outcomes"] == {"NO_CSAF_LINK": 2}
        assert sync_historical_catalog(engine, tmp_path, 2, fetch)["attempted"] == 0
        assert [timestamp for _, _, timestamp in calls] == [1000, 1001, 1002, 1122, 1123]
        assert len(list(tmp_path.glob("catalog/*/*.html"))) == 2
    finally:
        engine.dispose()


def test_catalog_checkpoint_rejects_duplicate_ids_between_pages(tmp_path, monkeypatch):
    engine = create_engine("postgresql+psycopg://localhost/unused")
    monkeypatch.setattr("fortiwatch.fortinet_history_checkpoint.MIN_REQUEST_INTERVAL", 0)

    def fetch(url, kind):
        assert kind == "catalog"
        return catalog([FIRST], next_page=catalog_page_number(url) == 1)

    try:
        report = sync_historical_catalog(engine, tmp_path, 2, fetch)
        assert report["catalog_pages"] == 1
        assert report["catalog_error"] == "IntegrityError"
        assert report["outcomes"] == {"PENDING": 1}
        assert report["complete"] is False
    finally:
        engine.dispose()


def test_challenge_page_does_not_finish_advisory(tmp_path, monkeypatch):
    engine = create_engine("postgresql+psycopg://localhost/unused")
    monkeypatch.setattr("fortiwatch.fortinet_history_checkpoint.MIN_REQUEST_INTERVAL", 0)

    def fetch(url, kind):
        if kind == "catalog":
            return catalog([FIRST], total=1)
        return b"<html><script>/* unrecognized response */</script></html>"

    try:
        sync_historical_catalog(engine, tmp_path, 1, fetch)
        report = sync_historical_catalog(engine, tmp_path, 1, fetch)
        assert report["outcomes"] == {"PENDING": 1}
        assert report["failures"] == [
            {"advisory_id": FIRST, "error_stage": "DETAIL", "error_type": "ValueError", "attempts": 1},
        ]
        sidecar, = (tmp_path / "detail" / FIRST).glob("*.meta.json")
        assert b'"first_parse_status": "PARSE_FAILED"' in sidecar.read_bytes()
    finally:
        engine.dispose()


def test_continuous_history_refresh_revisits_a_completed_catalog(tmp_path, monkeypatch):
    engine = create_engine("postgresql+psycopg://localhost/unused")
    calls = []
    now = [1000.0]
    monkeypatch.setattr("fortiwatch.fortinet_history_checkpoint.time.time", lambda: now[0])
    monkeypatch.setattr("fortiwatch.fortinet_history_checkpoint.MIN_REQUEST_INTERVAL", 0)

    def fetch(url, kind):
        calls.append(kind)
        if kind == "catalog":
            return catalog([FIRST], total=1)
        return f"<table><tr><td>IR Number</td><td>{FIRST}</td></tr></table>".encode()

    def refresh():
        return sync_historical_catalog(engine, tmp_path, 1, fetch, refresh_seconds=100)

    try:
        assert refresh()["outcomes"] == {"PENDING": 1}
        assert refresh()["complete"]
        now[0] = 1099.0
        assert refresh()["complete"]
        now[0] = 1100.0
        assert refresh()["outcomes"] == {"PENDING": 1}
        assert refresh()["complete"]
        assert calls == ["catalog", "detail", "catalog", "detail"]
    finally:
        engine.dispose()


def test_cutoff_scopes_checkpoint_without_deleting_old_runs(tmp_path, monkeypatch):
    from datetime import date

    engine = create_engine("postgresql+psycopg://localhost/unused")
    monkeypatch.setattr("fortiwatch.fortinet_history_checkpoint.MIN_REQUEST_INTERVAL", 0)
    calls = []

    def fetch(_url, kind):
        assert kind == "catalog"
        return catalog([FIRST], total=1)

    def backfill(_engine, _archive, ids, _fetch, *, reconcile, cutoff):
        calls.append((ids, reconcile, cutoff))
        return {"items": [{"status": "OUTSIDE_HISTORY_WINDOW"}], "failures": []}

    monkeypatch.setattr("fortiwatch.fortinet_history_checkpoint.backfill_historical", backfill)
    try:
        narrow = date(2026, 1, 1)
        wider = date(2024, 1, 1)
        assert not sync_historical_catalog(engine, tmp_path, 1, fetch, cutoff=narrow)["complete"]
        small = sync_historical_catalog(engine, tmp_path, 1, fetch, cutoff=narrow)
        assert small["complete"] and small["outcomes"] == {"OUTSIDE_HISTORY_WINDOW": 1}
        assert small["history_cutoff"] == "2026-01-01"
        assert not sync_historical_catalog(engine, tmp_path, 1, fetch, cutoff=wider)["complete"]
        assert sync_historical_catalog(engine, tmp_path, 1, fetch, cutoff=wider)["complete"]
        assert sync_historical_catalog(engine, tmp_path, 1, fetch, cutoff=narrow)["attempted"] == 0
        assert calls == [([FIRST], False, narrow), ([FIRST], False, wider)]
    finally:
        engine.dispose()


@pytest.mark.parametrize(("published", "updated", "outside"), [
    ("2023-12-30", "2023-12-31", True),
    ("2023-12-30", "2024-01-01", False),
    ("2023-12-30", None, False),
    (None, "2023-12-31", False),
    ("2024-01-01", "2024-01-01", False),
])
def test_history_window_never_guesses_missing_dates(published, updated, outside):
    from datetime import date

    from fortiwatch.advisory_dates import AdvisoryDates
    from fortiwatch.fortinet_history import _before_window

    dates = AdvisoryDates(date.fromisoformat(published) if published else None,
                          date.fromisoformat(updated) if updated else None)
    assert _before_window(dates, date(2024, 1, 1)) is outside
