"""Source-worker enablement and safe reporting boundaries."""

from __future__ import annotations

import argparse
import sys

import pytest

from tools import run_fortinet_source_worker as worker


@pytest.mark.parametrize("value", ["0", "299", "86401", "abc"])
def test_interval_rejects_unbounded_or_invalid_values(value):
    with pytest.raises(argparse.ArgumentTypeError):
        worker._interval(value)


def test_summary_excludes_source_failure_details():
    result = {
        "status": "PARTIAL",
        "feed_sha256": "abc",
        "discovered": 50,
        "attempted": 1,
        "imported": [{"new_revision": True}, {"new_revision": False}],
        "failures": [
            {"advisory_id": "private.example", "stage": "IMPORT", "type": "secret"},
            {"advisory_id": "private.example", "stage": "private.example", "type": "secret"},
        ],
    }
    summary = worker.summarize(result)
    assert summary["status"] == "PARTIAL"
    assert summary["new_revisions"] == 1
    assert summary["failure_count"] == 2
    assert summary["failure_stages"] == {"IMPORT": 1, "UNKNOWN": 1}
    assert "private.example" not in str(summary)
    assert "secret" not in str(summary)


def test_worker_is_opt_in_and_reports_source_error_without_detail(monkeypatch, capsys, tmp_path):
    class FakeEngine:
        disposed = False

        def dispose(self):
            self.disposed = True

    engine = FakeEngine()
    monkeypatch.setattr(sys, "argv", ["worker", str(tmp_path), "--once"])
    monkeypatch.delenv("BEACON_ENABLE_SOURCE_WORKER", raising=False)
    with pytest.raises(SystemExit):
        worker.main()
    monkeypatch.setenv("BEACON_ENABLE_SOURCE_WORKER", "1")
    monkeypatch.setattr(worker, "engine_from_env", lambda: engine)
    monkeypatch.setattr(worker, "wait_enabled", lambda *_args, **_kwargs: True)

    def failed_sync(_engine, _archive, *, newest_first):
        assert newest_first
        raise TimeoutError("synthetic credential in exception text")

    monkeypatch.setattr(worker, "sync_current_to_db", failed_sync)
    assert worker.main() == 1
    assert engine.disposed
    output = capsys.readouterr().out
    assert "TimeoutError" in output
    assert "credential" not in output
