import subprocess
from pathlib import Path

import pytest

from fortiwatch.fortios_sync import COOLDOWN, configure, edit, read, request_refresh, status
from tools.run_fortios_catalog import poll


def test_request_slot_is_bounded_and_disable_is_persistent(tmp_path: Path) -> None:
    assert request_refresh(tmp_path, 100)["phase"] == "unavailable"
    with edit(tmp_path) as state:
        state["heartbeat"] = 100
    assert request_refresh(tmp_path, 101)["phase"] == "queued"
    assert request_refresh(tmp_path, 102)["phase"] == "queued"
    assert configure(tmp_path, False, 103)["phase"] == "disabled"
    assert not read(tmp_path)["requested"]
    assert request_refresh(tmp_path, 104)["phase"] == "disabled"
    assert configure(tmp_path, True, 105)["phase"] == "ready"
    assert status(read(tmp_path), 161)["phase"] == "unavailable"


def test_worker_preserves_last_good_when_manual_run_fails(tmp_path: Path) -> None:
    now = 100.0
    runs = 0

    def refresh() -> None:
        nonlocal runs
        runs += 1
        assert status(read(tmp_path), now)["phase"] == "running"
        assert request_refresh(tmp_path, now)["phase"] == "running"
        if runs == 2:
            raise subprocess.TimeoutExpired("synthetic", 30)

    def sleep(seconds: float) -> None:
        nonlocal now
        assert seconds == 10
        if runs == 1 and now == 100:
            assert request_refresh(tmp_path, now)["phase"] == "cooldown"
            now += COOLDOWN - 10
        elif runs == 1:
            assert request_refresh(tmp_path, now)["phase"] == "queued"
        else:
            assert status(read(tmp_path), now)["phase"] == "cooldown"
            assert read(tmp_path)["result"] == "failed"
            assert read(tmp_path)["last_success"] == 100
            raise RuntimeError("test done")
        now += seconds

    with pytest.raises(RuntimeError, match="test done"):
        poll(tmp_path, refresh, sleep=sleep, clock=lambda: now)
    assert runs == 2


def test_disabled_worker_does_not_fetch_at_startup(tmp_path: Path) -> None:
    configure(tmp_path, False, 100)

    def refresh() -> None:
        pytest.fail("disabled worker must not contact a vendor")

    def sleep(_seconds: float) -> None:
        raise RuntimeError("test done")

    with pytest.raises(RuntimeError, match="test done"):
        poll(tmp_path, refresh, sleep=sleep, clock=lambda: 100)
    assert status(read(tmp_path), 100)["phase"] == "disabled"


def test_controlled_worker_honors_initial_opt_out_and_keeps_saved_preference(tmp_path: Path) -> None:
    def refresh() -> None:
        pytest.fail("disabled control must not contact a vendor")

    def sleep(_seconds: float) -> None:
        raise RuntimeError("test done")

    with pytest.raises(RuntimeError, match="test done"):
        poll(tmp_path, refresh, sleep=sleep, clock=lambda: 100, enabled_by_default=False)
    assert status(read(tmp_path), 100)["phase"] == "disabled"
    with pytest.raises(RuntimeError, match="test done"):
        poll(tmp_path, refresh, sleep=sleep, clock=lambda: 200, enabled_by_default=True)
    assert status(read(tmp_path), 200)["phase"] == "disabled"
