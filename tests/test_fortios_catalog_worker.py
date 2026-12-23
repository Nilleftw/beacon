import subprocess

import pytest

from tools.run_fortios_catalog import REFRESH_INTERVAL, run


@pytest.mark.parametrize("fails", [False, True])
def test_refresh_starts_immediately_and_retries_on_schedule(fails: bool) -> None:
    seen: list[float | str] = []
    timestamps = iter([100.0, 130.0])
    stop = RuntimeError("end clock simulation")

    def refresh() -> None:
        seen.append("refresh")
        if fails:
            raise subprocess.TimeoutExpired("refresh", 30)

    def sleep(seconds: float) -> None:
        seen.append(seconds)
        raise stop

    def check() -> float:
        return next(timestamps)

    with pytest.raises(RuntimeError, match="end clock simulation"):
        run(refresh, sleep=sleep, monotonic=check)
    assert seen == ["refresh", REFRESH_INTERVAL - 30]
