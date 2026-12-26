import pytest

from fortiwatch.login_protection import delay, valid_policy


def test_progression_and_safe_bounds():
    assert [delay(i, 5, 60, 15) for i in range(4, 11)] == [0, 60, 120, 240, 480, 900, 900]
    assert delay(99, 3, 30, 60) == 3600
    assert valid_policy(dict(failed_attempts=3, initial_seconds=30, maximum_minutes=1))
    assert valid_policy(dict(failed_attempts=10, initial_seconds=300, maximum_minutes=60))


@pytest.mark.parametrize("change", [
    {"failed_attempts": 2}, {"failed_attempts": 11}, {"failed_attempts": 3.0},
    {"initial_seconds": 29}, {"initial_seconds": 301}, {"initial_seconds": "60"},
    {"maximum_minutes": True}, {"maximum_minutes": 61}, {"maximum_minutes": 0},
    {"initial_seconds": 61, "maximum_minutes": 1}, {"disabled": False},
])
def test_invalid_policy(change):
    assert not valid_policy(dict(failed_attempts=5, initial_seconds=60, maximum_minutes=15) | change)
