"""Cisco full-catalog scheduling must not mistake unscanned paths for observations."""

import pytest

from fortiwatch.cisco_scan_plan import plan_recent_history, plan_scan

A = "2017/cisco-a.json"
B = "2024/cisco-b.json"
C = "2026/cisco-c.json"
D = "2026/cisco-d.json"
CHANGES = {A: "2017-01-01T00:00:00Z", B: "2024-01-01T00:00:00Z",
           C: "2026-01-01T00:00:00Z"}


def test_recent_baseline_is_unchanged():
    observed, paths, pending, after = plan_scan(CHANGES, None, 1)
    assert (observed, paths, pending, after) == ({A: CHANGES[A], B: CHANGES[B]}, [C], 1, "")


def test_backfill_retains_all_unscanned_paths():
    observed, paths, pending, after = plan_scan(CHANGES, None, 1, backfill=True)
    assert (observed, paths, pending, after) == ({}, [C], 3, "")
    observed[C] = CHANGES[C]
    observed, paths, pending, after = plan_scan(CHANGES, (observed, C), 1, backfill=True)
    assert (paths, pending, after) == ([A], 2, C)
    # Failed A is not recorded. Rotation must still allow B to proceed.
    observed, paths, pending, after = plan_scan(CHANGES, (observed, A), 1, backfill=True)
    assert (paths, pending, after) == ([B], 2, A)
    observed[B] = CHANGES[B]
    observed, paths, pending, after = plan_scan(CHANGES, (observed, B), 1, backfill=True)
    assert (paths, pending, after) == ([A], 1, B)
    observed[A] = CHANGES[A]
    assert plan_scan(CHANGES, (observed, A), 1, backfill=True) == (CHANGES, [], 0, A)


def test_changed_and_new_paths_remain_eligible_after_backfill():
    updated = {B: CHANGES[B], C: CHANGES[B], D: CHANGES[B]}
    observed, paths, pending, _ = plan_scan(updated, (CHANGES, A), 2, backfill=True)
    assert A not in observed
    assert paths == [C, D] and pending == 2
    assert CHANGES[A] == "2017-01-01T00:00:00Z"


@pytest.mark.parametrize("limit", [0, 51])
def test_scan_limit_is_bounded(limit):
    with pytest.raises(ValueError, match="scan limit"):
        plan_scan(CHANGES, None, limit, backfill=True)


def test_backfill_prioritizes_newest_pending_without_resetting_observations():
    changes = {
        A: CHANGES[A], B: CHANGES[B], C: CHANGES[C],
        D: "2026-12-02T00:00:00Z",
    }
    # Previously completed C must not be re-downloaded.
    observed, paths, pending, after = plan_scan(changes, ({C: changes[C]}, A), 2, backfill=True)
    assert observed == {C: changes[C]}
    assert paths == [D, B] and pending == 3 and after == A
    # The same checkpoint, in recent-only mode, retains the original rotation.
    assert plan_scan(changes, ({C: changes[C]}, A), 2)[1] == [B, D]


def test_backfill_prioritizes_updated_observed_path():
    changes = {**CHANGES, A: "2026-12-02T00:00:00Z", D: "2025-01-01T00:00:00Z"}
    observed, paths, pending, _ = plan_scan(changes, ({A: CHANGES[A]}, A), 2, backfill=True)
    assert observed[A] == CHANGES[A]
    assert paths == [A, B] and pending == 4


def test_repeated_recent_failure_does_not_starve_historical_paths():
    changes = {**CHANGES, D: "2026-12-02T00:00:00Z"}
    checkpoint = ({}, "")
    for expected, expected_order in [(A, [D, A]), (B, [D, B]), (C, [C, D])]:
        observed, paths, pending, _ = plan_scan(changes, checkpoint, 2, backfill=True)
        assert paths == expected_order
        assert pending == 4 - len(observed)
        # Simulate persistent failure for D and successful historical observation.
        observed[expected] = changes[expected]
        checkpoint = (observed, paths[-1])
    assert plan_scan(changes, checkpoint, 2, backfill=True)[1:3] == ([D], 1)


def test_backfill_budget_and_progress_for_odd_limit():
    changes = {f"2017/cisco-{i:02}.json": f"2025-01-{i + 1:02}T00:00:00Z" for i in range(10)}
    checkpoint = ({}, "")
    failed = max(changes)
    seen = set()
    for _ in range(10):
        observed, paths, pending, after = plan_scan(changes, checkpoint, 3, backfill=True)
        assert len(paths) == len(set(paths)) == min(3, pending)
        if not paths:
            break
        for path in paths:
            if path != failed:
                assert path not in seen
                seen.add(path)
                observed[path] = changes[path]
        checkpoint = (observed, paths[-1])
    assert seen == set(changes) - {failed}
    assert plan_scan(changes, checkpoint, 3, backfill=True)[1:3] == ([failed], 1)


def test_backfill_uses_source_timestamp_not_filename_year():
    changes = {
        A: "2026-12-02T12:00:00Z",
        B: "2026-12-02T11:00:00Z",
        C: "2026-12-01T00:00:00Z",
        D: "2026-11-30T00:00:00Z",
    }
    assert plan_scan(changes, ({}, A), 2, backfill=True)[1] == [A, B]


def test_recent_history_filters_index_year_and_scans_fresh_changes_first():
    oldest = "2017/cisco-old.json"
    first = "2026/cisco-a.json"
    second = "2025/cisco-z.json"
    third = "2024/cisco-b.json"
    changes = {
        oldest: "2026-12-19T13:00:00Z",
        first: "2026-12-19T12:00:00Z",
        second: "2025-03-19T12:00:00Z",
        third: "2024-12-19T11:00:00Z",
    }
    assert plan_recent_history(changes, {}, {}, 2, cutoff_year=2024) == ([first, second], {}, 3)
    retry = {first: changes[first]}
    assert plan_recent_history(
        changes, {second: changes[second]}, retry, 1, cutoff_year=2024,
    ) == ([third], retry, 2)
    assert plan_recent_history(
        changes, {second: changes[second], third: changes[third]}, retry, 1, cutoff_year=2024,
    ) == ([first], retry, 1)
    updated = {**changes, first: "2026-12-20T12:00:00Z"}
    assert plan_recent_history(updated, {}, retry, 1, cutoff_year=2026) == ([first], {}, 1)
