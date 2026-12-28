"""Bounded Cisco discovery scheduling, independent of storage and transport."""

from bisect import bisect_right
from datetime import datetime


def plan_scan(
    changes: dict[str, str], previous: tuple[dict[str, str], str] | None,
    limit: int, *, backfill: bool = False,
) -> tuple[dict[str, str], list[str], int, str]:
    """Return observations, next paths, pending count and previous rotation position."""
    if not 1 <= limit <= 50:
        raise ValueError("Cisco scan limit must be between 1 and 50")
    if previous is None:
        paths = sorted(changes, key=lambda path: (datetime.fromisoformat(changes[path]), path),
                       reverse=True)[:limit]
        if backfill:
            return {}, paths, len(changes), ""
        observed = {path: timestamp for path, timestamp in changes.items() if path not in paths}
        return observed, paths, len(paths), ""
    older, after = previous
    observed = {path: timestamp for path, timestamp in older.items() if path in changes}
    pending = sorted(path for path, timestamp in changes.items() if observed.get(path) != timestamp)
    offset = bisect_right(pending, after)
    rotation = pending[offset:] + pending[:offset]
    # Reserve at most half the budget for the newest pending source timestamps.
    # The other half advances the existing path cursor even when recent downloads fail.
    # With a one-item budget, preserve rotation to avoid starving historical work.
    if backfill and limit > 1 and len(pending) > limit:
        recent = sorted(pending, key=lambda path: (datetime.fromisoformat(changes[path]), path),
                        reverse=True)[:limit // 2]
        prioritized = set(recent)
        historical = [path for path in rotation if path not in prioritized][:limit - len(recent)]
        return observed, recent + historical, len(pending), after
    return observed, rotation[:limit], len(pending), after


def plan_recent_history(
    changes: dict[str, str], observed: dict[str, str], retries: dict[str, str],
    limit: int, *, cutoff_year: int, tracked: frozenset[str] = frozenset(),
) -> tuple[list[str], dict[str, str], int]:
    """Newest outstanding changes first; rotate previously failed paths behind fresh work."""
    if not 1 <= limit <= 50:
        raise ValueError("Cisco scan limit must be between 1 and 50")
    pending = {
        path: stamp for path, stamp in changes.items()
        if (int(path.partition("/")[0]) >= cutoff_year or path in tracked) and observed.get(path) != stamp
    }
    # Keep FIFO order for failed paths. A revised document becomes fresh immediately.
    retries = {path: stamp for path, stamp in retries.items() if pending.get(path) == stamp}
    fresh = sorted(
        pending.keys() - retries.keys(),
        key=lambda path: (datetime.fromisoformat(pending[path]), path),
        reverse=True,
    )
    return (fresh + list(retries))[:limit], retries, len(pending)
