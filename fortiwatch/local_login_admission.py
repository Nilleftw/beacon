"""Bound the database state, CPU work and memory allocated to local credentials."""

import hashlib
import hmac

from sqlalchemy import Connection, Engine, text

from fortiwatch.local_recovery_http import _peer_bucket

# Two isolated budgets. Password changes require a valid session and CSRF
# before admission, so anonymous sign-in traffic cannot drain that budget.
_CAPS = {"login": (10, 60, 120), "change": (10, 30, 60)}
_WINDOW = text("SELECT floor(extract(epoch FROM clock_timestamp()) / 60)::bigint")
_COUNTER = text("""
    INSERT INTO public.local_login_rate_windows AS r (purpose, dimension, slot, window_id, attempts)
    VALUES (:purpose, :dimension, :slot, :window_id, 1)
    ON CONFLICT (purpose, dimension, slot) DO UPDATE SET
        attempts = CASE WHEN r.window_id < EXCLUDED.window_id THEN 1 ELSE r.attempts + 1 END,
        window_id = EXCLUDED.window_id
    WHERE r.window_id < EXCLUDED.window_id
       OR (r.window_id = EXCLUDED.window_id AND r.attempts < :cap)
    RETURNING r.attempts
""")


def _slot(key: str, kind: str, value: str, width: int) -> int:
    digest = hmac.new(key.encode(), f"local-login:{kind}:{value}".encode(), hashlib.sha256).digest()
    return int.from_bytes(digest[:8], "big") % width


def admit(engine: Engine, key: str, username: str, peer: str | None, *, change: bool) -> bool:
    purpose = "change" if change else "login"
    pair_cap, peer_cap, global_cap = _CAPS[purpose]
    network = _peer_bucket(peer)
    dimensions = (
        ("pair", _slot(key, "pair", f"{network}:{username.lower()}", 8192), pair_cap),
        ("network", _slot(key, "network", network, 2048), peer_cap),
        ("global", 0, global_cap),
    )
    # Commit admission before the expensive transaction. These row locks must
    # never be held across password hashing. Denials don't increment later bins.
    with engine.begin() as conn:
        window = conn.scalar(_WINDOW)
        for dimension, slot, cap in dimensions:
            if conn.scalar(_COUNTER, dict(purpose=purpose, dimension=dimension, slot=slot,
                                          window_id=window, cap=cap)) is None:
                return False
    return True


def serialize_name(conn: Connection, key: str, username: str) -> None:
    # Parallel requests for a missing name should queue like requests for a real account.
    # Only admitted workers hold these transient locks. No username is stored.
    conn.execute(text("SELECT pg_advisory_xact_lock(1842271602, :slot)"),
                 {"slot": _slot(key, "name", username.lower(), 2**31)})


def reserve_hash_lane(conn: Connection, *, change: bool) -> bool:
    """Reserve one of four transaction-scoped slots across all web workers."""
    # Keep one lane for authenticated changes; the other three are for login.
    lane = text("SELECT pg_try_advisory_xact_lock(1842271601, :lane)")
    return any(conn.scalar(lane, {"lane": i}) for i in (range(3, 4) if change else range(3)))
