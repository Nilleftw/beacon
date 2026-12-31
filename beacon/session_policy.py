"""Installation-wide session policy and monotonic authenticated-session limits."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass
from uuid import UUID

from sqlalchemy import Connection, text

DEFAULT_IDLE = 30
DEFAULT_MAXIMUM = 8 * 60
IDLE_MIN, IDLE_MAX = 5, 60
MAXIMUM_MIN, MAXIMUM_MAX = 15, 24 * 60
ACTIVITY_SECONDS = 5
_AUDIT_PREFIX = UUID("f0b495a7-c60d-4c6f-9bea-b1c000000000").int


@dataclass(frozen=True)
class SessionPolicy:
    idle_minutes: int
    maximum_minutes: int
    effective_idle_minutes: int
    effective_maximum_minutes: int
    deployment_maximum_minutes: int | None

    def payload(self) -> dict[str, int | None]:
        return asdict(self)


def valid_policy(values: object) -> bool:
    return bool(isinstance(values, dict) and set(values) == {"idle_minutes", "maximum_minutes"}
                and all(type(value) is int for value in values.values())
                and IDLE_MIN <= values["idle_minutes"] <= IDLE_MAX
                and MAXIMUM_MIN <= values["maximum_minutes"] <= MAXIMUM_MAX
                and values["idle_minutes"] <= values["maximum_minutes"])


def effective(idle: int, maximum: int, cap: int | None) -> SessionPolicy:
    if not valid_policy({"idle_minutes": idle, "maximum_minutes": maximum}):
        raise ValueError("Invalid persisted session policy")
    if cap is not None and (type(cap) is not int or not 15 <= cap <= DEFAULT_MAXIMUM):
        raise ValueError("Invalid deployment session cap")
    effective_max = min(maximum, cap) if cap is not None else maximum
    return SessionPolicy(idle, maximum, min(idle, effective_max), effective_max, cap)


def read_policy(conn: Connection, cap: int | None = None, *, lock: bool = False) -> SessionPolicy:
    sql = "SELECT idle_minutes,maximum_minutes FROM public.session_policy WHERE singleton"
    row = conn.execute(text(sql + (" FOR SHARE" if lock else ""))).one()
    return effective(row.idle_minutes, row.maximum_minutes, cap)


def policy_for_login(conn: Connection, deployment_maximum_minutes: int | None = None) -> SessionPolicy:
    # Serialize fresh authentication with tightening, until its session row is
    # inserted. The setter holds the same singleton row exclusively.
    return read_policy(conn, deployment_maximum_minutes, lock=True)


def _clamp_sessions(conn: Connection, policy: SessionPolicy) -> None:
    # PostgreSQL LEAST ignores NULL. Preserve NULL absolute deadlines for
    # legacy fixed sessions; a policy change must never make them renewable.
    # UPDATE expressions reference the locked current row, not a stale CTE
    # snapshot, if an activity/refresh transaction commits while we wait.
    conn.execute(text("""
        UPDATE public.auth_sessions SET
          idle_timeout_minutes=least(coalesce(idle_timeout_minutes,30),:idle),
          expires_at=least(expires_at,
              coalesce(last_activity_at,created_at)
                  +make_interval(mins=>least(coalesce(idle_timeout_minutes,30),:idle)),
              created_at+make_interval(mins=>:absolute),absolute_expires_at),
          absolute_expires_at=CASE WHEN absolute_expires_at IS NOT NULL THEN
              least(absolute_expires_at,created_at+make_interval(mins=>:absolute)) END,
          entra_idle_expires_at=CASE WHEN entra_idle_expires_at IS NOT NULL THEN
              least(entra_idle_expires_at,
                coalesce(last_activity_at,created_at)
                    +make_interval(mins=>least(coalesce(idle_timeout_minutes,30),:idle)),
                created_at+make_interval(mins=>:absolute)) END,
          entra_role_expires_at=CASE WHEN entra_role_expires_at IS NOT NULL THEN
              least(entra_role_expires_at,created_at+make_interval(mins=>:absolute)) END
        WHERE principal_id IS NOT NULL
          AND least(coalesce(entra_idle_expires_at,expires_at),absolute_expires_at)>clock_timestamp()
    """), {"idle": policy.effective_idle_minutes, "absolute": policy.effective_maximum_minutes})


def save_policy(
    conn: Connection, idle: int, maximum: int, cap: int | None,
    *, revalidate: Callable[[], None] | None = None,
) -> tuple[SessionPolicy, bool]:
    proposed = effective(idle, maximum, cap)
    before = conn.execute(text("""
        SELECT idle_minutes,maximum_minutes FROM public.session_policy WHERE singleton FOR UPDATE
    """)).one()
    if revalidate is not None:
        revalidate()  # A previous tightening may have expired this waiting Operator.
    changed = (before.idle_minutes, before.maximum_minutes) != (idle, maximum)
    if changed:
        conn.execute(text("""
            UPDATE public.session_policy SET idle_minutes=:idle,maximum_minutes=:maximum WHERE singleton
        """), {"idle": idle, "maximum": maximum})
        _clamp_sessions(conn, proposed)
    return proposed, changed


def enforce_deployment_cap(conn: Connection, cap: int | None) -> None:
    # Run before accepting requests after a deployment configuration change.
    # Always take the exclusive policy lock before changing session deadlines.
    if cap is None:
        return
    row = conn.execute(text("""
        SELECT idle_minutes,maximum_minutes FROM public.session_policy WHERE singleton FOR UPDATE
    """)).one()
    _clamp_sessions(conn, effective(row.idle_minutes, row.maximum_minutes, cap))


def audit_id(idle: int, maximum: int) -> UUID:
    if not valid_policy({"idle_minutes": idle, "maximum_minutes": maximum}):
        raise ValueError("Invalid session audit values")
    return UUID(int=_AUDIT_PREFIX | (idle << 16) | maximum)


def audit_label(identifier: UUID) -> str | None:
    if identifier.int & ~0xFFFFFFFF != _AUDIT_PREFIX:
        return None
    idle, maximum = (identifier.int >> 16) & 0xFFFF, identifier.int & 0xFFFF
    if not valid_policy({"idle_minutes": idle, "maximum_minutes": maximum}):
        return None
    return f"Idle {idle} min; maximum {maximum} min"
