"""Installation-wide local password policy. Call only for resolved local identities."""

from datetime import datetime

from sqlalchemy import Connection, text

from fortiwatch.local_auth import verify_password

DISABLE_AT = 100


def policy(conn: Connection) -> dict[str, int]:
    return dict(conn.execute(text(
        "SELECT failed_attempts, initial_seconds, maximum_minutes FROM public.local_login_policy "
        "WHERE singleton"
    )).mappings().one())


def valid_policy(values: object) -> bool:
    return (isinstance(values, dict)
            and set(values) == {"failed_attempts", "initial_seconds", "maximum_minutes"}
            and all(type(value) is int for value in values.values())
            and 3 <= values["failed_attempts"] <= 10
            and 30 <= values["initial_seconds"] <= 300
            and 1 <= values["maximum_minutes"] <= 60
            and values["initial_seconds"] <= values["maximum_minutes"] * 60)


def delay(failures: int, failed_attempts: int, initial_seconds: int, maximum_minutes: int) -> int:
    if failures < failed_attempts:
        return 0
    return min(maximum_minutes * 60, initial_seconds << min(7, failures - failed_attempts))


def lock_attempts(conn: Connection, username: str) -> tuple[int, datetime | None]:
    # Serialize first use too. Never insert an attacker-supplied unknown name.
    conn.execute(text("""
        INSERT INTO public.local_login_attempts(username) VALUES (:name)
        ON CONFLICT DO NOTHING
    """), {"name": username})
    row = conn.execute(text("""
        SELECT failures, locked_until FROM public.local_login_attempts
        WHERE username=:name FOR UPDATE
    """), {"name": username}).one()
    return row.failures, row.locked_until


def available(conn: Connection, username: str) -> bool:
    failures, until = lock_attempts(conn, username)
    return failures < DISABLE_AT and (until is None or until <= conn.scalar(text("SELECT clock_timestamp()")))


def result(conn: Connection, username: str, valid: bool) -> bool:
    """The transaction holds the account's attempt row through credential verification."""
    failures = conn.scalar(text("""
        UPDATE public.local_login_attempts
        SET failures=CASE WHEN :valid THEN 0 ELSE failures+1 END, locked_until=NULL
        WHERE username=:name RETURNING failures
    """), {"name": username, "valid": valid})
    if not valid and failures < DISABLE_AT:
        seconds = delay(failures, **policy(conn))
        if seconds:
            conn.execute(text("""
                UPDATE public.local_login_attempts
                SET locked_until=clock_timestamp()+make_interval(secs => :seconds)
                WHERE username=:name
            """), {"name": username, "seconds": seconds})
    return valid


def verify_enrollment_password(
    conn: Connection, username: str, password: str, credential: str,
) -> bool:
    if not available(conn, username):
        return False
    return result(conn, username, verify_password(password, credential))
