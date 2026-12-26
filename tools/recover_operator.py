"""Interactive host-only replacement of a disabled database-backed Operator password."""

import getpass
import json
import sys
from pathlib import Path

from sqlalchemy import Connection, create_engine, text

from beacon.local_auth import hash_password, verify_password
from beacon.login_protection import DISABLE_AT
from beacon.password_policy import validate_new_password
from tools.compose_service import OWNER, db_url


def replace_disabled(conn: Connection, principal: str, workspace: str, marker: str, password: str) -> None:
    binding = {"actor": principal, "workspace": workspace, "marker": marker}
    row = conn.execute(text("""
        SELECT b.username, b.password_hash, b.initial_hash FROM public.bootstrap_local_credential b
        JOIN public.local_login_attempts a ON a.username=b.username
        WHERE b.singleton AND b.state='ACTIVE' AND b.principal_id=:actor
          AND b.workspace_id=:workspace AND b.tombstone_hash=:marker AND a.failures>=:limit
        FOR UPDATE OF a, b
    """), {**binding, "limit": DISABLE_AT}).one_or_none()
    if row is None:
        raise PermissionError
    validate_new_password(password, username=row.username)
    if any(verify_password(password, encoded) for encoded in (row.password_hash, row.initial_hash, marker)
           if encoded):
        raise ValueError
    conn.execute(text("""
        UPDATE public.bootstrap_local_credential SET password_hash=:replacement,
            initial_expires_at=NULL WHERE singleton
    """), {"replacement": hash_password(password)})
    conn.execute(text("DELETE FROM public.bootstrap_password_nonce"))
    conn.execute(text("DELETE FROM public.bootstrap_recovery_challenges WHERE principal_id=:actor"), binding)
    conn.execute(text("""
        DELETE FROM public.auth_sessions WHERE principal_id=:actor
        AND entra_tenant_id='00000000-0000-0000-0000-000000000000'
    """), binding)
    conn.execute(text("""
        UPDATE public.local_login_attempts SET failures=0,locked_until=NULL WHERE username=:name
    """), {"name": row.username})
    conn.execute(text("""
        INSERT INTO public.audit_events(tenant_id,id,actor_id,action,object_id)
        VALUES (:workspace,gen_random_uuid(),:actor,'ACCOUNT_PASSWORD_RECOVERED',:actor)
    """), binding)


def main() -> None:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        sys.exit("Use an interactive terminal on the Docker host.")
    try:
        values = json.loads(Path("/bootstrap/installation.json").read_text())
        password = getpass.getpass("New Operator password (16 or more characters): ")
        if password != getpass.getpass("Confirm password: "):
            sys.exit("Passwords differ.")
        engine = create_engine(
            db_url(OWNER, values["BEACON_RUNTIME_OWNER_DB_PASSWORD"]), hide_parameters=True
        )
        with engine.begin() as conn:
            replace_disabled(conn, values["BEACON_RUNTIME_OPERATOR_ID"], values["BEACON_RUNTIME_TENANT_ID"],
                             values["BEACON_RUNTIME_OPERATOR_HASH"], password)
    except Exception:
        sys.exit("Recovery failed. Check the disabled account, installation and password policy.")
    print("Operator password replaced. Sign in with the new password.")


if __name__ == "__main__":
    main()
