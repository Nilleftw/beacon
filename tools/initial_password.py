"""Host administrator only. No output before the access record commits."""

import base64
import hmac
import json
import secrets
import sys
from pathlib import Path

import psycopg

from beacon.local_auth import hash_password, verify_password
from tools.compose_service import OWNER, db_url


def derive_password(key: str, nonce: bytes) -> str:
    """Combine independent installation and database secrets. Neither alone is sufficient."""
    return base64.urlsafe_b64encode(hmac.digest(key.encode(), nonce, "sha256")).decode().rstrip("=")


def retrieve() -> str:
    values = json.loads(Path("/bootstrap/installation.json").read_text())
    key = values["BEACON_RUNTIME_INITIAL_KEY"]
    with psycopg.connect(db_url(OWNER, values["BEACON_RUNTIME_OWNER_DB_PASSWORD"], driver=False)) as conn:
        row = conn.execute(
            "SELECT principal_id, password_hash, initial_expires_at > clock_timestamp() "
            "FROM public.bootstrap_local_credential "
            "WHERE singleton AND state='ACTIVE' AND principal_id=%s AND workspace_id=%s "
            "AND tombstone_hash=%s AND password_hash=initial_hash FOR UPDATE",
            (
                values["BEACON_RUNTIME_OPERATOR_ID"],
                values["BEACON_RUNTIME_TENANT_ID"],
                values["BEACON_RUNTIME_OPERATOR_HASH"],
            ),
        ).fetchone()
        if not row:
            raise PermissionError
        nonce = conn.execute("SELECT nonce FROM public.bootstrap_password_nonce WHERE singleton").fetchone()
        if not nonce:
            raise PermissionError
        password = derive_password(key, nonce[0])
        if not verify_password(password, row[1]):
            raise PermissionError
        if not row[2]:
            # Only the trusted host can rotate an expired, still-pending setup password.
            new_nonce = secrets.token_bytes(32)
            password = derive_password(key, new_nonce)
            encoded = hash_password(password)
            conn.execute("UPDATE public.bootstrap_password_nonce SET nonce=%s WHERE singleton", (new_nonce,))
            conn.execute(
                "UPDATE public.bootstrap_local_credential SET password_hash=%s, initial_hash=%s, "
                "initial_expires_at=clock_timestamp() + interval '1 hour' WHERE singleton",
                (encoded, encoded),
            )
        conn.execute("INSERT INTO public.bootstrap_password_reads (principal_id) VALUES (%s)", (row[0],))
    return password


if __name__ == "__main__":
    if not sys.stdout.isatty() or not sys.stdin.isatty():
        sys.exit("Use an interactive terminal on the Docker host.")
    try:
        print(retrieve())
    except Exception:
        sys.exit("No pending generated password available. Check setup and database health.")
