"""Private bootstrap recovery proofs: synthetic PostgreSQL and unpublished mailbox proof fixtures."""

import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import insert, select, text
from sqlalchemy.exc import ProgrammingError
from test_bootstrap_credential import NEW, OLD, _client, _login, cutover  # noqa: F401

from fortiwatch.bootstrap_credential import activate_cutover, begin_cutover, bootstrap_password_hash
from fortiwatch.bootstrap_recovery import (
    bootstrap_recovery_eligible,
    redeem_bootstrap_recovery,
    verify_bootstrap_recovery_email,
)
from fortiwatch.db import AuthSession
from fortiwatch.local_recovery import _digest
from fortiwatch.sessions import _digest as session_digest
from fortiwatch.sessions import complete_local_login

pytestmark = pytest.mark.integration
EMAIL = "synthetic-bootstrap-recovery@example.test"
RECOVERED = "synthetic-different-recovered-password"


def _proof(conn, local, *, purpose, password_hash, session_hash=None, address=EMAIL):
    token = secrets.token_urlsafe(32)
    conn.execute(
        text("""
        INSERT INTO bootstrap_recovery_challenges
            (purpose, principal_id, email, digest, credential_stamp, session_hash, expires_at)
        VALUES (:purpose,:principal,:email,:digest,:stamp,:session,clock_timestamp()+interval '15 minutes')
        ON CONFLICT (purpose) DO UPDATE SET principal_id=EXCLUDED.principal_id,email=EXCLUDED.email,
            digest=EXCLUDED.digest,credential_stamp=EXCLUDED.credential_stamp,session_hash=EXCLUDED.session_hash,
            expires_at=EXCLUDED.expires_at
    """),
        {
            "purpose": purpose,
            "principal": local.principal_id,
            "email": address,
            "digest": _digest(token),
            "stamp": _digest(password_hash),
            "session": session_hash,
        },
    )
    return token


@pytest.mark.parametrize("mode", ["local", "hybrid"])
def test_active_bootstrap_only_can_confirm_and_rotate_without_binding_writes(cutover, mode):  # noqa: F811
    owner, app, app_url, configured, entra, backup = cutover
    with app.begin() as conn:
        assert not bootstrap_recovery_eligible(conn, configured, mode)
    with owner.begin() as conn:
        # Receipt/challenge state from a future mail producer is represented only by disposable proofs.
        conn.execute(text("TRUNCATE bootstrap_recovery_challenges, bootstrap_recovery_address"))
        plan = begin_cutover(
            conn,
            configured,
            mode=mode,
            verified_backup_id=backup,
            current_password=OLD,
            new_password=NEW,
        )
    local = replace(configured, password_hash=plan.marker, bootstrap_database_credential=True)
    with app.begin() as conn:
        assert not bootstrap_recovery_eligible(conn, local, mode)
    with owner.begin() as conn:
        activate_cutover(conn, local, mode=mode, verified_backup_id=backup)
    for sql in (
        "UPDATE bootstrap_local_credential SET state='ACTIVE'",
        "SELECT * FROM bootstrap_recovery_address",
        "SELECT * FROM bootstrap_recovery_challenges",
    ):
        with pytest.raises(ProgrammingError), app.begin() as conn:
            conn.execute(text(sql))
    with app.begin() as conn:
        assert bootstrap_recovery_eligible(conn, local, mode)
        assert not bootstrap_recovery_eligible(conn, configured, mode)
        assert not bootstrap_recovery_eligible(conn, local, "hybrid" if mode == "local" else "local")
        current_hash = bootstrap_password_hash(conn, local, mode)
    origin = complete_local_login(owner, local.session_key, local.principal_id, local.customer_tenant_id)
    other = complete_local_login(owner, local.session_key, local.principal_id, local.customer_tenant_id)
    first_session = session_digest(local.session_key, origin.cookie)
    other_session = session_digest(local.session_key, other.cookie)
    entra_session = secrets.token_hex(32)
    with owner.begin() as conn:
        conn.execute(
            insert(AuthSession).values(
                id_hash=entra_session,
                csrf_hash=secrets.token_hex(32),
                principal_id=entra.viewer_id,
                entra_tenant_id=entra.tenant_id,
                selected_customer_tenant_id=local.customer_tenant_id,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
        proof = _proof(conn, local, purpose="verify", password_hash=current_hash, session_hash=first_session)
    with app.begin() as conn:
        assert not verify_bootstrap_recovery_email(conn, configured, mode=mode, token=proof)
        assert verify_bootstrap_recovery_email(conn, local, mode=mode, token=proof)
        assert not verify_bootstrap_recovery_email(conn, local, mode=mode, token=proof)
    with owner.begin() as conn:
        stale = _proof(conn, local, purpose="reset", password_hash=current_hash, address="stale@example.test")
    with app.begin() as conn:
        assert not redeem_bootstrap_recovery(conn, local, mode=mode, token=stale, new_password=RECOVERED)
    with owner.begin() as conn:
        token = _proof(conn, local, purpose="reset", password_hash=current_hash)
    with app.begin() as conn:
        assert not redeem_bootstrap_recovery(conn, local, mode=mode, token=token, new_password=NEW)

    def try_redeem():
        with app.begin() as conn:
            return redeem_bootstrap_recovery(conn, local, mode=mode, token=token, new_password=RECOVERED)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _: try_redeem(), range(2))) == [False, True]
    with owner.begin() as conn:
        row = conn.execute(
            text("SELECT state, auth_mode,tombstone_hash FROM bootstrap_local_credential")
        ).one()
        assert row == ("ACTIVE", mode, plan.marker)
        remaining = set(
            conn.scalars(
                select(AuthSession.id_hash).where(
                    AuthSession.id_hash.in_([first_session, other_session, entra_session]),
                )
            )
        )
        assert remaining == {entra_session}
    with _client(local, entra, app_url, mode) as browser:
        assert _login(browser, local.username, OLD).status_code == 401
        assert _login(browser, local.username, NEW).status_code == 401
        assert _login(browser, local.username, RECOVERED).status_code == 204
