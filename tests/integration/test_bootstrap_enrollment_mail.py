"""Private bootstrap enrollment through disposable PostgreSQL and loopback TLS."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from email import policy
from email.parser import BytesParser
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from test_bootstrap_credential import NEW, OLD, cutover  # noqa: F401
from test_local_recovery_boundary import ORIGIN
from test_local_recovery_mail import _recovery_plain, _settings, relay_module, worker  # noqa: F401

from fortiwatch.bootstrap_credential import activate_cutover, begin_cutover
from fortiwatch.bootstrap_recovery import enqueue_bootstrap_enrollment, verify_bootstrap_recovery_email
from fortiwatch.local_recovery_mail import deliver_bootstrap_enrollment_one
from fortiwatch.sessions import _digest as session_digest
from fortiwatch.sessions import complete_local_login

pytestmark = pytest.mark.integration
EMAIL = "protected-bootstrap@example.test"


@pytest.mark.parametrize("mode", ["local", "hybrid"])
def test_enqueue_tls_same_session_and_execute_only(cutover, worker, relay_module, mode):  # noqa: F811
    owner, app, _, configured, _, backup = cutover
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE bootstrap_enrollment_mail_job, bootstrap_recovery_challenges, "
                          "bootstrap_recovery_address"))
        plan = begin_cutover(conn, configured, mode=mode, verified_backup_id=backup,
                             current_password=OLD, new_password=NEW)
    local = replace(configured, password_hash=plan.marker, bootstrap_database_credential=True)
    for engine in (worker, app):
        with pytest.raises(ProgrammingError), engine.begin() as conn:
            conn.execute(text("SELECT * FROM bootstrap_enrollment_mail_job"))
    with pytest.raises(ProgrammingError), worker.begin() as conn:
        conn.execute(text("SELECT * FROM bootstrap_local_credential"))
    first = complete_local_login(owner, local.session_key, local.principal_id, local.customer_tenant_id)
    sid = session_digest(local.session_key, first.cookie)

    def enroll(conn, password=NEW, session=sid):
        return enqueue_bootstrap_enrollment(
            conn, local, mode=mode, verified_session_hash=session,
            current_password=password, proposed_email=EMAIL, request_id=uuid4()
        )

    with app.begin() as conn:
        assert not enroll(conn)
    with owner.begin() as conn:
        activate_cutover(conn, local, mode=mode, verified_backup_id=backup)
    # Cutover revokes those pre-activation local sessions.
    first = complete_local_login(owner, local.session_key, local.principal_id, local.customer_tenant_id)
    sid = session_digest(local.session_key, first.cookie)
    with app.begin() as conn:
        assert not enroll(conn, OLD, sid)
        assert not enroll(conn, NEW, "0" * 64)
        assert enroll(conn, NEW, sid)
        assert enroll(conn, NEW, sid)
    support, tls = relay_module
    with support._relay("starttls", tls) as relay:
        fn = lambda _: deliver_bootstrap_enrollment_one(  # noqa: E731
            worker, settings=_settings(relay.server_address[1]), configured_origin=ORIGIN
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            result = list(pool.map(fn, range(2)))
        assert result.count("ACCEPTED") == result.count(None) == 1
        assert len(relay.messages) == 1
        msg = BytesParser(policy=policy.default).parsebytes(relay.messages[0])
        assert msg["To"] == EMAIL
        token = _recovery_plain(msg).split(f"{ORIGIN}/#/local-recovery/verify/", 1)[1].strip()
        assert all(secure for secure, verb in relay.transcript if verb in {b"MAIL", b"RCPT", b"DATA"})
    with app.begin() as conn:
        for expected in (True, False):
            assert verify_bootstrap_recovery_email(
                conn, local, mode=mode, token=token,
            ) is expected
    with owner.begin() as conn:
        assert conn.scalar(text("SELECT email FROM bootstrap_recovery_address")) == EMAIL
        assert conn.scalar(text("SELECT proposed_email IS NULL FROM bootstrap_enrollment_mail_job")) is True
        assert conn.scalar(text("SELECT NOT EXISTS(SELECT 1 FROM bootstrap_recovery_challenges)")) is True
        conn.execute(text("UPDATE bootstrap_enrollment_mail_job SET expires_at=now()-interval '1 minute'"))
        conn.execute(text("SELECT cleanup_bootstrap_recovery()"))
        assert conn.scalar(text("SELECT count(*) FROM bootstrap_enrollment_mail_job")) == 0
