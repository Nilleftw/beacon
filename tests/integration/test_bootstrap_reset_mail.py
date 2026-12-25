"""Private protected reset delivery and mailbox proofs on disposable services."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from email import policy
from email.parser import BytesParser

import pytest
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from test_bootstrap_credential import NEW, OLD, cutover  # noqa: F401
from test_local_recovery_boundary import ORIGIN
from test_local_recovery_mail import _recovery_plain, _settings, relay_module, worker  # noqa: F401

from fortiwatch.bootstrap_credential import activate_cutover, begin_cutover, bootstrap_password_hash
from fortiwatch.bootstrap_recovery import redeem_bootstrap_recovery
from fortiwatch.local_auth import verify_password
from fortiwatch.local_recovery_http import _submit_reset_intake
from fortiwatch.local_recovery_mail import deliver_bootstrap_reset_one
from fortiwatch.smtp_delivery import SMTPDeliveryError

pytestmark = pytest.mark.integration
EMAIL = "reset-protected@example.test"
RECOVERED = "synthetic-bootstrap-recovered-password"


@pytest.mark.parametrize("mode", ["local", "hybrid"])
@pytest.mark.parametrize("uncertain", [False, True])
def test_protected_reset_typed_worker_and_single_use(cutover, worker, relay_module, mode, uncertain):  # noqa: F811
    owner, app, _, configured, _, backup = cutover
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE bootstrap_reset_intake, bootstrap_reset_mail_job, "
                          "bootstrap_recovery_challenges, bootstrap_recovery_address, "
                          "local_recovery_rate_windows"))
        plan = begin_cutover(conn, configured, mode=mode, verified_backup_id=backup,
                             current_password=OLD, new_password=NEW)
    local = replace(configured, password_hash=plan.marker, bootstrap_database_credential=True)
    for engine in (worker, app):
        for table in ("bootstrap_reset_mail_job", "bootstrap_reset_intake", "bootstrap_recovery_address"):
            with pytest.raises(ProgrammingError), engine.begin() as conn:
                conn.execute(text(f"SELECT * FROM {table}"))
    for engine, sql in (
        (worker, "SELECT public.prune_bootstrap_reset_mail()"),
        (app, "SELECT public.resolve_bootstrap_reset_intake()"),
        (app, "SELECT public.claim_bootstrap_reset_mail(NULL)"),
    ):
        with pytest.raises(ProgrammingError), engine.begin() as conn:
            conn.execute(text(sql))

    def submit(username, peer="198.51.100.2"):
        with app.begin() as conn:
            return _submit_reset_intake(conn, local, username, peer, managed=False, protected_mode=mode)

    def resolve():
        with worker.begin() as conn:
            conn.execute(text("SELECT public.resolve_bootstrap_reset_intake()"))

    assert submit(local.username) is None
    resolve()
    with owner.begin() as conn:
        assert not conn.scalar(text("SELECT EXISTS(SELECT 1 FROM bootstrap_reset_mail_job)"))
        activate_cutover(conn, local, mode=mode, verified_backup_id=backup)
        conn.execute(text(
            "INSERT INTO bootstrap_recovery_address VALUES (true,:p,:email,clock_timestamp())"
        ), {"p": local.principal_id, "email": EMAIL})
    assert submit("unknown-account") is submit(local.username) is None
    resolve()
    resolve()
    with owner.begin() as conn:
        assert conn.scalar(text("SELECT count(*) FROM bootstrap_reset_mail_job")) == 1
        conn.execute(text("UPDATE bootstrap_recovery_address SET "
                          "email='different@example.test',verified_at=clock_timestamp()"))
    assert deliver_bootstrap_reset_one(worker, settings=_settings(587), configured_origin=ORIGIN) is None
    with owner.begin() as conn:
        assert conn.scalar(text("SELECT status FROM bootstrap_reset_mail_job")) == "FAILED"
        conn.execute(text("UPDATE bootstrap_reset_mail_job SET next_request_at=clock_timestamp()"))
        conn.execute(text("UPDATE bootstrap_recovery_address SET email=:email,verified_at=clock_timestamp()"),
                     {"email": EMAIL})
    assert submit(local.username) is None
    assert submit(local.username, "198.51.100.3") is None
    with owner.begin() as conn:
        # Fourth request in the same fixed window remains throttled even from a different peer.
        assert conn.scalar(text("SELECT count(*) FROM bootstrap_reset_intake")) == 1
    if uncertain:
        attempts = 0

        def sender(*args, **kwargs):
            nonlocal attempts
            attempts += 1
            raise SMTPDeliveryError("synthetic-acceptance-unknown", outcome="uncertain")

        for expected in ("UNCERTAIN", None):
            assert deliver_bootstrap_reset_one(
                worker, settings=_settings(587), configured_origin=ORIGIN, sender=sender,
            ) == expected
        assert attempts == 1
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT status FROM bootstrap_reset_mail_job")) == "UNCERTAIN"
            assert conn.scalar(text("SELECT count(*) FROM bootstrap_recovery_challenges")) == 1
        return
    support, tls = relay_module
    with support._relay("starttls", tls) as relay:
        def deliver():
            return deliver_bootstrap_reset_one(
                worker, settings=_settings(relay.server_address[1]), configured_origin=ORIGIN,
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: deliver(), range(2)))
        assert outcomes.count("ACCEPTED") == outcomes.count(None) == 1
        assert deliver() is None
        assert len(relay.messages) == 1
        assert all(secure for secure, verb in relay.transcript if verb in {b"MAIL", b"RCPT", b"DATA"})
        msg = BytesParser(policy=policy.default).parsebytes(relay.messages[0])
        assert msg["To"] == EMAIL
        token = _recovery_plain(msg).split(f"{ORIGIN}/#/local-recovery/reset/", 1)[1].strip()
    with app.begin() as conn:
        assert redeem_bootstrap_recovery(conn, local, mode=mode, token=token, new_password=RECOVERED)
        assert not redeem_bootstrap_recovery(conn, local, mode=mode, token=token, new_password=NEW)
        current = bootstrap_password_hash(conn, local, mode)
        assert verify_password(RECOVERED, current) and not verify_password(NEW, current)
    with owner.begin() as conn:
        assert conn.scalar(text("SELECT tombstone_hash FROM bootstrap_local_credential")) == plan.marker
