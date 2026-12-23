"""Transactional security mail without real recipients or external SMTP."""

import pytest
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from test_local_recovery_boundary import ADDRESS, NEW, OLD, ORIGIN, _enroll, accounts  # noqa: F401
from test_local_recovery_mail import worker  # noqa: F401

from fortiwatch.local_recovery import redeem_reset, request_reset, start_enrollment, verify_enrollment
from fortiwatch.local_recovery_mail import deliver_account_security_notice_one
from fortiwatch.smtp_delivery import SMTPSettings

pytestmark = pytest.mark.integration
SECOND = "second@example.test"


def test_notice_follows_successful_recovery_and_verified_address_change(accounts, worker):  # noqa: F811
    owner, tenant, principal, _, _, username = accounts
    settings = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")
    messages = []
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE public.account_security_notices"))

    def drain():
        return deliver_account_security_notice_one(
            worker, settings=settings, sender=lambda *_args, **message: messages.append(message),
        )

    with pytest.raises(ProgrammingError), worker.connect() as conn:
        conn.execute(text("SELECT recipient FROM public.account_security_notices"))

    with owner.begin() as conn:
        _enroll(conn, tenant, principal)
        proof = request_reset(conn, username=username, configured_origin=ORIGIN)
    assert drain() is None

    token = proof.link.rsplit("/", 1)[1]
    with owner.connect() as conn:
        assert not redeem_reset(conn, token=token, new_password=OLD, tenant=tenant)
        assert redeem_reset(conn, token=token, new_password=NEW, tenant=tenant)
        conn.rollback()
    assert drain() is None

    with owner.begin() as conn:
        assert redeem_reset(conn, token=token, new_password=NEW, tenant=tenant)
    assert drain() == "ACCEPTED"
    assert drain() is None
    assert messages[-1]["recipients"] == [ADDRESS]
    assert messages[-1]["subject"] == "Beacon password changed"
    assert token not in messages[-1]["body"] and NEW not in messages[-1]["body"]

    with owner.begin() as conn:
        proof = start_enrollment(conn, principal=principal, current_password=NEW, email=SECOND,
                                 configured_origin=ORIGIN)
    assert drain() is None

    with owner.begin() as conn:
        assert verify_enrollment(conn, principal=principal, token=proof.link.rsplit("/", 1)[1], tenant=tenant)
    assert drain() == "ACCEPTED"
    assert drain() is None
    assert messages[-1]["recipients"] == [ADDRESS]
    assert messages[-1]["subject"] == "Beacon recovery email changed"
    assert SECOND not in messages[-1]["body"]
