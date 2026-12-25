"""Private queue integration: disposable PostgreSQL and verified loopback TLS only."""

import importlib.util
import os
import re
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor
from email import policy
from email.parser import BytesParser
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError
from test_local_recovery_boundary import ADDRESS, NEW, OLD, ORIGIN, _enroll
from test_local_recovery_boundary import accounts as recovery_accounts  # noqa: F401

from fortiwatch.local_enrollment_mail import confirm_queued_enrollment, enqueue_managed_enrollment
from fortiwatch.local_recovery import redeem_reset
from fortiwatch.local_recovery_mail import (
    deliver_managed_enrollment_one,
    deliver_managed_reset_one,
    enqueue_managed_reset,
)
from fortiwatch.smtp_delivery import SMTPSettings

pytestmark = pytest.mark.integration
RELAY = "127.0.0.1"


@pytest.fixture
def worker():
    url = os.environ.get("FORTIWATCH_DISPOSABLE_RECOVERY_WORKER_DATABASE_URL")
    if not url:
        pytest.skip("disposable restricted recovery worker not configured")
    engine = create_engine(url, hide_parameters=True)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def relay_module(tmp_path, monkeypatch):
    tests = Path(__file__).resolve().parents[1]
    fixture = importlib.util.spec_from_file_location("synthetic_smtp_relay", tests / "test_smtp_delivery.py")
    assert fixture and fixture.loader
    support = importlib.util.module_from_spec(fixture)
    fixture.loader.exec_module(support)
    cert = tmp_path / "synthetic.pem"
    key = tmp_path / "synthetic-key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=synthetic-test", "-addext", f"subjectAltName=IP:{RELAY}",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    client_context = ssl.create_default_context(cafile=str(cert))
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_context)
    return support, server_context


def _settings(port):
    return SMTPSettings(RELAY, port, "starttls", "sender@example.test")


def test_worker_claim_isolate_and_one_reset_email(recovery_accounts, worker, relay_module):  # noqa: F811
    owner, tenant, principal, _, _, username = recovery_accounts
    for table in (
        "managed_local_accounts", "local_recovery_addresses", "auth_sessions", "local_reset_mail_jobs",
    ):
        with pytest.raises(ProgrammingError), worker.connect() as conn:
            conn.execute(text(f"SELECT 1 FROM public.{table} LIMIT 1"))
    with owner.begin() as conn:
        _enroll(conn, tenant, principal)
        key = uuid4()
        assert enqueue_managed_reset(conn, username=username, request_id=key) is None
        assert enqueue_managed_reset(conn, username=username, request_id=key) is None
        assert enqueue_managed_reset(conn, username="unknown", request_id=uuid4()) is None
        count = conn.scalar(
            text("SELECT count(*) FROM local_reset_mail_jobs WHERE principal_id = :principal"),
            {"principal": principal},
        )
        assert count == 1
    support, tls = relay_module
    with support._relay("starttls", tls) as relay:
        def deliver():
            return deliver_managed_reset_one(worker, settings=_settings(relay.server_address[1]),
                                             configured_origin=ORIGIN)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: deliver(), range(2)))
        assert outcomes.count("ACCEPTED") == 1
        assert outcomes.count(None) == 1
        assert len(relay.messages) == 1
        message = BytesParser(policy=policy.default).parsebytes(relay.messages[0])
        assert message["To"] == ADDRESS
        url = re.search(r"https://[^\s]+", _recovery_plain(message)).group()
        assert url.startswith(ORIGIN + "/#/local-recovery/reset/")
        token = url.rsplit("/", 1)[1]
        assert all(secure for secure, verb in relay.transcript if verb in {b"MAIL", b"RCPT", b"DATA"})
    with owner.begin() as conn:
        assert redeem_reset(conn, token=token, new_password=NEW, tenant=tenant)
        assert not redeem_reset(conn, token=token, new_password=NEW, tenant=tenant)


def test_address_changed_after_enqueue_prevents_send(recovery_accounts, worker):  # noqa: F811
    owner, tenant, principal, _, _, username = recovery_accounts
    with owner.begin() as conn:
        _enroll(conn, tenant, principal)
        key = uuid4()
        enqueue_managed_reset(conn, username=username, request_id=key)
        conn.execute(text(
            "UPDATE local_recovery_addresses SET verified_email = 'other@example.test', "
            "verified_at = clock_timestamp() WHERE principal_id = :principal",
        ), {"principal": principal})
    assert deliver_managed_reset_one(worker, settings=_settings(587), configured_origin=ORIGIN,
                                     sender=lambda *_a, **_kw: pytest.fail("stale send")) is None
    with owner.begin() as conn:
        assert conn.scalar(text("SELECT status FROM local_reset_mail_jobs WHERE job_id = :id"), {
            "id": key,
        }) == "FAILED"


@pytest.mark.parametrize(
    ("smtp_mode", "expected"), [("lost-final-reply", "UNCERTAIN"), ("temporary-data", "FAILED")],
)
def test_unconfirmed_or_rejected_security_mail_never_replays(
    recovery_accounts, worker, relay_module, smtp_mode, expected,  # noqa: F811
):
    owner, tenant, principal, _, _, username = recovery_accounts
    with owner.begin() as conn:
        _enroll(conn, tenant, principal)
        enqueue_managed_reset(conn, username=username, request_id=uuid4())
    support, tls = relay_module
    with support._relay(smtp_mode, tls) as relay:
        settings = _settings(relay.server_address[1])
        assert deliver_managed_reset_one(worker, settings=settings, configured_origin=ORIGIN) == expected
        assert deliver_managed_reset_one(worker, settings=settings, configured_origin=ORIGIN) is None
        assert sum(verb == b"DATA" for _, verb in relay.transcript) == 1


def _session(conn, principal, *, local=True):
    return conn.scalar(text(
        "SELECT id_hash FROM auth_sessions WHERE principal_id = :principal "
        "AND (entra_tenant_id = '00000000-0000-0000-0000-000000000000') = :local"
    ), {"principal": principal, "local": local})


def _enrollment(conn, principal, sid, email=ADDRESS, password=OLD):
    enqueue_managed_enrollment(
        conn, principal=principal, session_hash=sid, current_password=password,
        proposed_email=email, request_id=uuid4(),
    )


def _recovery_plain(message):
    """Both MIME alternatives carry the same recovery action, without tracking."""
    plain = message.get_body(preferencelist=("plain",)).get_content()
    html = message.get_body(preferencelist=("html",)).get_content()
    url = re.search(r"https://[^\s]+", plain).group()
    assert f'href="{url}"' in html and url in html
    assert 'src="cid:beacon-wordmark"' in html and 'src="http' not in html
    assert any(part["Content-ID"] == "<beacon-wordmark>" for part in message.walk())
    return plain


def _message_token(data, address):
    message = BytesParser(policy=policy.default).parsebytes(data)
    assert message["To"] == address
    return re.search(r"https://[^\s]+", _recovery_plain(message)).group().rsplit("/", 1)[1]


def test_enrollment_replaces_proposal_without_replacing_verified_address_before_proof(
    recovery_accounts, worker, relay_module,  # noqa: F811
):
    owner, tenant, principal, other, _, _ = recovery_accounts
    second = "second@example.test"
    verified = "already@example.test"
    with pytest.raises(ProgrammingError), worker.connect() as conn:
        conn.execute(text("SELECT proposed_email FROM public.local_enrollment_mail_jobs"))
    with owner.begin() as conn:
        sid = _session(conn, principal)
        other_sid = _session(conn, other)
        conn.execute(text(
            "INSERT INTO local_recovery_addresses (principal_id, verified_email, verified_at) "
            "VALUES (:principal, :email, clock_timestamp())"
        ), {"principal": principal, "email": verified})
        _enrollment(conn, principal, other_sid)
        _enrollment(conn, principal, _session(conn, principal, local=False))
        _enrollment(conn, principal, sid, password=NEW)
        assert not conn.scalar(text(
            "SELECT count(*) FROM local_enrollment_mail_jobs WHERE principal_id = :principal"
        ), {"principal": principal})
        _enrollment(conn, principal, sid)
        _enrollment(conn, principal, sid)

    support, tls = relay_module
    with support._relay("starttls", tls) as relay:
        def deliver():
            return deliver_managed_enrollment_one(worker, settings=_settings(relay.server_address[1]),
                                                  configured_origin=ORIGIN)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: deliver(), range(2)))
        assert outcomes.count("ACCEPTED") == 1
        assert outcomes.count(None) == 1
        first = _message_token(relay.messages[0], ADDRESS)
        with owner.begin() as conn:
            assert conn.scalar(text(
                "SELECT proposed_email FROM local_enrollment_mail_jobs WHERE principal_id = :principal"
            ), {"principal": principal}) is None
            _enrollment(conn, principal, sid, second)
            assert not confirm_queued_enrollment(conn, token=first, tenant=tenant)
            assert conn.scalar(text(
                "SELECT verified_email FROM local_recovery_addresses WHERE principal_id = :principal"
            ), {"principal": principal}) == verified
        assert deliver() == "ACCEPTED"
        assert len(relay.messages) == 2
        token = _message_token(relay.messages[1], second)
    with owner.begin() as conn:
        assert confirm_queued_enrollment(conn, token=token, tenant=tenant)
        assert not confirm_queued_enrollment(conn, token=token, tenant=tenant)
        assert conn.scalar(text(
            "SELECT verified_email FROM local_recovery_addresses WHERE principal_id = :principal"
        ), {"principal": principal}) == second


@pytest.mark.parametrize("reason", ["expired-session", "disabled", "expired-job"])
def test_enrollment_worker_cancels_stale_jobs_without_sending(
    recovery_accounts, worker, reason,  # noqa: F811
):
    owner, _, principal, _, _, _ = recovery_accounts
    with owner.begin() as conn:
        sid = _session(conn, principal)
        _enrollment(conn, principal, sid)
        if reason == "expired-session":
            conn.execute(text("UPDATE auth_sessions SET expires_at = clock_timestamp() WHERE id_hash = :sid"),
                         {"sid": sid})
        elif reason == "disabled":
            conn.execute(text(
                "UPDATE managed_local_accounts SET blocked_at = clock_timestamp() WHERE principal_id = :id"
            ), {"id": principal})
        else:
            conn.execute(text(
                "UPDATE local_enrollment_mail_jobs SET expires_at = clock_timestamp() "
                "WHERE principal_id = :id"
            ), {"id": principal})
    assert deliver_managed_enrollment_one(worker, settings=_settings(587), configured_origin=ORIGIN,
                                          sender=lambda *_a, **_kw: pytest.fail("stale send")) is None
    with owner.begin() as conn:
        final = conn.execute(text(
            "SELECT status, proposed_email FROM local_enrollment_mail_jobs WHERE principal_id = :principal"
        ), {"principal": principal}).one_or_none()
        # Disable prunes pending mailbox proof synchronously; expiration is still handled by the worker.
        assert final == (None if reason == "disabled" else ("FAILED", None))
