"""Verify the web SMTP boundary against the disposable PostgreSQL queue."""

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text

from fortiwatch.smtp_delivery import SMTPSettings
from fortiwatch.smtp_test_queue import process_test_one

pytestmark = pytest.mark.integration
RECIPIENT = "diagnostic@example.test"


def test_restricted_intake_rate_and_idempotency():
    owner_url = os.environ.get("FORTIWATCH_DISPOSABLE_SMTP_OWNER_DATABASE_URL")
    worker_url = os.environ.get("FORTIWATCH_DISPOSABLE_SMTP_WORKER_DATABASE_URL")
    app_url = os.environ.get("FORTIWATCH_DISPOSABLE_SMTP_APP_DATABASE_URL")
    if not owner_url or not worker_url or not app_url:
        pytest.skip("disposable PostgreSQL roles not configured")
    owner, worker, app = (create_engine(url) for url in (owner_url, worker_url, app_url))
    try:
        with owner.begin() as conn:
            conn.execute(text("TRUNCATE public.smtp_test_outbox"))
        key = uuid4()
        with app.begin() as conn:
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                assert not conn.scalar(
                    text("SELECT has_table_privilege('public.smtp_test_outbox', :privilege)"),
                    {"privilege": privilege},
                )
            enqueue = text("SELECT public.request_smtp_test(:key, :recipient)")
            status = text("SELECT public.smtp_test_status(:key)")
            assert conn.scalar(enqueue, {"key": key, "recipient": RECIPIENT}) == "QUEUED"
            assert conn.scalar(enqueue, {"key": key, "recipient": RECIPIENT}) == "QUEUED"
            assert conn.scalar(enqueue, {"key": uuid4(), "recipient": RECIPIENT}) == "THROTTLED"
            assert conn.scalar(status, {"key": key}) == "PENDING"
        seen = []

        def accept(_, **message):
            seen.append(message["recipients"])

        result = process_test_one(worker, SMTPSettings("smtp.example.test", 587, "starttls",
                                                       "beacon@example.test"), sender=accept)
        assert result and result.state == "ACCEPTED"
        assert seen == [[RECIPIENT]]
        with app.connect() as conn:
            assert conn.scalar(status, {"key": key}) == "ACCEPTED"
        with owner.begin() as conn:
            row = conn.execute(text("SELECT recipient, attempts FROM public.smtp_test_outbox")).one()
            assert row == (None, 1)
            conn.execute(text("TRUNCATE public.smtp_test_outbox"))
        key = uuid4()
        with app.begin() as conn:
            enqueue_notification = text("SELECT public.request_notification_test(:key, :recipient)")
            assert conn.scalar(enqueue_notification, {"key": key, "recipient": RECIPIENT}) == "QUEUED"
            assert conn.scalar(enqueue_notification, {"key": key, "recipient": RECIPIENT}) == "QUEUED"
            assert conn.scalar(enqueue, {"key": uuid4(), "recipient": RECIPIENT}) == "THROTTLED"
        messages = []
        result = process_test_one(
            worker, SMTPSettings("smtp.example.test", 587, "starttls", "beacon@example.test"),
            sender=lambda _, **message: messages.append(message),
        )
        assert result and result.state == "ACCEPTED"
        assert len(messages) == 1
        assert messages[0]["recipients"] == [RECIPIENT]
        assert "Synthetic test notification only" in messages[0]["body"]
        assert "Example customer" in messages[0]["html_body"]
        assert "Test:" in messages[0]["subject"]

    finally:
        for engine in (owner, worker, app):
            engine.dispose()
