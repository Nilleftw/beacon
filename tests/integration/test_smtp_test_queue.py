"""Queue verification against explicitly disposable PostgreSQL only."""

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, text

from fortiwatch.smtp_delivery import SMTPDeliveryError, SMTPSettings
from fortiwatch.smtp_test_queue import SMTPTestOutbox, _claim, enqueue_test, process_test_one, queue_counts

pytestmark = pytest.mark.integration
_SETTINGS = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")
_ADDRESS = "recipient@example.test"


@pytest.fixture
def queue():
    worker_url = os.environ.get("FORTIWATCH_DISPOSABLE_SMTP_WORKER_DATABASE_URL")
    owner_url = os.environ.get("FORTIWATCH_DISPOSABLE_SMTP_OWNER_DATABASE_URL")
    if not worker_url or not owner_url:
        pytest.skip("disposable SMTP PostgreSQL and restricted worker role not configured")
    owner = create_engine(owner_url)
    worker = create_engine(worker_url)
    with owner.begin() as conn:
        conn.execute(text("TRUNCATE smtp_test_outbox"))
    try:
        yield owner, worker
    finally:
        worker.dispose()
        owner.dispose()


def test_bounded_known_temporary_retries_persist_and_keep_status_redacted(queue):
    owner, worker = queue
    key = uuid4()
    assert enqueue_test(worker, key, _ADDRESS)
    assert not enqueue_test(worker, key, _ADDRESS)
    now = datetime.now(UTC) + timedelta(seconds=2)

    def rejected(*_args, **_kwargs):
        raise SMTPDeliveryError("SMTP_RELAY_TEMPORARY_REJECTION", outcome="temporary")

    assert process_test_one(worker, None) is None
    assert queue_counts(worker) == {"pending": 1, "running": 0, "accepted": 0, "failed": 0, "uncertain": 0}
    assert process_test_one(worker, _SETTINGS, sender=rejected, clock=lambda _: now).state == "PENDING"
    assert process_test_one(worker, _SETTINGS, sender=rejected, clock=lambda _: now) is None
    worker.dispose()
    replacement = create_engine(worker.url)
    try:
        later = now + timedelta(minutes=3)
        assert process_test_one(replacement, _SETTINGS, sender=rejected, clock=lambda _: later).attempts == 2
        terminal_time = later + timedelta(minutes=3)
        result = process_test_one(replacement, _SETTINGS, sender=rejected, clock=lambda _: terminal_time)
        assert (result.state, result.attempts) == ("FAILED", 3)
        assert process_test_one(
            replacement, _SETTINGS, sender=rejected, clock=lambda _: terminal_time,
        ) is None
        assert _ADDRESS not in str(queue_counts(replacement))
    finally:
        replacement.dispose()
    with owner.connect() as conn:
        row = conn.execute(select(SMTPTestOutbox.recipient).where(SMTPTestOutbox.id == key)).one()
        assert row.recipient is None


def test_expired_running_and_ambiguous_jobs_are_never_reclaimed(queue):
    _, worker = queue
    assert enqueue_test(worker, uuid4(), _ADDRESS)
    now = datetime.now(UTC) + timedelta(seconds=2)
    with worker.begin() as conn:
        assert _claim(conn, now) is not None

    def unexpected(*_args, **_kwargs):
        pytest.fail("A lost in-flight submission must never be attempted again")

    later = now + timedelta(seconds=61)
    assert process_test_one(worker, _SETTINGS, sender=unexpected, clock=lambda _: later) is None
    assert queue_counts(worker)["uncertain"] == 1
    assert enqueue_test(worker, uuid4(), _ADDRESS)

    def ambiguous(*_args, **_kwargs):
        raise SMTPDeliveryError("SMTP_TRANSPORT_FAILED", outcome="uncertain")

    assert process_test_one(worker, _SETTINGS, sender=ambiguous, clock=lambda _: later).state == "UNCERTAIN"
    assert process_test_one(worker, _SETTINGS, sender=unexpected, clock=lambda _: later) is None
    assert queue_counts(worker)["uncertain"] == 2


def test_single_claim_under_concurrency_and_restricted_role(queue):
    _, worker = queue
    assert enqueue_test(worker, uuid4(), _ADDRESS)
    now = datetime.now(UTC) + timedelta(seconds=2)
    seen = []

    def accepted(*_args, **kwargs):
        seen.extend(kwargs["recipients"])

    def attempt(_):
        return process_test_one(worker, _SETTINGS, sender=accepted, clock=lambda _: now)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, range(2)))
    assert seen == [_ADDRESS]
    assert sum(result is not None and result.state == "ACCEPTED" for result in results) == 1
    with worker.connect() as conn:
        assert not conn.scalar(text("SELECT has_table_privilege(current_user, 'assets', 'SELECT')"))
        assert not conn.scalar(text(
            "SELECT has_table_privilege(current_user, 'managed_local_accounts', 'SELECT')",
        ))
