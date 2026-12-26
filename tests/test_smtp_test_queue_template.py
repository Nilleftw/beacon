"""Synthetic SMTP diagnostic layout and stable delivery identity, no relay or database."""
from datetime import UTC, datetime
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from fortiwatch import smtp_test_queue as queue
from fortiwatch.smtp_delivery import SMTPSettings


@pytest.mark.parametrize("kind", ["notification", "smtp"])
def test_diagnostic_claim_submits_once_with_stable_identity(monkeypatch, kind):
    event_id = uuid4()
    claim = queue.TestClaim(event_id, 1, "recipient@example.test", kind)
    claims = iter([claim, None])
    monkeypatch.setattr(queue, "_claim", lambda *_: next(claims))
    monkeypatch.setattr(
        queue, "_finish", lambda _, result, state, __: queue.TestStatus(state, result.attempt),
    )
    sent = []
    settings = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")
    engine = MagicMock()
    now = datetime.now(UTC)
    def sender(_, **message):
        sent.append(message)

    assert queue.process_test_one(
        engine, settings, sender=sender, clock=lambda _: now,
    ) == queue.TestStatus("ACCEPTED", 1)
    assert queue.process_test_one(engine, settings, sender=sender, clock=lambda _: now) is None
    assert len(sent) == 1
    message = sent[0]
    assert message["recipients"] == [claim.address]
    assert message["message_id"] == event_id
    assert "test" in message["subject"].lower()
    if kind == "notification":
        for marker in (
            "Synthetic test notification only", "Example customer", "Synthetic authentication bypass",
            "Example Firewall 99.0.1", "Critical 9.8", "2 new matches",
            "This test did not create a subscription",
        ):
            assert marker in message["body"]
            assert marker in message["html_body"]
        assert '<strong>CVE-2099-0000</strong>' in message["html_body"]
        assert "background:#a2191f;color:#ffd7d9" in message["html_body"]
        assert "href=" not in message["html_body"]
        assert "unsubscribe" not in message["body"].lower()
    else:
        assert "html_body" not in message  # Existing SMTP test layout remains unchanged.


def test_synthetic_mode_cannot_emit_a_subscription_footer():
    from fortiwatch.mail_templates import external_alert_html

    with pytest.raises(ValueError):
        external_alert_html("Example", [], "https://example.test/unsubscribe", synthetic=True)
    with pytest.raises(ValueError):
        external_alert_html("Example", [], None)
