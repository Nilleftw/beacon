"""Synthetic SMTP tests never open a network connection."""

from dataclasses import replace
from uuid import uuid4

import pytest

from fortiwatch.email_delivery import EmailDeliveryError, EmailDestination, deliver_email
from fortiwatch.notifications import NotificationEnvelope


def _event():
    return NotificationEnvelope(uuid4(), uuid4(), uuid4(), "fortinet", "SYNTH-1",
                                "NEW_AFFECTED", "a" * 64)


@pytest.mark.parametrize("host,sender,recipient", [
    ("localhost", "notify@example.test", "ops@example.test"),
    ("127.0.0.1", "notify@example.test", "ops@example.test"),
    ("mail.internal", "notify@example.test", "ops@example.test"),
    ("mail.example.test", "bad\n@example.test", "ops@example.test"),
    ("mail.example.test", "notify@example.test", "ops@example.test\nBcc: evil@example.test"),
])
def test_email_destination_rejects_local_or_header_injection(host, sender, recipient):
    with pytest.raises(ValueError):
        EmailDestination(uuid4(), host, sender, recipient, "synthetic-user", "synthetic-password")


def test_smtp_delivery_uses_tls_and_one_recipient():
    event = replace(_event(), event_type="VENDOR_GUIDANCE_CHANGED")
    destination = EmailDestination(event.tenant_id, "mail.example.test",
                                   "notify@example.test", "ops@example.test",
                                   "synthetic-user", "synthetic-password")
    calls = []
    message_ids = []

    class FakeSMTP:
        def __init__(self, host, port, timeout, context):
            calls.append((host, port, timeout, context.verify_mode, context.check_hostname))

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def login(self, username, password):
            assert (username, password) == (destination.username, destination.password)

        def send_message(self, message, from_addr, to_addrs):
            assert from_addr == destination.sender and to_addrs == [destination.recipient]
            assert message["X-FortiWatch-Event-ID"] == str(event.event_id)
            assert message["Subject"] == "Beacon vendor guidance changed"
            assert "Event type: VENDOR_GUIDANCE_CHANGED" in message.get_content()
            message_ids.append(message["Message-ID"])
            assert str(event.asset_id) in message.get_content()
            assert destination.password not in message.as_string()
            return {}

    deliver_email(event, destination, FakeSMTP)
    deliver_email(event, destination, FakeSMTP)
    assert message_ids == [f"<fortiwatch.{event.event_id}@example.test>"] * 2
    assert calls[0][:3] == ("mail.example.test", 465, 5)
    assert calls[0][4] is True


def test_email_rejects_cross_tenant_and_refused_recipient():
    event = _event()
    destination = EmailDestination(event.tenant_id, "mail.example.test",
                                   "notify@example.test", "ops@example.test", "user", "secret")
    with pytest.raises(PermissionError):
        deliver_email(NotificationEnvelope(event.event_id, uuid4(), event.asset_id,
                                           event.vendor, event.advisory_id, event.event_type,
                                           event.revision_sha256), destination)

    class RefusingSMTP:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def login(self, *_args):
            pass

        def send_message(self, *_args, **_kwargs):
            return {destination.recipient: (550, b"synthetic refusal")}

    with pytest.raises(EmailDeliveryError):
        deliver_email(event, destination, RefusingSMTP)
