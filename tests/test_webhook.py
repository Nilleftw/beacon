"""Synthetic webhook transport tests; no network requests leave the process."""

import hashlib
import hmac
import json
from uuid import uuid4

import httpx
import pytest

from fortiwatch.notifications import NotificationEnvelope
from fortiwatch.webhook import WebhookDeliveryError, WebhookDestination, deliver_webhook


def _event():
    return NotificationEnvelope(uuid4(), uuid4(), uuid4(), "fortinet", "SYNTH-1",
                                "NEW_AFFECTED", "a" * 64)


@pytest.mark.parametrize("url,host", [
    ("http://hooks.example.test/events", "hooks.example.test"),
    ("https://127.0.0.1/events", "127.0.0.1"),
    ("https://localhost/events", "localhost"),
    ("https://hooks.example.test:444/events", "hooks.example.test"),
    ("https://user@hooks.example.test/events", "hooks.example.test"),
    ("https://hooks.example.test/events?token=secret", "hooks.example.test"),
    ("https://other.example.test/events", "hooks.example.test"),
])
def test_destination_rejects_unsafe_url(url, host):
    with pytest.raises(ValueError):
        WebhookDestination(uuid4(), url, host, "s" * 32)


def test_webhook_signs_exact_bounded_payload_and_rejects_other_tenant():
    event = _event()
    destination = WebhookDestination(event.tenant_id, "https://hooks.example.test/events",
                                     "hooks.example.test", "synthetic-secret-32-characters-long")
    requests = []

    def handle(request):
        requests.append(request)
        return httpx.Response(204)

    with httpx.Client(transport=httpx.MockTransport(handle), trust_env=False) as client:
        deliver_webhook(client, event, destination)
        with pytest.raises(PermissionError):
            deliver_webhook(client, NotificationEnvelope(
                event.event_id, uuid4(), event.asset_id, event.vendor, event.advisory_id,
                event.event_type, event.revision_sha256,
            ), destination)
    assert len(requests) == 1
    request = requests[0]
    assert request.headers["X-FortiWatch-Event-ID"] == str(event.event_id)
    assert json.loads(request.content)["tenant_id"] == str(event.tenant_id)
    expected = hmac.new(destination.secret.encode(), request.content, hashlib.sha256).hexdigest()
    assert request.headers["X-FortiWatch-Signature"] == f"sha256={expected}"
    assert destination.secret.encode() not in request.content


@pytest.mark.parametrize("status", [301, 302, 307, 400, 500])
def test_webhook_rejects_redirect_and_failure_response(status):
    event = _event()
    destination = WebhookDestination(event.tenant_id, "https://hooks.example.test/events",
                                     "hooks.example.test", "s" * 32)

    def handle(_request):
        return httpx.Response(status, headers={"location": "https://evil.example/"})

    with httpx.Client(transport=httpx.MockTransport(handle), trust_env=False) as client:
        with pytest.raises(WebhookDeliveryError):
            deliver_webhook(client, event, destination)
