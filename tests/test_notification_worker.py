"""Production notification worker stays closed without explicit configuration."""

from __future__ import annotations

from uuid import uuid4

import httpx
import pytest

from beacon.notifications import NotificationEnvelope
from beacon.webhook import WebhookDestination
from tools.run_notification_worker import NotificationWorkerSettings, deliver_event


def test_worker_requires_explicit_enablement(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BEACON_ENV", "production")
    monkeypatch.delenv("BEACON_ENABLE_NOTIFICATION_WORKER", raising=False)
    with pytest.raises(RuntimeError, match="disabled"):
        NotificationWorkerSettings.from_env()


def test_worker_parses_tenant_bound_destination(monkeypatch: pytest.MonkeyPatch) -> None:
    tenant, principal = uuid4(), uuid4()
    values = {
        "BEACON_ENV": "production",
        "BEACON_ENABLE_NOTIFICATION_WORKER": "1",
        "BEACON_DATABASE_URL": "postgresql+psycopg://operator@db.example/beacon",
        "BEACON_NOTIFICATION_TENANT_ID": str(tenant),
        "BEACON_NOTIFICATION_PRINCIPAL_ID": str(principal),
        "BEACON_NOTIFICATION_MODE": "webhook",
        "BEACON_WEBHOOK_URL": "https://hooks.example.test/events",
        "BEACON_WEBHOOK_ALLOWED_HOST": "hooks.example.test",
        "BEACON_WEBHOOK_SECRET": "synthetic-webhook-secret-32-characters",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("BEACON_DEV_AUTH", raising=False)
    settings = NotificationWorkerSettings.from_env()
    assert settings.tenant_id == tenant and settings.principal_id == principal
    assert isinstance(settings.destination, WebhookDestination)
    requests: list[httpx.Request] = []
    with httpx.Client(transport=httpx.MockTransport(lambda request: (
        requests.append(request), httpx.Response(204)
    )[1]), trust_env=False) as client:
        deliver_event(NotificationEnvelope(uuid4(), tenant, uuid4(), "fortinet", "SYNTH-1",
                                           "NEW_AFFECTED", "a" * 64), settings.destination, client)
    assert len(requests) == 1
    monkeypatch.setenv("BEACON_WEBHOOK_ALLOWED_HOST", "other.example.test")
    with pytest.raises(RuntimeError, match="configuration invalid"):
        NotificationWorkerSettings.from_env()
