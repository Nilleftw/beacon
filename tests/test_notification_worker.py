"""Production notification worker stays closed without explicit configuration."""

from __future__ import annotations

from uuid import uuid4

import httpx
import pytest

from fortiwatch.notifications import NotificationEnvelope
from fortiwatch.webhook import WebhookDestination
from tools.run_notification_worker import NotificationWorkerSettings, deliver_event


def test_worker_requires_explicit_enablement(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORTIWATCH_ENV", "production")
    monkeypatch.delenv("FORTIWATCH_ENABLE_NOTIFICATION_WORKER", raising=False)
    with pytest.raises(RuntimeError, match="disabled"):
        NotificationWorkerSettings.from_env()


def test_worker_parses_tenant_bound_destination(monkeypatch: pytest.MonkeyPatch) -> None:
    tenant, principal = uuid4(), uuid4()
    values = {
        "FORTIWATCH_ENV": "production",
        "FORTIWATCH_ENABLE_NOTIFICATION_WORKER": "1",
        "FORTIWATCH_DATABASE_URL": "postgresql+psycopg://operator@db.example/fortiwatch",
        "FORTIWATCH_NOTIFICATION_TENANT_ID": str(tenant),
        "FORTIWATCH_NOTIFICATION_PRINCIPAL_ID": str(principal),
        "FORTIWATCH_NOTIFICATION_MODE": "webhook",
        "FORTIWATCH_WEBHOOK_URL": "https://hooks.example.test/events",
        "FORTIWATCH_WEBHOOK_ALLOWED_HOST": "hooks.example.test",
        "FORTIWATCH_WEBHOOK_SECRET": "synthetic-webhook-secret-32-characters",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("FORTIWATCH_DEV_AUTH", raising=False)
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
    monkeypatch.setenv("FORTIWATCH_WEBHOOK_ALLOWED_HOST", "other.example.test")
    with pytest.raises(RuntimeError, match="configuration invalid"):
        NotificationWorkerSettings.from_env()
