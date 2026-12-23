"""Explicit one-tenant production notification worker."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from uuid import UUID

import httpx
from sqlalchemy import create_engine

from fortiwatch.email_delivery import EmailDestination, deliver_email
from fortiwatch.inventory import TrustedPrincipal
from fortiwatch.notifications import NotificationEnvelope, process_notification_one
from fortiwatch.production_guard import verify_production_database
from fortiwatch.webhook import WebhookDestination, deliver_webhook


@dataclass(frozen=True)
class NotificationWorkerSettings:
    database_url: str
    tenant_id: UUID
    principal_id: UUID
    destination: WebhookDestination | EmailDestination

    @classmethod
    def from_env(cls) -> NotificationWorkerSettings:
        if (os.environ.get("FORTIWATCH_ENV") != "production"
            or os.environ.get("FORTIWATCH_DEV_AUTH") == "1"
            or os.environ.get("FORTIWATCH_ENABLE_NOTIFICATION_WORKER") != "1"):
            raise RuntimeError("production notification worker is disabled")
        database_url = os.environ.get("FORTIWATCH_DATABASE_URL", "")
        if not database_url.startswith("postgresql+psycopg://"):
            raise RuntimeError("notification worker requires PostgreSQL")
        try:
            tenant_id = UUID(os.environ["FORTIWATCH_NOTIFICATION_TENANT_ID"])
            principal_id = UUID(os.environ["FORTIWATCH_NOTIFICATION_PRINCIPAL_ID"])
            mode = os.environ["FORTIWATCH_NOTIFICATION_MODE"]
            if mode == "webhook":
                destination: WebhookDestination | EmailDestination = WebhookDestination(
                    tenant_id, os.environ["FORTIWATCH_WEBHOOK_URL"],
                    os.environ["FORTIWATCH_WEBHOOK_ALLOWED_HOST"],
                    os.environ["FORTIWATCH_WEBHOOK_SECRET"],
                )
            elif mode == "email":
                destination = EmailDestination(
                    tenant_id, os.environ["FORTIWATCH_SMTP_HOST"],
                    os.environ["FORTIWATCH_EMAIL_SENDER"],
                    os.environ["FORTIWATCH_EMAIL_RECIPIENT"],
                    os.environ["FORTIWATCH_SMTP_USERNAME"],
                    os.environ["FORTIWATCH_SMTP_PASSWORD"],
                )
            else:
                raise RuntimeError("notification mode invalid")
        except (KeyError, ValueError) as exc:
            raise RuntimeError("notification worker configuration invalid") from exc
        return cls(database_url, tenant_id, principal_id, destination)


def deliver_event(event: NotificationEnvelope,
                  destination: WebhookDestination | EmailDestination,
                  client: httpx.Client) -> None:
    if isinstance(destination, WebhookDestination):
        deliver_webhook(client, event, destination)
    else:
        deliver_email(event, destination)


def main() -> None:
    settings = NotificationWorkerSettings.from_env()
    engine = create_engine(settings.database_url, pool_pre_ping=True)
    try:
        verify_production_database(engine)
        principal = TrustedPrincipal(settings.principal_id)
        with httpx.Client(trust_env=False, follow_redirects=False) as client:
            while True:
                result = process_notification_one(
                    engine, principal, settings.tenant_id,
                    lambda event: deliver_event(event, settings.destination, client),
                )
                if result is None:
                    time.sleep(0.5)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
