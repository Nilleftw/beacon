"""Bounded tenant-specific webhook delivery; no automatic external sender is enabled."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from fortiwatch.notifications import NotificationEnvelope


class WebhookDeliveryError(RuntimeError):
    """The configured destination did not accept an event."""


@dataclass(frozen=True)
class WebhookDestination:
    tenant_id: UUID
    url: str
    allowed_host: str
    secret: str

    def __post_init__(self) -> None:
        parsed = urlsplit(self.url)
        host = parsed.hostname
        if (parsed.scheme != "https" or host is None or host != self.allowed_host
            or not host.isascii() or host != host.lower()
            or parsed.port not in (None, 443) or parsed.username or parsed.password
            or parsed.query or parsed.fragment or not parsed.path.startswith("/")
            or host in {"localhost", "localhost.localdomain"}
            or host.endswith((".localhost", ".local", ".internal"))
            or len(self.secret) < 32):
            raise ValueError("invalid webhook destination")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("webhook IP literals are forbidden")


def deliver_webhook(
    client: httpx.Client, event: NotificationEnvelope, destination: WebhookDestination,
) -> None:
    if event.tenant_id != destination.tenant_id:
        raise PermissionError("webhook tenant mismatch")
    body = json.dumps({
        "event_id": str(event.event_id),
        "tenant_id": str(event.tenant_id),
        "asset_id": str(event.asset_id),
        "vendor": event.vendor,
        "advisory_id": event.advisory_id,
        "event_type": event.event_type,
        "revision_sha256": event.revision_sha256,
    }, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.new(destination.secret.encode(), body, hashlib.sha256).hexdigest()
    try:
        with client.stream("POST", destination.url, content=body, follow_redirects=False,
                           timeout=5, headers={
                               "Content-Type": "application/json",
                               "X-FortiWatch-Event-ID": str(event.event_id),
                               "X-FortiWatch-Signature": f"sha256={signature}",
                           }) as response:
            if str(response.url) != destination.url or not 200 <= response.status_code < 300:
                raise WebhookDeliveryError("webhook response rejected")
    except httpx.HTTPError as exc:
        raise WebhookDeliveryError("webhook transport failure") from exc
