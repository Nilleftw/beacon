"""Tenant-bound SMTP-over-TLS delivery; no automatic sender is configured."""

from __future__ import annotations

import ipaddress
import re
import smtplib
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage
from uuid import UUID

from fortiwatch.notifications import NotificationEnvelope

SUBJECTS = {
    "NEW_AFFECTED": "Beacon affected finding",
    "REOPENED_AFFECTED": "Beacon affected finding reopened",
    "SEVERITY_ESCALATED": "Beacon vendor severity increased",
    "VENDOR_GUIDANCE_CHANGED": "Beacon vendor guidance changed",
}


class EmailDeliveryError(RuntimeError):
    """The configured SMTP endpoint did not accept an event."""


def _address(value: str) -> bool:
    return bool(len(value) <= 254 and value.isascii() and re.fullmatch(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", value,
    ))


@dataclass(frozen=True)
class EmailDestination:
    tenant_id: UUID
    smtp_host: str
    sender: str
    recipient: str
    username: str
    password: str

    def __post_init__(self) -> None:
        host = self.smtp_host
        if (not host.isascii() or host != host.lower() or not re.fullmatch(
            r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host,
        ) or host.endswith((".local", ".internal", ".localhost"))
            or not _address(self.sender) or not _address(self.recipient)
            or not self.username or not self.password):
            raise ValueError("invalid email destination")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("SMTP IP literals are forbidden")


def deliver_email(
    event: NotificationEnvelope, destination: EmailDestination,
    smtp_factory: Callable[..., smtplib.SMTP_SSL] = smtplib.SMTP_SSL,
) -> None:
    if event.tenant_id != destination.tenant_id:
        raise PermissionError("email tenant mismatch")
    message = EmailMessage()
    message["From"] = destination.sender
    message["To"] = destination.recipient
    message["Subject"] = SUBJECTS.get(event.event_type, "Beacon notification")
    sender_domain = destination.sender.rsplit("@", 1)[1].lower()
    message["Message-ID"] = f"<fortiwatch.{event.event_id}@{sender_domain}>"
    message["X-FortiWatch-Event-ID"] = str(event.event_id)
    message.set_content(
        f"Event: {event.event_id}\nEvent type: {event.event_type}\n"
        f"Customer: {event.tenant_id}\nAsset: {event.asset_id}\n"
        f"Advisory: {event.vendor}/{event.advisory_id}\nRevision: {event.revision_sha256}\n"
    )
    try:
        with smtp_factory(destination.smtp_host, port=465, timeout=5,
                          context=ssl.create_default_context()) as smtp:
            smtp.login(destination.username, destination.password)
            refused = smtp.send_message(message, from_addr=destination.sender,
                                        to_addrs=[destination.recipient])
            if refused:
                raise EmailDeliveryError("SMTP recipient rejected")
    except (smtplib.SMTPException, OSError) as exc:
        raise EmailDeliveryError("SMTP transport failure") from exc
