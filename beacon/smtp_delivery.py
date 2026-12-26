"""Opt-in SMTP transport for installations with their own trusted relay."""

from __future__ import annotations

import ipaddress
import re
import smtplib
import ssl
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Literal, cast
from uuid import UUID

from beacon.mail_templates import account_html

_SOCKET_TIMEOUT = 8.0
_MAX_RECIPIENTS = 25
_MAX_BODY_BYTES = 262_144
_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_LOCAL_PART = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}")
TLSMode = Literal["starttls", "implicit"]


class SMTPConfigurationError(ValueError):
    """Invalid or unreadable local settings; never includes their values."""


class SMTPDeliveryError(RuntimeError):
    """A redacted failure code suitable for console and service health output."""

    def __init__(
        self, code: str, *, outcome: Literal["temporary", "permanent", "uncertain"] = "permanent",
    ) -> None:
        super().__init__(code)
        self.outcome = outcome


def _hostname(value: str) -> bool:
    if not 1 <= len(value) <= 253:
        return False
    return all(_LABEL.fullmatch(label) is not None for label in value.split("."))


def _relay_host(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return _hostname(value)
    return "%" not in value  # No scoped IPv6 address or zone identifier.


def valid_mailbox(value: str) -> bool:
    if len(value) > 254 or value.count("@") != 1:
        return False
    local, domain = value.rsplit("@", 1)
    return (
        _LOCAL_PART.fullmatch(local) is not None and not local.startswith(".")
        and not local.endswith(".") and ".." not in local and _hostname(domain)
    )


def _password(path: str) -> str:
    if not path or not Path(path).is_absolute():
        raise SMTPConfigurationError("SMTP_PASSWORD_FILE_REQUIRED")
    try:
        if not Path(path).is_file():
            raise OSError("not a regular file")
        with Path(path).open("rb") as stream:
            raw = stream.read(1027)
        if raw.endswith(b"\r\n"):
            raw = raw[:-2]
        elif raw.endswith(b"\n"):
            raw = raw[:-1]
        value = raw.decode("ascii")
    except (OSError, UnicodeError, ValueError):
        raise SMTPConfigurationError("SMTP_PASSWORD_FILE_INVALID") from None
    if not 1 <= len(value) <= 1024 or any(not 32 <= ord(char) <= 126 for char in value):
        raise SMTPConfigurationError("SMTP_PASSWORD_FILE_INVALID")
    return value


@dataclass(frozen=True)
class SMTPSettings:
    host: str
    port: int
    tls: TLSMode
    sender: str
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> SMTPSettings | None:
        enabled = env.get("BEACON_RUNTIME_SMTP_ENABLED", "0")
        if enabled in {"", "0"}:
            return None
        if enabled != "1":
            raise SMTPConfigurationError("SMTP_INVALID_OPT_IN")
        host = env.get("BEACON_RUNTIME_SMTP_HOST", "")
        tls = env.get("BEACON_RUNTIME_SMTP_TLS", "starttls")
        port = env.get("BEACON_RUNTIME_SMTP_PORT", "")
        sender = env.get("BEACON_RUNTIME_SMTP_FROM", "")
        username = env.get("BEACON_RUNTIME_SMTP_USERNAME", "")
        if not _relay_host(host) or tls not in {"starttls", "implicit"}:
            raise SMTPConfigurationError("SMTP_INVALID_RELAY")
        if port and (not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535):
            raise SMTPConfigurationError("SMTP_INVALID_PORT")
        if not valid_mailbox(sender):
            raise SMTPConfigurationError("SMTP_INVALID_SENDER")
        if len(username) > 256 or any(not 33 <= ord(char) <= 126 for char in username):
            raise SMTPConfigurationError("SMTP_INVALID_USERNAME")
        password = _password(env.get("BEACON_RUNTIME_SMTP_SECRET_PATH", "")) if username else ""
        return cls(host, int(port) if port else (465 if tls == "implicit" else 587),
                   cast(TLSMode, tls), sender, username, password)


def send_text(
    settings: SMTPSettings, *, recipients: Sequence[str], subject: str, body: str,
    html_body: str | None = None, message_id: UUID | None = None,
) -> None:
    """Submit plain text with an optional branded alternative. No transport retry."""
    if (not valid_mailbox(settings.sender) or isinstance(recipients, str)
            or not 1 <= len(recipients) <= _MAX_RECIPIENTS
            or not all(valid_mailbox(address) for address in recipients)
            or len(set(recipients)) != len(recipients)
            or not 1 <= len(subject) <= 160 or any(ord(char) < 32 or ord(char) == 127 for char in subject)):
        raise SMTPDeliveryError("SMTP_INVALID_MESSAGE")
    try:
        if len(body.encode("utf-8")) > _MAX_BODY_BYTES:
            raise SMTPDeliveryError("SMTP_INVALID_MESSAGE")
        message = EmailMessage()
        message["From"] = settings.sender
        message["To"] = recipients[0] if len(recipients) == 1 else "undisclosed-recipients:;"
        message["Subject"] = subject
        message["Date"] = formatdate(usegmt=True)
        domain = settings.sender.rsplit("@", 1)[1]
        message["Message-ID"] = (
            f"<beacon.{message_id}@{domain}>" if message_id else make_msgid(domain=domain)
        )
        message.set_content(body, cte="quoted-printable")
        html = html_body if html_body is not None else account_html(subject, body)
        if html is not None:
            if len(html.encode("utf-8")) > _MAX_BODY_BYTES:
                raise SMTPDeliveryError("SMTP_INVALID_MESSAGE")
            message.add_alternative(html, subtype="html", cte="quoted-printable")
            cast(EmailMessage, message.get_body(preferencelist=("html",))).add_related(
                (Path(__file__).with_name("assets") / "beacon-wordmark.png").read_bytes(),
                maintype="image", subtype="png", cid="<beacon-wordmark>", disposition="inline",
                filename="beacon-wordmark.png",
            )
    except (ValueError, UnicodeError, OSError):
        # A missing/damaged packaged wordmark is a pre-submission preparation
        # error. Do not crash the delivery worker or attempt an ambiguous send.
        raise SMTPDeliveryError("SMTP_INVALID_MESSAGE") from None

    client: smtplib.SMTP | None = None
    submitted = False
    try:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if settings.tls == "implicit":
            client = smtplib.SMTP_SSL(settings.host, settings.port, timeout=_SOCKET_TIMEOUT,
                                      local_hostname="localhost", context=context)
        else:
            client = smtplib.SMTP(settings.host, settings.port, timeout=_SOCKET_TIMEOUT,
                                  local_hostname="localhost")
            code, _ = client.ehlo()
            if code != 250:
                raise smtplib.SMTPHeloError(code, b"")
            client.starttls(context=context)  # Mandatory; never continue if the relay refuses.
        code, _ = client.ehlo()
        if code != 250:
            raise smtplib.SMTPHeloError(code, b"")
        if settings.username:
            client.login(settings.username, settings.password)
        submitted = True
        refused = client.send_message(message, from_addr=settings.sender, to_addrs=recipients)
        if refused:
            raise SMTPDeliveryError("SMTP_PARTIAL_ACCEPTANCE", outcome="uncertain")
    except ssl.SSLError:
        raise SMTPDeliveryError(
            "SMTP_TLS_FAILED", outcome="uncertain" if submitted else "permanent",
        ) from None
    except smtplib.SMTPNotSupportedError:
        raise SMTPDeliveryError("SMTP_RELAY_CAPABILITY_REQUIRED") from None
    except smtplib.SMTPRecipientsRefused as exc:
        # smtplib raises this before DATA only if every recipient was refused.
        if exc.recipients and all(400 <= response[0] < 500 for response in exc.recipients.values()):
            raise SMTPDeliveryError("SMTP_RELAY_TEMPORARY_REJECTION", outcome="temporary") from None
        raise SMTPDeliveryError("SMTP_RELAY_REJECTED") from None
    except smtplib.SMTPResponseException as exc:
        if 400 <= exc.smtp_code < 500:
            raise SMTPDeliveryError("SMTP_RELAY_TEMPORARY_REJECTION", outcome="temporary") from None
        if submitted and not 500 <= exc.smtp_code < 600:
            raise SMTPDeliveryError("SMTP_TRANSPORT_FAILED", outcome="uncertain") from None
        raise SMTPDeliveryError("SMTP_RELAY_REJECTED") from None
    except (OSError, smtplib.SMTPException):
        # A disconnect after DATA can be ambiguous. Do not retry automatically.
        raise SMTPDeliveryError(
            "SMTP_TRANSPORT_FAILED", outcome="uncertain" if submitted else "permanent",
        ) from None
    finally:
        if client is not None:
            try:
                client.close()
            except OSError:
                pass
