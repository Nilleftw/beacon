"""Synthetic SMTP checks: the only socket connections use IPv4 loopback."""

import base64
import socket
import socketserver
import ssl
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from threading import Thread

import pytest

from beacon import smtp_delivery
from beacon.smtp_delivery import SMTPConfigurationError, SMTPDeliveryError, SMTPSettings, send_text
from tools import smtp_delivery as smtp_cli

_TEST_ORIGIN = "127.0.0.1"
_TEST_PASSWORD = "synthetic-token"
_TEST_USER = "sender@example.test"
_TEST_RECIPIENT = "recipient@example.test"


class _Relay(socketserver.TCPServer):
    def __init__(self, mode: str, server_context: ssl.SSLContext):
        self.mode = mode
        self.tls_context = server_context
        self.transcript: list[tuple[bool, bytes]] = []
        self.messages: list[bytes] = []
        super().__init__((_TEST_ORIGIN, 0), _RelayHandler)


class _RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        relay = self.server
        sock = self.request
        secure = relay.mode == "implicit"
        try:
            if secure:
                sock = relay.tls_context.wrap_socket(sock, server_side=True)
            sock.settimeout(4)
            sock.sendall(b"220 loopback SMTP\r\n")
            while True:
                with sock.makefile("rb") as stream:
                    while line := stream.readline(10_000):
                        verb, _, value = line.rstrip().partition(b" ")
                        verb = verb.upper()
                        relay.transcript.append((secure, verb))
                        if verb == b"EHLO":
                            if secure:
                                sock.sendall(b"250-loopback\r\n250 AUTH PLAIN LOGIN\r\n")
                            elif relay.mode in {"starttls", "temporary-data", "lost-final-reply"}:
                                sock.sendall(b"250-loopback\r\n250 STARTTLS\r\n")
                            else:
                                sock.sendall(b"250 loopback\r\n")
                        elif verb == b"STARTTLS":
                            sock.sendall(b"220 TLS begins\r\n")
                            break
                        elif verb == b"AUTH" and secure:
                            mechanism, _, payload = value.partition(b" ")
                            if mechanism == b"PLAIN" and base64.b64decode(payload) == (
                                b"\0" + _TEST_USER.encode() + b"\0" + _TEST_PASSWORD.encode()
                            ):
                                sock.sendall(b"235 test credentials accepted\r\n")
                            else:
                                sock.sendall(b"535 test credentials rejected\r\n")
                        elif verb in {b"MAIL", b"RCPT"} and secure:
                            sock.sendall(b"250 accepted\r\n")
                        elif verb == b"DATA" and secure:
                            sock.sendall(b"354 end with a dot\r\n")
                            data = bytearray()
                            while part := stream.readline(10_000):
                                if part == b".\r\n":
                                    break
                                data.extend(part)
                            if relay.mode == "lost-final-reply":
                                return
                            if relay.mode == "temporary-data":
                                sock.sendall(b"451 explicitly not accepted; synthetic relay response\r\n")
                                continue
                            relay.messages.append(bytes(data))
                            sock.sendall(b"250 queued\r\n")
                        else:
                            sock.sendall(b"503 unavailable\r\n")
                    else:
                        return
                sock = relay.tls_context.wrap_socket(sock, server_side=True)
                secure = True
        except (OSError, ssl.SSLError):
            return  # Expected if the client refuses the synthetic certificate.
        finally:
            sock.close()


@pytest.fixture
def tls_config(tmp_path):
    cert = tmp_path / "synthetic-certificate.pem"
    key = tmp_path / "synthetic-private-key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=synthetic-smtp.test", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    client_context = ssl.create_default_context(cafile=str(cert))
    return server_context, client_context


@contextmanager
def _relay(mode: str, server_context: ssl.SSLContext) -> Iterator[_Relay]:
    with _Relay(mode, server_context) as relay:
        thread = Thread(target=relay.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            yield relay
        finally:
            relay.shutdown()
            thread.join(5)


def _settings(port, mode="starttls"):
    return SMTPSettings.from_env(
        {
            "BEACON_RUNTIME_SMTP_ENABLED": "1",
            "BEACON_RUNTIME_SMTP_HOST": _TEST_ORIGIN,
            "BEACON_RUNTIME_SMTP_PORT": str(port),
            "BEACON_RUNTIME_SMTP_TLS": mode,
            "BEACON_RUNTIME_SMTP_FROM": _TEST_USER,
        }
    )


@pytest.mark.parametrize("mode", ["starttls", "implicit"])
def test_tls_relay_accepts_and_authenticates_only_after_tls(mode, tls_config, monkeypatch, tmp_path):
    server_context, client_context = tls_config
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_context)
    password_file = tmp_path / "synthetic-smtp-password"
    password_file.write_text(_TEST_PASSWORD + "\n")
    with _relay(mode, server_context) as relay:
        settings = SMTPSettings.from_env(
            {
                "BEACON_RUNTIME_SMTP_ENABLED": "1",
                "BEACON_RUNTIME_SMTP_HOST": _TEST_ORIGIN,
                "BEACON_RUNTIME_SMTP_PORT": str(relay.server_address[1]),
                "BEACON_RUNTIME_SMTP_TLS": mode,
                "BEACON_RUNTIME_SMTP_FROM": _TEST_USER,
                "BEACON_RUNTIME_SMTP_USERNAME": _TEST_USER,
                "BEACON_RUNTIME_SMTP_SECRET_PATH": str(password_file),
            }
        )
        assert _TEST_PASSWORD not in repr(settings)
        send_text(settings, recipients=[_TEST_RECIPIENT], subject="Synthetic test",
                  body="A harmless test message")
        assert len(relay.messages) == 1
        assert b"A harmless test message" in relay.messages[0]
        assert b"To: recipient@example.test" in relay.messages[0]
        assert (True, b"AUTH") in relay.transcript
        private_verbs = {b"AUTH", b"MAIL", b"RCPT", b"DATA"}
        assert all(secure for secure, verb in relay.transcript if verb in private_verbs)
        if mode == "starttls":
            assert relay.transcript[:2] == [(False, b"EHLO"), (False, b"STARTTLS")]


def test_untrusted_certificate_does_not_send_message(tls_config, monkeypatch):
    server_context, _ = tls_config
    monkeypatch.setattr(ssl, "create_default_context", lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    with _relay("implicit", server_context) as relay:
        with pytest.raises(SMTPDeliveryError, match="^SMTP_TLS_FAILED$"):
            send_text(_settings(relay.server_address[1], "implicit"), recipients=[_TEST_RECIPIENT],
                      subject="Synthetic test", body="Not sent")
        assert not relay.messages


def test_wrong_hostname_does_not_send_even_with_trusted_certificate(tls_config, monkeypatch):
    server_context, client_context = tls_config
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_context)
    original_resolver = socket.getaddrinfo

    def local_only(host, *args, **kwargs):
        assert host == "mismatch.example.test"
        return original_resolver(_TEST_ORIGIN, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", local_only)
    with _relay("implicit", server_context) as relay:
        settings = SMTPSettings("mismatch.example.test", relay.server_address[1], "implicit", _TEST_USER)
        with pytest.raises(SMTPDeliveryError, match="^SMTP_TLS_FAILED$"):
            send_text(settings, recipients=[_TEST_RECIPIENT], subject="Synthetic test", body="Not sent")
        assert not relay.messages


def test_relay_without_starttls_never_receives_credentials_or_message(tls_config):
    server_context, _ = tls_config
    with _relay("plaintext", server_context) as relay:
        with pytest.raises(SMTPDeliveryError, match="^SMTP_RELAY_CAPABILITY_REQUIRED$"):
            send_text(_settings(relay.server_address[1]), recipients=[_TEST_RECIPIENT],
                      subject="Synthetic test", body="Not sent")
        assert relay.transcript == [(False, b"EHLO")]
        assert not relay.messages


def test_off_and_invalid_settings_do_not_read_password_file(tmp_path):
    assert SMTPSettings.from_env({"BEACON_RUNTIME_SMTP_SECRET_PATH": str(tmp_path / "missing")}) is None
    with pytest.raises(SMTPConfigurationError, match="^SMTP_INVALID_RELAY$"):
        SMTPSettings.from_env(
            {
                "BEACON_RUNTIME_SMTP_ENABLED": "1",
                "BEACON_RUNTIME_SMTP_HOST": _TEST_ORIGIN,
                "BEACON_RUNTIME_SMTP_TLS": "none",
            }
        )


def test_invalid_mailbox_is_rejected_before_connection(monkeypatch):
    settings = _settings(587)
    monkeypatch.setattr(smtp_delivery.smtplib, "SMTP",
                        lambda *_args, **_kwargs: pytest.fail("Connected unexpectedly"))
    with pytest.raises(SMTPDeliveryError, match="^SMTP_INVALID_MESSAGE$"):
        send_text(settings, recipients=["valid@example.test\r\nBcc: other@example.test"],
                  subject="Invalid recipient", body="Not sent")


def test_disabled_and_configured_status_do_not_attempt_sending(monkeypatch, capsys):
    monkeypatch.delenv("BEACON_RUNTIME_SMTP_ENABLED", raising=False)
    monkeypatch.setattr(
        smtp_cli, "process_test_one", lambda *_args, **_kwargs: pytest.fail("Sent unexpectedly"),
    )
    monkeypatch.setattr("sys.argv", ["smtp_delivery", "status"])
    assert smtp_cli.main() == 0
    assert capsys.readouterr().out.strip() == '{"smtp": "disabled"}'
    monkeypatch.setenv("BEACON_RUNTIME_SMTP_ENABLED", "1")
    monkeypatch.setenv("BEACON_RUNTIME_SMTP_HOST", _TEST_ORIGIN)
    monkeypatch.setenv("BEACON_RUNTIME_SMTP_FROM", _TEST_USER)
    from unittest.mock import Mock

    monkeypatch.setenv("BEACON_RUNTIME_SMTP_DB_PASSWORD", "a" * 32)
    monkeypatch.setattr(smtp_cli, "create_engine", Mock())
    counts = Mock(return_value={"pending": 1})
    monkeypatch.setattr(smtp_cli, "queue_counts", counts)
    assert smtp_cli.main() == 0
    assert capsys.readouterr().out.strip() == '{"smtp": "configured", "queue": {"pending": 1}}'
    counts.assert_called_once()


def test_console_enqueue_reports_no_address_or_content(monkeypatch, capsys):
    from io import StringIO
    from unittest.mock import Mock

    monkeypatch.setenv("BEACON_RUNTIME_SMTP_ENABLED", "1")
    monkeypatch.setenv("BEACON_RUNTIME_SMTP_HOST", _TEST_ORIGIN)
    monkeypatch.setenv("BEACON_RUNTIME_SMTP_FROM", _TEST_USER)
    monkeypatch.setenv("BEACON_RUNTIME_SMTP_DB_PASSWORD", "a" * 32)
    monkeypatch.setattr("sys.argv", ["smtp_delivery", "enqueue"])
    monkeypatch.setattr("sys.stdin", StringIO(_TEST_RECIPIENT + "\n"))
    engine = Mock()
    monkeypatch.setattr(smtp_cli, "create_engine", Mock(return_value=engine))
    enqueue = Mock()
    monkeypatch.setattr(smtp_cli, "enqueue_test", enqueue)
    assert smtp_cli.main() == 0
    assert capsys.readouterr().out.strip() == '{"smtp": "queued"}'
    assert enqueue.call_args.args[0] is engine
    assert enqueue.call_args.args[2] == _TEST_RECIPIENT


@pytest.mark.parametrize(
    ("mode", "outcome"), [("temporary-data", "temporary"), ("lost-final-reply", "uncertain")],
)
def test_data_rejection_and_lost_final_reply_are_distinct(mode, outcome, tls_config, monkeypatch):
    server_context, client_context = tls_config
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_context)
    with _relay(mode, server_context) as relay:
        settings = _settings(relay.server_address[1])
        with pytest.raises(SMTPDeliveryError) as failure:
            send_text(settings, recipients=[_TEST_RECIPIENT], subject="Synthetic test", body="Test only")
        assert failure.value.outcome == outcome
        assert "synthetic relay response" not in str(failure.value)


def test_branded_recovery_mime_has_plaintext_and_local_image(tls_config, monkeypatch):
    from email import policy
    from email.parser import BytesParser

    server_context, client_context = tls_config
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_context)
    url = "https://beacon.example.test/#/local-recovery/reset/synthetic"
    body = "Reset your password within 15 minutes.\n\n" + url
    with _relay("starttls", server_context) as relay:
        send_text(_settings(relay.server_address[1]), recipients=[_TEST_RECIPIENT],
                  subject="Beacon password reset", body=body)
        mime = BytesParser(policy=policy.default).parsebytes(relay.messages[0])
        assert mime.get_content_type() == "multipart/alternative"
        assert url in mime.get_body(preferencelist=("plain",)).get_content()
        html = mime.get_body(preferencelist=("html",)).get_content()
        assert "Reset your password" in html and url in html
        assert 'src="cid:beacon-wordmark"' in html
        assert 'src="http' not in html and "<script" not in html
        logo = next(part for part in mime.walk() if part["Content-ID"] == "<beacon-wordmark>")
        png = logo.get_payload(decode=True)
        assert logo.get_content_type() == "image/png"
        # PNG IHDR colour type 6 is truecolour with alpha; avoid an opaque
        # rectangle when a client changes the surrounding dark background.
        assert png[:8] == b"\x89PNG\r\n\x1a\n"
        assert png[25] == 6


def test_missing_branded_asset_is_safe_pre_submission_failure(monkeypatch):
    def missing(_path):
        raise FileNotFoundError("Synthetic packaged asset is missing")
    monkeypatch.setattr(smtp_delivery.Path, "read_bytes", missing)
    monkeypatch.setattr(smtp_delivery.smtplib, "SMTP",
                        lambda *_args, **_kwargs: pytest.fail("Connected unexpectedly"))
    with pytest.raises(SMTPDeliveryError, match="^SMTP_INVALID_MESSAGE$"):
        send_text(_settings(587), recipients=["synthetic@example.test"],
                  subject="Beacon SMTP test", body="Synthetic test only.")
