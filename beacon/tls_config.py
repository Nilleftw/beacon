"""Explicit host-managed native HTTPS. No network access during validation.

The host controls immutable, read-only PEM generations. Only the web launcher
can select the serving pair; metadata never contains the private key.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import ssl
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

MANAGED = Path("/run/beacon/managed-tls")
ACTIVE = Path("/tmp/beacon-active-tls")
STATUS_ENV = "BEACON_RUNTIME_TLS_STATUS"
MAX_CERT = 1024 * 1024
MAX_KEY = 64 * 1024


def canonical_origin(value: str) -> str:
    """One exact HTTPS origin; browsers omit the standard 443 port."""
    if not value.isascii() or any(ch.isspace() or ord(ch) < 33 for ch in value):
        raise ValueError("Public origin must be a bare HTTPS origin")
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        raise ValueError("Public origin must be a bare HTTPS origin") from None
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or port == 0
        or value.endswith(":")
    ):
        raise ValueError("Public origin must be a bare HTTPS origin")
    try:
        host = str(ipaddress.IPv4Address(host))
    except ValueError:
        if (
            len(host) > 253
            or host.split(".")[-1].isdigit()
            or re.fullmatch(r"0x[0-9a-f]+", host.split(".")[-1])
            or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")
            )
        ):
            raise ValueError("Public origin must use a DNS name or IPv4 address") from None
    expected = f"https://{host}" + (f":{port}" if port not in (None, 443) else "")
    # Reject ambiguous, escaped, noncanonical authorities rather than normalize them.
    if value not in (expected, f"https://{host}:443"):
        raise ValueError("Public origin must use a canonical HTTPS authority")
    return expected


def managed_mode() -> bool:
    mode = os.environ.get("BEACON_RUNTIME_TLS_MODE", "self-signed")
    if mode not in {"self-signed", "deployment-managed"}:
        raise ValueError("Invalid native TLS mode")
    return mode == "deployment-managed"


def _read(path: Path, limit: int, *, key: bool = False) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= limit:
                raise ValueError("Invalid managed TLS file size or type")
            if key and (stat.S_IMODE(info.st_mode) & 0o137):
                raise ValueError(
                    "Managed TLS private key must not be writable by group or accessible to others"
                )
            data = stream.read(limit + 1)
            if len(data) > limit or not data:
                raise ValueError("Invalid managed TLS file size")
            return data
    except OSError:
        raise ValueError("Managed TLS file missing, unreadable or not a regular file") from None


def _certificates(pem: bytes) -> list[x509.Certificate]:
    # Do not silently ignore unrelated text, extra key blocks or duplicate certificates.
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----", pem)
    if not blocks or len(blocks) > 12 or re.sub(rb"\s+", b"", b"".join(blocks)) != re.sub(rb"\s+", b"", pem):
        raise ValueError("Invalid PEM certificate chain")
    try:
        certs = [x509.load_pem_x509_certificate(block) for block in blocks]
    except ValueError:
        raise ValueError("Invalid PEM certificate chain") from None
    if len({c.fingerprint(hashes.SHA256()) for c in certs}) != len(certs):
        raise ValueError("Duplicate certificates in chain")
    return certs


def _hostname(origin: str) -> x509.DNSName | x509.IPAddress:
    host = urlsplit(origin).hostname
    assert host
    try:
        return x509.IPAddress(ipaddress.IPv4Address(host))
    except ValueError:
        return x509.DNSName(host)


def _valid_key(public: object) -> bool:
    return (
        (isinstance(public, rsa.RSAPublicKey) and public.key_size >= 2048)
        or (
            isinstance(public, ec.EllipticCurvePublicKey)
            and isinstance(public.curve, (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1))
        )
        or isinstance(public, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey))
    )


def _metadata(
    chain: list[x509.Certificate], source: str, origin: str, proxy: str | None
) -> dict[str, object]:
    leaf = chain[0]
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [
            *san.get_values_for_type(x509.DNSName),
            *(str(ip) for ip in san.get_values_for_type(x509.IPAddress)),
        ]
    except x509.ExtensionNotFound:
        sans = []
    now = datetime.now(UTC)
    remaining = (leaf.not_valid_after_utc - now).days
    return {
        "available": True,
        "source": source,
        "subject": leaf.subject.rfc4514_string(),
        "issuer": leaf.issuer.rfc4514_string(),
        "sans": sans,
        "not_before": leaf.not_valid_before_utc.isoformat(),
        "not_after": leaf.not_valid_after_utc.isoformat(),
        "sha256_fingerprint": leaf.fingerprint(hashes.SHA256()).hex(":").upper(),
        "chain_length": len(chain),
        "public_origin": origin,
        "proxy_origin": proxy,
        "days_remaining": remaining,
        "renewal_warning": remaining < 30,
    }


@dataclass(frozen=True)
class ManagedTLS:
    chain_pem: bytes
    key_pem: bytes = field(repr=False)
    ca_pem: bytes | None
    chain: list[x509.Certificate]

    def metadata(self, origin: str, proxy: str | None) -> dict[str, object]:
        return _metadata(self.chain, "deployment-managed", origin, proxy)

    def stage(self, directory: Path) -> tuple[Path, Path]:
        """Copy the exact validated bytes into a per-container private tmpfs."""
        directory.mkdir(mode=0o700)
        for name, value in (
            ("fullchain.pem", self.chain_pem),
            ("server.key", self.key_pem),
            ("ca.pem", self.ca_pem),
        ):
            if value is not None:
                fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(value)
        return directory / "fullchain.pem", directory / "server.key"


def validate_managed(directory: Path, origin: str, *, now: datetime | None = None) -> ManagedTLS:
    origin = canonical_origin(origin)
    chain_pem = _read(directory / "fullchain.pem", MAX_CERT)
    key_pem = _read(directory / "server.key", MAX_KEY, key=True)
    try:
        ca_pem = _read(directory / "ca.pem", MAX_CERT) if (directory / "ca.pem").exists() else None
        if (directory / "ca.pem").is_symlink():
            raise ValueError("Invalid managed TLS trust anchor")
        chain = _certificates(chain_pem)
        leaf = chain[0]
        blocks = re.fullmatch(
            rb"\s*-----BEGIN (PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----\r?\n"
            rb"[A-Za-z0-9+/=\r\n]+-----END \1-----\s*",
            key_pem,
        )
        if not blocks:
            raise ValueError("Invalid or encrypted managed TLS key")
        key = serialization.load_pem_private_key(key_pem, password=None)
        public = key.public_key()
        if not _valid_key(public):
            raise ValueError("Unsupported managed TLS key algorithm or size")
        enc, fmt = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        if public.public_bytes(enc, fmt) != leaf.public_key().public_bytes(enc, fmt):
            raise ValueError("Managed TLS key does not match the leaf certificate")
        if leaf.subject == leaf.issuer:
            raise ValueError("Managed TLS requires a CA-issued leaf certificate")
        try:
            usages = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if ExtendedKeyUsageOID.SERVER_AUTH not in usages:
                raise ValueError("Managed TLS certificate is not valid for server authentication")
        except x509.ExtensionNotFound:
            # Absence of EKU does not restrict key purpose (RFC 5280); verifier checks other usage.
            pass
        for child, issuer in zip(chain, chain[1:]):
            child.verify_directly_issued_by(issuer)
        system = ssl.create_default_context()
        anchors = (
            _certificates(ca_pem)
            if ca_pem
            else [x509.load_der_x509_certificate(c) for c in system.get_ca_certs(binary_form=True)]
        )
        for anchor in anchors if ca_pem else []:
            if not anchor.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError("Managed TLS trust bundle must contain CA certificates")
        verifier = (
            PolicyBuilder()
            .store(Store(anchors))
            .time(now or datetime.now(UTC))
            .max_chain_depth(8)
            .build_server_verifier(_hostname(origin))
        )
        verified = verifier.verify(leaf, chain[1:])
        # Every supplied intermediate must be in the actual ordered verified chain.
        if chain != verified[: len(chain)]:
            raise ValueError("Managed TLS contains an unrelated or misordered certificate")
    except (
        ValueError,
        TypeError,
        VerificationError,
        x509.ExtensionNotFound,
        InvalidSignature,
        UnsupportedAlgorithm,
    ):
        raise ValueError(
            "Managed TLS validation failed: verify chain, trust, server SAN, dates, usage and key"
        ) from None
    return ManagedTLS(chain_pem, key_pem, ca_pem, chain)


def startup_metadata(cert_path: Path, origin: str, proxy: str | None) -> dict[str, object]:
    return _metadata(_certificates(_read(cert_path, MAX_CERT)), "self-signed", origin, proxy)


def active_status() -> dict[str, object]:
    # Metadata describes bytes used at launch, not a pending host-file replacement.
    raw = os.environ.get(STATUS_ENV)
    if not raw or len(raw) > MAX_CERT:
        return {"available": False}
    try:
        data = json.loads(raw)
        expiry = datetime.fromisoformat(data["not_after"])
        remaining = (expiry - datetime.now(UTC)).days
        fields = (
            "source",
            "subject",
            "issuer",
            "sans",
            "not_before",
            "not_after",
            "sha256_fingerprint",
            "chain_length",
            "public_origin",
            "proxy_origin",
        )
        if data["source"] not in ("self-signed", "deployment-managed"):
            raise ValueError
        return {
            "available": True,
            **{name: data[name] for name in fields},
            "days_remaining": remaining,
            "renewal_warning": remaining < 30,
        }
    except (ValueError, KeyError, TypeError):
        return {"available": False}


def managed_health(directory: Path, origin: str, *, port: int = 8443) -> None:
    """Verify native HTTPS over loopback using canonical server name, never insecure bypass."""
    host = urlsplit(canonical_origin(origin)).hostname
    assert host
    ca = directory / "ca.pem"
    context = ssl.create_default_context(cafile=str(ca) if ca.exists() else None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
        with context.wrap_socket(raw, server_hostname=host) as connection:
            connection.sendall(
                f"GET /health/ready HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            actual = connection.getpeercert(binary_form=True)
            expected = _certificates(_read(directory / "fullchain.pem", MAX_CERT))[0]
            if actual != expected.public_bytes(serialization.Encoding.DER):
                raise RuntimeError("Native HTTPS serves an unexpected certificate")
            with connection.makefile("rb") as response:
                ready = response.readline(1024).startswith((b"HTTP/1.1 200 ", b"HTTP/1.0 200 "))
            if not ready:
                raise RuntimeError("Native HTTPS readiness failed")
