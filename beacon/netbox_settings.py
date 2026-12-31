"""Installation-scoped NetBox metadata and encrypted write-only credentials.

The database stores only non-secret configuration and connection identity. The
private credentials volume is deliberately excluded from both backup modes;
restored metadata cannot reactivate a connection until an Operator re-enters
credentials and explicitly tests/enables it.
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
import re
import stat
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import Connection, text

from beacon.netbox_client import NetBoxError, normalize_origin, validate_token

MAX_SECRET_FILE = 24 * 1024
ENV_DIRECTORY = "BEACON_RUNTIME_NETBOX_SETTINGS_DIR"
ENV_ORIGIN = "BEACON_NETBOX_ALLOWED_ORIGIN"
ENV_CA = "BEACON_RUNTIME_NETBOX_CA_FILE"


class SettingsError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Deployment:
    origin: str
    directory: Path
    ca_file: str | None


@dataclass(frozen=True)
class Configuration:
    connection_id: UUID
    origin: str
    generation: int
    firmware_field: str
    tested: bool
    netbox_version: str | None
    enabled: bool
    writeback_enabled: bool


@dataclass(frozen=True)
class Credentials:
    read: str = field(repr=False)
    write: str | None = field(default=None, repr=False)


def deployment(env: Mapping[str, str] = os.environ) -> Deployment | None:
    if env.get("BEACON_NETBOX_AVAILABLE", "1") != "1" or not env.get(ENV_ORIGIN):
        return None
    try:
        origin = normalize_origin(env[ENV_ORIGIN])
        directory = Path(env[ENV_DIRECTORY])
        info = directory.lstat()
        if not directory.is_absolute() or not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
            raise ValueError
        ca = env.get(ENV_CA) or None
        if ca and (not Path(ca).is_absolute() or not Path(ca).is_file() or Path(ca).is_symlink()):
            raise ValueError
        return Deployment(origin, directory, ca)
    except (ValueError, KeyError, OSError, NetBoxError):
        return None


def current(conn: Connection, *, lock: bool = False) -> Configuration | None:
    row = (
        conn.execute(
            text(
                """
        SELECT connection_id,origin,generation,firmware_field,tested,netbox_version,enabled,writeback_enabled
        FROM public.netbox_configuration WHERE singleton
    """
                + (" FOR UPDATE" if lock else "")
            )
        )
        .mappings()
        .one_or_none()
    )
    return Configuration(**dict(row)) if row is not None else None


def _cipher(session_key: str) -> AESGCM:
    if len(session_key) < 32:
        raise SettingsError("NETBOX_CREDENTIALS_UNAVAILABLE")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"beacon/netbox/credentials/v1").derive(
        session_key.encode()
    )
    return AESGCM(key)


def _aad(config: Configuration, purpose: str) -> bytes:
    return f"beacon/netbox/v1:{config.origin}:{config.connection_id}:{config.generation}:{purpose}".encode(
        "ascii"
    )


def _seal(session_key: str, config: Configuration, value: str, purpose: str) -> str:
    nonce = os.urandom(12)
    data = nonce + _cipher(session_key).encrypt(nonce, value.encode("ascii"), _aad(config, purpose))
    return base64.b64encode(data).decode("ascii")


def _open(session_key: str, config: Configuration, value: object, purpose: str) -> str:
    if not isinstance(value, str):
        raise ValueError
    raw = base64.b64decode(value, validate=True)
    if not 28 < len(raw) <= 8192:
        raise ValueError
    clear = _cipher(session_key).decrypt(raw[:12], raw[12:], _aad(config, purpose)).decode("ascii")
    return validate_token(clear)


def _path(host: Deployment, config: Configuration) -> Path:
    return host.directory / f"credentials-{config.generation}.json"


def read_credentials(host: Deployment, config: Configuration, session_key: str) -> Credentials | None:
    if config.origin != host.origin:
        return None
    try:
        fd = os.open(_path(host, config), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > MAX_SECRET_FILE:
                raise ValueError
            data = json.loads(stream.read(MAX_SECRET_FILE + 1))
        if not isinstance(data, dict) or set(data) != {"read", "write"}:
            raise ValueError
        read = _open(session_key, config, data["read"], "read")
        write = _open(session_key, config, data["write"], "write") if data["write"] is not None else None
        return Credentials(read, write)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, InvalidTag, RecursionError, UnicodeError, NetBoxError):
        return None


def write_credentials(
    host: Deployment, config: Configuration, credentials: Credentials, session_key: str
) -> None:
    payload = json.dumps(
        {
            "read": _seal(session_key, config, credentials.read, "read"),
            "write": _seal(session_key, config, credentials.write, "write") if credentials.write else None,
        },
        ensure_ascii=True,
    ).encode("ascii")
    if len(payload) > MAX_SECRET_FILE:
        raise SettingsError("NETBOX_INVALID_CONFIGURATION")
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=host.directory, prefix=".credentials-", delete=False) as stream:
            temporary = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(_path(host, config))
        fd = os.open(host.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        raise SettingsError("NETBOX_CREDENTIALS_UNAVAILABLE") from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def discard_previous(host: Deployment, config: Configuration) -> None:
    # Only current DB generation is authoritative. A failed DB commit leaves
    # an encrypted stray file; the next successful save cleans it safely.
    for path in host.directory.iterdir():
        if re.fullmatch(r"credentials-[1-9][0-9]*\.json", path.name) and path != _path(host, config):
            path.unlink(missing_ok=True)


@contextmanager
def exclusive(host: Deployment) -> Iterator[None]:
    try:
        fd = os.open(host.directory / ".operation.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    except OSError:
        raise SettingsError("NETBOX_CREDENTIALS_UNAVAILABLE") from None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SettingsError("NETBOX_BUSY") from None
        yield
    finally:
        os.close(fd)


def public_status(
    host: Deployment | None, config: Configuration | None, session_key: str | None
) -> dict[str, object]:
    credentials = read_credentials(host, config, session_key) if host and config and session_key else None
    tested = bool(config and config.tested and credentials)
    enabled = bool(tested and config and config.enabled)
    return {
        "available": bool(host and session_key),
        "allowed_origin": host.origin if host else None,
        "configured": config is not None,
        "origin": config.origin if config else None,
        "firmware_field": config.firmware_field if config else None,
        "read_token_set": credentials is not None,
        "write_token_set": bool(credentials and credentials.write),
        "tested": tested,
        "enabled": enabled,
        "writeback_enabled": bool(
            enabled and config and config.writeback_enabled and credentials and credentials.write
        ),
        "generation": config.generation if config else 0,
        "connection_id": str(config.connection_id) if config else None,
        "netbox_version": config.netbox_version if tested and config else None,
    }
