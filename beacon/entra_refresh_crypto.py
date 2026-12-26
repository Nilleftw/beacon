"""One confidential OAuth refresh credential, encrypted and bound to its session."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass(frozen=True)
class RefreshMaterial:
    token: str = field(repr=False)
    nonce: str = field(repr=False)
    subject: str = field(repr=False)
    issued_at: int
    auth_time: int | None

    def __post_init__(self) -> None:
        if (not 16 <= len(self.token) <= 32_768 or not self.token.isascii() or not self.token.isprintable()
            or not 16 <= len(self.nonce) <= 256 or not 1 <= len(self.subject) <= 256
            or type(self.issued_at) is not int or self.issued_at <= 0
            or (self.auth_time is not None and (type(self.auth_time) is not int or self.auth_time <= 0))):
            raise ValueError("invalid refresh material")


@dataclass(frozen=True)
class RefreshBinding:
    session_hash: str
    directory: UUID
    application: UUID
    person: UUID
    activation: UUID

    def aad(self) -> bytes:
        return (f"beacon/entra-refresh/v1:{self.session_hash}:{self.directory}:{self.application}:"
                f"{self.person}:{self.activation}").encode("ascii")


def _cipher(session_key: str) -> AESGCM:
    if len(session_key) < 32:
        raise ValueError("invalid session key")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=b"beacon/entra-refresh/encryption/v1").derive(session_key.encode())
    return AESGCM(key)


def seal_refresh(session_key: str, binding: RefreshBinding, material: RefreshMaterial) -> bytes:
    nonce = os.urandom(12)
    plaintext = json.dumps([material.token, material.nonce, material.subject,
                            material.issued_at, material.auth_time], ensure_ascii=True).encode("ascii")
    return nonce + _cipher(session_key).encrypt(nonce, plaintext, binding.aad())


def open_refresh(session_key: str, binding: RefreshBinding, ciphertext: bytes) -> RefreshMaterial:
    if not 28 <= len(ciphertext) <= 256_000:
        raise ValueError("invalid encrypted refresh credential")
    try:
        plaintext = _cipher(session_key).decrypt(ciphertext[:12], ciphertext[12:], binding.aad())
        data = json.loads(plaintext)
        if not isinstance(data, list) or len(data) != 5 or not all(isinstance(x, str) for x in data[:3]):
            raise ValueError
        return RefreshMaterial(*data)
    except (InvalidTag, TypeError, ValueError, UnicodeError) as exc:
        raise ValueError("invalid encrypted refresh credential") from exc
