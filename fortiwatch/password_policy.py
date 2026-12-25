"""One offline policy for newly established local passwords.

This is not a storage hash: the bundled digest set contains only public,
common compromised values. The actual password is never transformed for
authentication or sent to a service.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

MIN_PASSWORD_LENGTH = 16
MAX_PASSWORD_LENGTH = 1024
_BLOCKLIST_PATH = Path(__file__).with_name("password_blocklist.json")
_BLOCKLIST_SHA256 = "78aec225efe64a413312570d42a447e9b142256cbe96d9f99cbc2e41eaa2235d"
_BLOCKLIST_COUNT = 6588
_COMMON_CONTEXT = {"beacon", "fortiwatch", "operator", "administrator", "password", "changeme"}
_POLICY_ERRORS = {
    "PASSWORD_BLOCKED": "Choose a less common password or a unique passphrase.",
    "PASSWORD_INVALID": "Use 16–1024 characters; a password cannot be blank.",
    "PASSWORD_POLICY_UNAVAILABLE": "Password screening is unavailable. Contact your administrator.",
}


class PasswordPolicyError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(_POLICY_ERRORS[code])


@lru_cache(maxsize=1)
def blocklist() -> frozenset[str]:
    """Fail closed for newly set passwords; unaffected existing login still works."""
    try:
        raw = _BLOCKLIST_PATH.read_bytes()
        if hashlib.sha256(raw).hexdigest() != _BLOCKLIST_SHA256:
            raise ValueError
        data = json.loads(raw)
        if (not isinstance(data, list) or len(data) != _BLOCKLIST_COUNT
                or any(not isinstance(item, str) or not re.fullmatch(r"[a-f0-9]{64}", item)
                       for item in data)):
            raise ValueError
        result = frozenset(data)
        if len(result) != _BLOCKLIST_COUNT:
            raise ValueError
        return result
    except (OSError, ValueError):
        raise PasswordPolicyError("PASSWORD_POLICY_UNAVAILABLE") from None


def origin_context(*origins: str) -> tuple[str, ...]:
    """Actual configured origin host labels, not untrusted HTTP Host headers."""
    names = set()
    for origin in origins:
        host = urlsplit(origin).hostname
        if host:
            try:
                ipaddress.ip_address(host)
                continue
            except ValueError:
                pass
            names.add(host)
            names.update(part for part in host.split(".")[:-1] if len(part) >= 3 and not part.isdecimal())
    return tuple(sorted(names))


def _context_key(value: str) -> str:
    return "".join(char for char in value.casefold() if char.isalnum())


def _context_blocked(password: str, context: tuple[str, ...]) -> bool:
    # Entire recognizable permutations only: ignore separators/case for this
    # comparison, permit short decimal/year prefixes and suffixes, repetitions
    # (up to 6), and pairings with the service/role/password words. Never reject
    # a passphrase merely because it contains an ordinary context word.
    key = _context_key(password)
    roots = {_context_key(value) for value in (*_COMMON_CONTEXT, *context)}
    roots = {term for term in roots if len(term) >= 3}
    variants = {term * repeats for term in roots for repeats in range(1, 7)}
    variants |= {term + suffix for term in roots for suffix in roots}
    candidates = {key, re.sub(r"^\d{1,8}", "", key), re.sub(r"\d{1,8}$", "", key)}
    candidates |= {re.sub(r"\d{1,8}$", "", value) for value in tuple(candidates)}
    return bool(variants & candidates)


def validate_new_password(password: str, *, username: str = "", context: tuple[str, ...] = ()) -> None:
    """Reject weak new passwords without ever altering login/hash semantics."""
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH or not password.strip():
        raise PasswordPolicyError("PASSWORD_INVALID")
    try:
        digest = hashlib.sha256(password.casefold().encode("utf-8")).hexdigest()
    except UnicodeError:
        raise PasswordPolicyError("PASSWORD_INVALID") from None
    if digest in blocklist() or _context_blocked(password, (username, *context)):
        raise PasswordPolicyError("PASSWORD_BLOCKED")
