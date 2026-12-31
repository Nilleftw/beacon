"""Configured local operators and optional read-only observer."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from uuid import UUID

from beacon.sessions import LOCAL_MAX_MINUTES

_SCRYPT_PROFILES = {"1", "3"}  # Read legacy hashes, but only write the OWASP profile.

def hash_password(password: str, salt: bytes | None = None) -> str:
    if not 16 <= len(password) <= 1024:
        raise ValueError("password must contain 16–1024 characters")
    salt = salt or secrets.token_bytes(32)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3,
                           dklen=32, maxmem=64 * 1024 * 1024)
    return f"scrypt:32768:8:3:{salt.hex()}:{digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, n, r, p, salt, expected = encoded.split(":")
        if (algorithm, n, r) != ("scrypt", "32768", "8") or p not in _SCRYPT_PROFILES:
            return False
        salt_bytes = bytes.fromhex(salt)
        expected_bytes = bytes.fromhex(expected)
        if len(salt_bytes) != 32 or len(expected_bytes) != 32 or len(password) > 1024:
            return False
        actual = hashlib.scrypt(password.encode(), salt=salt_bytes, n=2**15, r=8, p=int(p),
                               dklen=32, maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(actual, expected_bytes)
    except (ValueError, MemoryError):
        return False


@dataclass(frozen=True)
class LocalObserver:
    username: str
    password_hash: str
    principal_id: UUID


@dataclass(frozen=True)
class LocalOperator:
    username: str
    password_hash: str
    principal_id: UUID
    customer_tenant_id: UUID


@dataclass(frozen=True)
class LocalAuthSettings:
    public_origin: str
    session_key: str
    username: str
    password_hash: str
    principal_id: UUID
    customer_tenant_id: UUID
    session_minutes: int = LOCAL_MAX_MINUTES
    alternate_origin: str | None = None
    observer: LocalObserver | None = None

    operators: tuple[LocalOperator, ...] = ()
    bootstrap_database_credential: bool = False
    proxy_origin: str | None = None
    change_key: str = field(default="", repr=False)
    session_minutes_managed: bool = False

    @property
    def deployment_maximum_minutes(self) -> int | None:
        # Preserve callers with an explicit historical shorter cap, as well as
        # env-managed 480. An unset default is not an implicit GUI ceiling.
        return (self.session_minutes
                if self.session_minutes_managed or self.session_minutes != LOCAL_MAX_MINUTES else None)

    @property
    def can_change_password(self) -> bool:
        return self.bootstrap_database_credential and len(self.change_key) >= 32

    @property
    def _all_operators(self) -> tuple[LocalOperator, ...]:
        primary = LocalOperator(self.username, self.password_hash, self.principal_id,
                                self.customer_tenant_id)
        return (primary, *self.operators)

    def can_write(self, principal: UUID) -> bool:
        # This is only the authentication-mode gate. Tenant grants still apply.
        return any(operator.principal_id == principal for operator in self._all_operators)

    def is_default_customer(self, customer: UUID) -> bool:
        return any(operator.customer_tenant_id == customer for operator in self._all_operators)

    def configured_identities(self) -> tuple[tuple[UUID, str], ...]:
        operators = tuple((account.principal_id, account.username) for account in self._all_operators)
        if self.observer:
            return (*operators, (self.observer.principal_id, self.observer.username))
        return operators

    def username_for(self, principal: UUID) -> str | None:
        for operator in self._all_operators:
            if operator.principal_id == principal:
                return operator.username
        return self.observer.username if self.observer and principal == self.observer.principal_id else None

    def account_for(self, username: str) -> LocalOperator | None:
        for operator in self._all_operators:
            if operator.username == username:
                return operator
        if self.observer is not None and self.observer.username == username:
            return LocalOperator(self.observer.username, self.observer.password_hash,
                                 self.observer.principal_id, self.customer_tenant_id)
        return None

    @property
    def allowed_origins(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(
            origin for origin in (self.public_origin, self.alternate_origin, self.proxy_origin)
            if origin is not None
        ))

    @classmethod
    def from_env(cls, *, emergency: bool = False) -> LocalAuthSettings:
        if (os.environ.get("BEACON_ENV") != "production"
            or os.environ.get("BEACON_AUTH_MODE") != ("oidc" if emergency else "local")):
            raise RuntimeError("local auth requires explicit production local mode")
        if os.environ.get("BEACON_DEV_AUTH") == "1":
            raise RuntimeError("development auth is forbidden in production")
        try:
            origin = os.environ["BEACON_PUBLIC_ORIGIN"]
            key = os.environ["BEACON_SESSION_KEY"]
            username = os.environ["BEACON_LOCAL_USERNAME"]
            password_hash = os.environ["BEACON_LOCAL_PASSWORD_HASH"]
            principal_id = UUID(os.environ["BEACON_LOCAL_PRINCIPAL_ID"])
            customer_tenant_id = UUID(os.environ["BEACON_LOCAL_CUSTOMER_TENANT_ID"])
        except (KeyError, ValueError) as exc:
            raise RuntimeError("local auth configuration missing or invalid") from exc
        alternate_origin = os.environ.get("BEACON_LOCAL_ALTERNATE_ORIGIN")
        proxy_origin = os.environ.get("BEACON_LOCAL_PROXY_ORIGIN") or None
        parsed = urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment or origin.endswith("/")
            or not 32 <= len(key) <= 4096 or not re.fullmatch(r"[a-zA-Z0-9_.-]{3,80}", username)
            or not _valid_hash(password_hash)):
            raise RuntimeError("unsafe local auth configuration")
        if alternate_origin is not None and not _valid_alternate_origin(alternate_origin):
            raise RuntimeError("local alternate origin must be one exact HTTPS origin")
        if proxy_origin is not None and not _valid_alternate_origin(proxy_origin):
            raise RuntimeError("local proxy origin must be one exact HTTPS origin")
        deployment_minutes = os.environ.get("BEACON_LOCAL_SESSION_MINUTES", "")
        raw_minutes = deployment_minutes or str(LOCAL_MAX_MINUTES)
        if (not re.fullmatch(r"[1-9][0-9]{0,2}", raw_minutes)
            or not 15 <= int(raw_minutes) <= LOCAL_MAX_MINUTES):
            raise RuntimeError("local session duration must be 15–480 minutes")
        observer = None
        values = [os.environ.get("BEACON_LOCAL_OBSERVER_" + field)
                  for field in ("USERNAME", "PASSWORD_HASH", "PRINCIPAL_ID")]
        if any(value is not None for value in values):
            oname, ohash, oid = values
            try:
                identifier = UUID(oid or "")
            except ValueError as exc:
                raise RuntimeError("invalid local observer identity") from exc
            if (not oname or not re.fullmatch(r"[a-zA-Z0-9_.-]{3,80}", oname)
                or oname.casefold() == username.casefold() or not ohash or not _valid_hash(ohash)
                or ohash == password_hash or identifier in {UUID(int=0), principal_id}):
                raise RuntimeError("unsafe local observer configuration")
            observer = LocalObserver(oname, ohash, identifier)
        operators = _parse_operators(os.environ.get("BEACON_LOCAL_OPERATORS_JSON", "[]"))
        usernames = {username.casefold()}
        identifiers = {UUID(int=0), principal_id}
        hashes = {password_hash}
        if observer:
            usernames.add(observer.username.casefold())
            identifiers.add(observer.principal_id)
            hashes.add(observer.password_hash)
        for operator in operators:
            if (operator.username.casefold() in usernames
                or operator.principal_id in identifiers or operator.password_hash in hashes):
                raise RuntimeError("local operator accounts must have distinct identities and credentials")
            usernames.add(operator.username.casefold())
            identifiers.add(operator.principal_id)
            hashes.add(operator.password_hash)
        if emergency and (not principal_id.int or alternate_origin or proxy_origin or observer or operators):
            raise RuntimeError("emergency access requires only the bootstrap Operator and one origin")
        backend = os.environ.get("BEACON_BOOTSTRAP_DATABASE_CREDENTIAL", "0")
        if backend not in ("0", "1"):
            raise RuntimeError("invalid bootstrap Operator credential mode")
        return cls(origin, key, username, password_hash, principal_id, customer_tenant_id,
                   int(raw_minutes), alternate_origin, observer, operators, backend == "1",
                   proxy_origin=proxy_origin, change_key=os.environ.get("BEACON_RUNTIME_CHANGE_KEY", ""),
                   session_minutes_managed=bool(deployment_minutes))


def _parse_operators(raw: str) -> tuple[LocalOperator, ...]:
    try:
        if len(raw) > 32768:
            raise ValueError
        accounts = json.loads(raw)
        if not isinstance(accounts, list) or len(accounts) > 32:
            raise ValueError
        operators = []
        for account in accounts:
            fields = {"username", "password_hash", "principal_id", "customer_tenant_id"}
            if (not isinstance(account, dict) or set(account) != fields
                or not all(isinstance(value, str) for value in account.values())):
                raise ValueError
            username, password_hash = account["username"], account["password_hash"]
            principal_id = UUID(account["principal_id"])
            customer = UUID(account["customer_tenant_id"])
            if (not re.fullmatch(r"[a-zA-Z0-9_.@+-]{3,80}", username)
                or not _valid_hash(password_hash) or not principal_id.int or not customer.int):
                raise ValueError
            operators.append(LocalOperator(username, password_hash, principal_id, customer))
        return tuple(operators)
    except (ValueError, RecursionError):
        # Do not echo configuration or parser input, which can include a hash.
        raise RuntimeError("invalid local operator account configuration") from None


def _valid_alternate_origin(origin: str) -> bool:
    # Browser Origin serialization uses a lowercase hostname, no path and no default port.
    match = re.fullmatch(r"https://([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?", origin)
    if not match:
        return False
    hostname, port = match.groups()
    if len(hostname) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in hostname.split(".")
    ):
        return False
    return port is None or (int(port) != 443 and int(port) <= 65535)


def _valid_hash(encoded: str) -> bool:
    parts = encoded.split(":")
    if len(parts) != 6 or parts[:3] != ["scrypt", "32768", "8"] or parts[3] not in _SCRYPT_PROFILES:
        return False
    try:
        return len(bytes.fromhex(parts[4])) == 32 and len(bytes.fromhex(parts[5])) == 32
    except ValueError:
        return False
