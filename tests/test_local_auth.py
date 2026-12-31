"""Local credential and environment boundary tests."""

from __future__ import annotations

import hashlib
import json
from uuid import uuid4

import pytest

from beacon.local_auth import LocalAuthSettings, hash_password, verify_password


def test_scrypt_hash_round_trip_and_rejects_tampering() -> None:
    encoded = hash_password("synthetic-operator-password-123", bytes(range(32)))
    assert encoded.startswith("scrypt:32768:8:3:")
    assert verify_password("synthetic-operator-password-123", encoded)
    assert not verify_password("different-operator-password", encoded)
    assert not verify_password("synthetic-operator-password-123", encoded.replace("32768", "2"))
    with pytest.raises(ValueError):
        hash_password("too-short")


def test_legacy_scrypt_hash_remains_readable() -> None:
    password = "synthetic-legacy-operator-password"
    salt = bytes(range(32))
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1,
                            dklen=32, maxmem=64 * 1024 * 1024)
    encoded = f"scrypt:32768:8:1:{salt.hex()}:{digest.hex()}"
    assert verify_password(password, encoded)
    assert not verify_password(password, encoded.replace(":8:1:", ":8:2:"))

def test_local_mode_is_explicit_and_rejects_development_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    values = {
        "BEACON_ENV": "production",
        "BEACON_AUTH_MODE": "local",
        "BEACON_PUBLIC_ORIGIN": "https://beacon.example",
        "BEACON_SESSION_KEY": "synthetic-session-key-32-characters",
        "BEACON_LOCAL_USERNAME": "operator",
        "BEACON_LOCAL_PASSWORD_HASH": hash_password("synthetic-operator-password-123"),
        "BEACON_LOCAL_PRINCIPAL_ID": str(uuid4()),
        "BEACON_LOCAL_CUSTOMER_TENANT_ID": str(uuid4()),
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("BEACON_DEV_AUTH", raising=False)
    monkeypatch.delenv("BEACON_LOCAL_SESSION_MINUTES", raising=False)
    monkeypatch.delenv("BEACON_LOCAL_ALTERNATE_ORIGIN", raising=False)
    assert LocalAuthSettings.from_env().username == "operator"
    assert LocalAuthSettings.from_env().session_minutes == 480
    assert LocalAuthSettings.from_env().deployment_maximum_minutes is None
    monkeypatch.setenv("BEACON_LOCAL_SESSION_MINUTES", "480")
    assert LocalAuthSettings.from_env().deployment_maximum_minutes == 480
    monkeypatch.delenv("BEACON_LOCAL_SESSION_MINUTES")
    assert LocalAuthSettings.from_env().allowed_origins == ("https://beacon.example",)
    monkeypatch.setenv("BEACON_LOCAL_ALTERNATE_ORIGIN", "https://proxy.example")
    assert LocalAuthSettings.from_env().allowed_origins == (
        "https://beacon.example", "https://proxy.example",
    )
    for invalid_origin in ("*", "http://proxy.example", "https://*.example", "https://proxy.example/",
                           "https://proxy.example:443", "https://proxy.example:65536",
                           "https://a.example,https://b.example", "https://u@proxy.example"):
        monkeypatch.setenv("BEACON_LOCAL_ALTERNATE_ORIGIN", invalid_origin)
        with pytest.raises(RuntimeError, match="exact HTTPS"):
            LocalAuthSettings.from_env()
    monkeypatch.setenv("BEACON_LOCAL_ALTERNATE_ORIGIN", "https://192.0.2.17:8443")
    monkeypatch.setenv("BEACON_LOCAL_PROXY_ORIGIN", "https://alternate-proxy.example")
    assert LocalAuthSettings.from_env().allowed_origins == (
        "https://beacon.example", "https://192.0.2.17:8443", "https://alternate-proxy.example",
    )
    for invalid_origin in ("*", "http://beacon.example", "https://*.example", "https://beacon.example/path",
                           "https://beacon.example,https://other.example"):
        monkeypatch.setenv("BEACON_LOCAL_PROXY_ORIGIN", invalid_origin)
        with pytest.raises(RuntimeError, match="proxy origin must be one exact HTTPS origin"):
            LocalAuthSettings.from_env()
    monkeypatch.delenv("BEACON_LOCAL_PROXY_ORIGIN")
    monkeypatch.delenv("BEACON_LOCAL_ALTERNATE_ORIGIN")
    monkeypatch.setenv("BEACON_LOCAL_SESSION_MINUTES", "240")
    assert LocalAuthSettings.from_env().session_minutes == 240
    assert LocalAuthSettings.from_env().deployment_maximum_minutes == 240
    for invalid in ("0", "14", "481", "text", "024", "999999"):
        monkeypatch.setenv("BEACON_LOCAL_SESSION_MINUTES", invalid)
        with pytest.raises(RuntimeError, match="session duration"):
            LocalAuthSettings.from_env()
    monkeypatch.delenv("BEACON_LOCAL_SESSION_MINUTES")
    monkeypatch.setenv("BEACON_DEV_AUTH", "1")
    with pytest.raises(RuntimeError, match="development auth"):
        LocalAuthSettings.from_env()
    monkeypatch.delenv("BEACON_DEV_AUTH")
    monkeypatch.setenv("BEACON_PUBLIC_ORIGIN", "http://beacon.example")
    with pytest.raises(RuntimeError, match="unsafe"):
        LocalAuthSettings.from_env()

def test_additional_operator_requires_distinct_explicit_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary, observer, second, customer_a, customer_b = (uuid4() for _ in range(5))
    values = {
        "BEACON_ENV": "production",
        "BEACON_AUTH_MODE": "local",
        "BEACON_PUBLIC_ORIGIN": "https://beacon.example",
        "BEACON_SESSION_KEY": "synthetic-session-key-32-characters",
        "BEACON_LOCAL_USERNAME": "operator",
        "BEACON_LOCAL_PASSWORD_HASH": hash_password("synthetic-original-password-01"),
        "BEACON_LOCAL_PRINCIPAL_ID": str(primary),
        "BEACON_LOCAL_CUSTOMER_TENANT_ID": str(customer_a),
        "BEACON_LOCAL_OBSERVER_USERNAME": "observer",
        "BEACON_LOCAL_OBSERVER_PASSWORD_HASH": hash_password("synthetic-observer-password-02"),
        "BEACON_LOCAL_OBSERVER_PRINCIPAL_ID": str(observer),
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    for key in ("DEV_AUTH", "LOCAL_ALTERNATE_ORIGIN", "LOCAL_SESSION_MINUTES"):
        monkeypatch.delenv(f"BEACON_{key}", raising=False)
    extra = {"username": "operator.two@example.test",
             "password_hash": hash_password("synthetic-second-password-03"),
             "principal_id": str(second), "customer_tenant_id": str(customer_b)}
    config = "BEACON_LOCAL_OPERATORS_JSON"
    monkeypatch.setenv(config, json.dumps([extra]))
    auth = LocalAuthSettings.from_env()
    account = auth.account_for(extra["username"])
    assert account is not None
    assert account.principal_id == second and account.customer_tenant_id == customer_b
    assert auth.username_for(second) == extra["username"]
    assert auth.can_write(second) and auth.can_write(primary)
    assert not auth.can_write(observer) and not auth.can_write(uuid4())
    assert auth.is_default_customer(customer_a) and auth.is_default_customer(customer_b)
    for invalid in (
        {},
        [extra] * 33,
        [extra, extra],
        [{**extra, "username": "OBSERVER"}],
        [{**extra, "username": "Operator"}],
        [{**extra, "principal_id": str(observer)}],
        [{**extra, "principal_id": str(primary)}],
        [{**extra, "customer_tenant_id": str(uuid4().int)}],
        [{**extra, "password_hash": values["BEACON_LOCAL_PASSWORD_HASH"]}],
        [{**extra, "password_hash": "not-a-hash"}],
        [{**extra, "role": "admin"}],
    ):
        monkeypatch.setenv(config, json.dumps(invalid))
        with pytest.raises(RuntimeError, match="local operator account"):
            LocalAuthSettings.from_env()
    monkeypatch.delenv(config)
    assert LocalAuthSettings.from_env().username_for(second) is None
