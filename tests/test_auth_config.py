"""Production OIDC configuration stays closed until all inputs are valid."""

from uuid import uuid4

import pytest

from fortiwatch.auth_config import OidcSettings


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("FORTIWATCH_ENV", "production")
    monkeypatch.delenv("FORTIWATCH_DEV_AUTH", raising=False)
    monkeypatch.setenv("FORTIWATCH_ENTRA_TENANT_ID", str(uuid4()))
    monkeypatch.setenv("FORTIWATCH_ENTRA_CLIENT_ID", str(uuid4()))
    monkeypatch.setenv("FORTIWATCH_PUBLIC_ORIGIN", "https://fortiwatch.example.test")
    monkeypatch.setenv("FORTIWATCH_ENTRA_CLIENT_SECRET", "synthetic-client-secret-32-characters")
    monkeypatch.setenv("FORTIWATCH_SESSION_KEY", "synthetic-session-key-32-characters")


def test_valid_configuration_derives_tenant_specific_endpoints(configured):
    settings = OidcSettings.from_env()
    assert str(settings.tenant_id) in settings.metadata_url
    assert settings.redirect_uri == "https://fortiwatch.example.test/auth/callback"
    assert "common" not in settings.metadata_url


@pytest.mark.parametrize("origin", [
    "http://fortiwatch.example.test", "https://localhost", "https://127.0.0.1",
    "https://fortiwatch.example.test/path", "https://user@fortiwatch.example.test",
    "https://fortiwatch.example.test?x=1", "https://fortiwatch.example.test/",
])
def test_rejects_unsafe_public_origin(configured, monkeypatch, origin):
    monkeypatch.setenv("FORTIWATCH_PUBLIC_ORIGIN", origin)
    with pytest.raises(RuntimeError, match="origin"):
        OidcSettings.from_env()


def test_rejects_development_auth_in_production(configured, monkeypatch):
    monkeypatch.setenv("FORTIWATCH_DEV_AUTH", "1")
    with pytest.raises(RuntimeError, match="forbidden"):
        OidcSettings.from_env()


def test_rejects_missing_secret_without_echoing_value(configured, monkeypatch):
    monkeypatch.setenv("FORTIWATCH_ENTRA_CLIENT_SECRET", "short")
    with pytest.raises(RuntimeError, match="secrets") as error:
        OidcSettings.from_env()
    assert "short" not in str(error.value)
