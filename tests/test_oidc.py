"""Synthetic provider responses exercise the OIDC network boundary offline."""

from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx
import pytest

from fortiwatch.auth_config import OidcSettings
from fortiwatch.oidc import OidcSourceError, authorization_url, exchange_code, load_provider
from fortiwatch.sessions import new_oauth_request


@pytest.fixture
def settings():
    return OidcSettings(uuid4(), uuid4(), "https://fortiwatch.example", "s" * 32, "k" * 32)


def _metadata(settings):
    base = f"https://login.microsoftonline.com/{settings.tenant_id}"
    return {
        "issuer": settings.issuer,
        "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
        "token_endpoint": f"{base}/oauth2/v2.0/token",
        "jwks_uri": f"{base}/discovery/v2.0/keys",
    }


@pytest.mark.parametrize("renewable", [False, True])
def test_discovery_and_authorization_contract(settings, renewable):
    metadata = _metadata(settings)
    visited = []

    def handle(request):
        visited.append(str(request.url))
        if str(request.url) == settings.metadata_url:
            return httpx.Response(200, json=metadata)
        return httpx.Response(200, json={"keys": [{"kty": "RSA"}]})

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        provider = load_provider(client, settings)
    assert visited == [settings.metadata_url, metadata["jwks_uri"]]
    request = new_oauth_request()
    parsed = urlsplit(authorization_url(settings, provider, request, renewable=renewable))
    params = parse_qs(parsed.query)
    assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == metadata["authorization_endpoint"]
    assert params == {
        "client_id": [str(settings.client_id)], "response_type": ["code"],
        "redirect_uri": [settings.redirect_uri], "response_mode": ["query"],
        "scope": ["openid profile offline_access" if renewable else "openid profile"],
        "state": [request.state],
        "prompt": ["select_account"],
        "nonce": [request.nonce], "code_challenge": [request.code_challenge],
        "code_challenge_method": ["S256"],
    }


@pytest.mark.parametrize("fault", [
    "issuer", "token_endpoint", "jwks_uri", "redirect", "content_type", "large", "keys",
])
def test_rejects_invalid_provider_response(settings, fault):
    metadata = _metadata(settings)
    if fault in metadata:
        metadata[fault] = "https://attacker.example/token"

    def handle(request):
        if str(request.url) == settings.metadata_url:
            if fault == "redirect":
                return httpx.Response(302, headers={"location": "https://attacker.example"})
            if fault == "content_type":
                return httpx.Response(200, text="{}")
            if fault == "large":
                return httpx.Response(200, content=b" " * 64_001,
                                      headers={"content-type": "application/json"})
            return httpx.Response(200, json=metadata)
        return httpx.Response(200, json={"keys": [] if fault == "keys" else [{"kty": "RSA"}]})

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        with pytest.raises(OidcSourceError):
            load_provider(client, settings)


def test_code_exchange_requires_token_and_posts_only_to_verified_endpoint(settings):
    metadata = _metadata(settings)
    requests = []

    def handle(request):
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(200, json=metadata if str(request.url) == settings.metadata_url
                                  else {"keys": [{"kty": "RSA"}]})
        return httpx.Response(200, json={"error": "invalid_grant"})

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        provider = load_provider(client, settings)
        with pytest.raises(OidcSourceError, match="ID token missing"):
            exchange_code(client, settings, provider, "synthetic-code", "v" * 43, "nonce")
    posted = requests[-1]
    assert posted.method == "POST" and str(posted.url) == metadata["token_endpoint"]
    assert parse_qs(posted.content.decode()) == {
        "client_id": [str(settings.client_id)], "client_secret": [settings.client_secret],
        "grant_type": ["authorization_code"], "code": ["synthetic-code"],
        "redirect_uri": [settings.redirect_uri], "code_verifier": ["v" * 43],
        "scope": ["openid profile"],
    }
