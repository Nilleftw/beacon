"""Bounded tenant-specific Entra OIDC discovery and code exchange.

No production API route invokes this module yet.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx

from fortiwatch.auth_claims import EntraIdentity, verify_id_token
from fortiwatch.auth_config import OidcSettings
from fortiwatch.sessions import OAuthRequest


class OidcSourceError(ValueError):
    """Provider response is unavailable or outside the verified contract."""


@dataclass(frozen=True)
class ProviderMetadata:
    authorize_url: str
    token_url: str
    jwks: dict[str, object]


def _json_response(
    client: httpx.Client, method: str, url: str,
    maximum: int, data: dict[str, str] | None = None,
) -> dict[str, object]:
    body = bytearray()
    deadline = time.monotonic() + 15
    try:
        with client.stream(method, url, data=data, follow_redirects=False, timeout=5) as response:
            if response.status_code != 200 or str(response.url) != url:
                raise OidcSourceError("OIDC provider response or redirect invalid")
            content_type = response.headers.get("content-type", "").split(";", 1)[0].lower()
            if content_type != "application/json":
                raise OidcSourceError("OIDC provider content type invalid")
            for chunk in response.iter_bytes():
                if time.monotonic() > deadline:
                    raise OidcSourceError("OIDC provider deadline exceeded")
                body.extend(chunk)
                if len(body) > maximum:
                    raise OidcSourceError("OIDC provider response too large")
    except httpx.HTTPError as exc:
        raise OidcSourceError("OIDC provider transport failure") from exc
    try:
        decoded = json.loads(body)
    except (ValueError, UnicodeError) as exc:
        raise OidcSourceError("OIDC provider JSON invalid") from exc
    if not isinstance(decoded, dict):
        raise OidcSourceError("OIDC provider JSON object required")
    return decoded


def load_provider(client: httpx.Client, settings: OidcSettings) -> ProviderMetadata:
    """Reject discovery documents that could redirect credentials to another host."""
    metadata = _json_response(client, "GET", settings.metadata_url, 64_000)
    base = f"https://login.microsoftonline.com/{settings.tenant_id}"
    authorize_url = f"{base}/oauth2/v2.0/authorize"
    token_url = f"{base}/oauth2/v2.0/token"
    jwks_url = f"{base}/discovery/v2.0/keys"
    if (metadata.get("issuer") != settings.issuer
        or metadata.get("authorization_endpoint") != authorize_url
        or metadata.get("token_endpoint") != token_url
        or metadata.get("jwks_uri") != jwks_url):
        raise OidcSourceError("OIDC tenant metadata mismatch")
    jwks = _json_response(client, "GET", jwks_url, 1_000_000)
    keys = jwks.get("keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 20:
        raise OidcSourceError("OIDC signing keys unavailable")
    return ProviderMetadata(authorize_url, token_url, jwks)


def authorization_url(settings: OidcSettings, provider: ProviderMetadata,
                      request: OAuthRequest) -> str:
    params = {
        "client_id": str(settings.client_id),
        "response_type": "code",
        "redirect_uri": settings.redirect_uri,
        "response_mode": "query",
        "scope": "openid profile",
        "state": request.state,
        "nonce": request.nonce,
        "code_challenge": request.code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{provider.authorize_url}?{urlencode(params)}"


def exchange_code(
    client: httpx.Client, settings: OidcSettings, provider: ProviderMetadata,
    code: str, verifier: str, nonce: str,
) -> EntraIdentity:
    if not 1 <= len(code) <= 4096 or not 43 <= len(verifier) <= 128:
        raise ValueError("invalid authorization code or verifier")
    response = _json_response(client, "POST", provider.token_url, 128_000, {
        "client_id": str(settings.client_id),
        "client_secret": settings.client_secret,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": settings.redirect_uri,
        "code_verifier": verifier,
        "scope": "openid profile",
    })
    id_token = response.get("id_token")
    if not isinstance(id_token, str):
        raise OidcSourceError("OIDC ID token missing")
    return verify_id_token(id_token, provider.jwks, settings.tenant_id,
                           settings.client_id, nonce)
