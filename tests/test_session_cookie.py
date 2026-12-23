"""Opaque session cookie is constrained to the HTTPS origin."""

import base64
import hashlib

from fastapi import Response

from fortiwatch.sessions import COOKIE_NAME, new_oauth_request, set_session_cookie


def test_session_cookie_has_host_secure_http_only_and_same_site_flags():
    response = Response()
    set_session_cookie(response, "synthetic-opaque-cookie-1234567890123456")
    header = response.headers["set-cookie"]
    assert header.startswith(f"{COOKIE_NAME}=")
    assert "Secure" in header and "HttpOnly" in header
    assert "SameSite=lax" in header and "Path=/" in header
    assert "Domain=" not in header


def test_oauth_request_generates_pkce_s256_and_distinct_state():
    first = new_oauth_request()
    second = new_oauth_request()
    digest = hashlib.sha256(first.code_verifier.encode()).digest()
    expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert first.code_challenge == expected
    assert len(first.code_verifier) >= 43
    assert first.state != second.state and first.nonce != second.nonce
