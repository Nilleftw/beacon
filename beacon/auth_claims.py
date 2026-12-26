"""Offline, fail-closed Entra v2 ID-token validation boundary.

This is not a login flow. Callers must obtain JWKS from validated tenant-specific
metadata over bounded TLS, verify OAuth state/PKCE, and use a server-side session.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import cast
from unicodedata import category, normalize
from uuid import UUID

from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet, KeySetSerialization
from joserfc.jwt import JWTClaimsRegistry


class InvalidIdentity(ValueError):
    """A token cannot establish an authorized Entra principal."""


@dataclass(frozen=True)
class EntraIdentity:
    tenant_id: UUID
    principal_id: UUID
    username: str | None = None
    account_label: str | None = None
    full_name: str | None = None
    app_roles: tuple[str, ...] = ()
    authorized_role: str | None = None
    subject: str | None = None
    issued_at: int | None = None
    expires_at: int | None = None
    auth_time: int | None = None


def beacon_app_role(identity: EntraIdentity) -> str | None:
    """Only exact application-specific roles from a signature-verified ID token count."""
    for value, role in (("Beacon.Operator", "admin"), ("Beacon.Technician", "analyst"),
                        ("Beacon.Viewer", "viewer")):
        if value in identity.app_roles:
            return role
    return None


def _name_claim(value: object) -> str | None:
    if not isinstance(value, str) or not 1 <= len(value) <= 128 or not value.isprintable():
        return None
    value = normalize("NFC", value.strip())
    if not value or len(value) > 128 or not category(value[0]).startswith("L"):
        return None
    if not all(category(char)[0] in "LM" or char in " .'’‐‑-" for char in value):
        return None
    return value


def _account_label(given: object, family: object) -> str | None:
    first = _name_claim(given)
    surname = _name_claim(family)
    if first is None or surname is None:
        return None
    # Keep an initial's combining marks where NFC cannot compose them.
    end = 1
    while end < len(first) and category(first[end]).startswith("M"):
        end += 1
    first_letter = first[0].upper()
    initial = (first_letter if len(first_letter) == 1 else first[0]) + first[1:end]
    label = f"{initial}. {surname}"
    return label if len(label) <= 131 else None


def verify_id_token(
    token: str | bytes, jwks: dict[str, object],
    tenant_id: UUID, client_id: UUID, expected_nonce: str, *, refreshed: bool = False,
) -> EntraIdentity:
    """Validate signature and identity claims; tenant grants are checked separately."""
    if not isinstance(token, (str, bytes)) or len(token) > 32_000:
        raise InvalidIdentity("invalid ID token size")
    if not 16 <= len(expected_nonce) <= 256:
        raise InvalidIdentity("invalid expected nonce")
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not 1 <= len(keys) <= 20:
        raise InvalidIdentity("invalid JWKS")
    if any(not isinstance(key, dict) or key.get("kty") != "RSA"
           or "d" in key or not isinstance(key.get("kid"), str) for key in keys):
        raise InvalidIdentity("invalid JWKS key")
    issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
    try:
        verified = jwt.decode(token, KeySet.import_key_set(cast(KeySetSerialization, jwks)),
                              algorithms=["RS256"])
        claims = verified.claims
        JWTClaimsRegistry(
            leeway=60,
            iss={"essential": True}, aud={"essential": True},
            exp={"essential": True}, iat={"essential": True}, nbf={"essential": True},
            nonce={"essential": not refreshed}, tid={"essential": True}, oid={"essential": True},
            sub={"essential": True}, ver={"essential": True},
        ).validate(claims)
    except (JoseError, ValueError, TypeError, KeyError) as exc:
        raise InvalidIdentity("ID token signature or claims invalid") from exc
    if (claims.get("iss") != issuer or claims.get("aud") != str(client_id)
        or claims.get("tid") != str(tenant_id) or claims.get("ver") != "2.0"):
        raise InvalidIdentity("ID token issuer, audience or tenant mismatch")
    nonce = claims.get("nonce")
    if (not refreshed or "nonce" in claims) and (
        not isinstance(nonce, str) or not secrets.compare_digest(nonce, expected_nonce)
    ):
        raise InvalidIdentity("ID token nonce mismatch")
    if not isinstance(claims.get("sub"), str) or not 1 <= len(claims["sub"]) <= 256:
        raise InvalidIdentity("ID token subject missing")
    if not all(type(claims.get(name)) is int for name in ("exp", "iat", "nbf")):
        raise InvalidIdentity("ID token timestamps invalid")
    now = int(datetime.now(UTC).timestamp())
    if (cast(int, claims["exp"]) > now + 86_400 or cast(int, claims["iat"]) > now + 60
        or cast(int, claims["exp"]) <= now or cast(int, claims["iat"]) <= 0):
        raise InvalidIdentity("ID token lifetime invalid")
    try:
        principal_id = UUID(cast(str, claims["oid"]))
    except (ValueError, TypeError, AttributeError) as exc:
        raise InvalidIdentity("ID token object ID invalid") from exc
    auth_time = claims.get("auth_time")
    if auth_time is not None and (type(auth_time) is not int or not 0 < auth_time <= now + 60):
        raise InvalidIdentity("ID token authentication time invalid")
    preferred_username = claims.get("preferred_username")
    # The signed claim is a display label. Grants continue to use tenant/object IDs.
    username = None
    if (isinstance(preferred_username, str) and len(preferred_username) <= 256
        and preferred_username.isprintable()):
        username = preferred_username.strip() or None
    # These verified optional profile fields are display-only and never change identity or grants.
    label = _account_label(claims.get("given_name"), claims.get("family_name"))
    first = _name_claim(claims.get("given_name"))
    family = _name_claim(claims.get("family_name"))
    full_name = f"{first} {family}" if first and family else _name_claim(claims.get("name"))
    raw_roles = claims.get("roles")
    app_roles = tuple(raw_roles) if isinstance(raw_roles, list) and len(raw_roles) <= 128 and all(
        isinstance(role, str) and len(role) <= 128 for role in raw_roles
    ) else ()
    return EntraIdentity(
        app_roles=app_roles, tenant_id=tenant_id, principal_id=principal_id,
        username=username, account_label=label,
        full_name=full_name if full_name and len(full_name) <= 256 else None,
        subject=claims["sub"], issued_at=claims["iat"], expires_at=claims["exp"], auth_time=auth_time,
    )
