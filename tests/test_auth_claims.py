"""Synthetic signed tokens test the fail-closed ID-token claim boundary."""

import base64
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from joserfc import jwt
from joserfc.jwk import OctKey, RSAKey

from fortiwatch.auth_claims import InvalidIdentity, beacon_app_role, verify_id_token


def _b64(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.fixture
def signed_identity():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key().public_numbers()
    jwks = {"keys": [{"kty": "RSA", "kid": "synthetic-key", "n": _b64(public.n),
                      "e": _b64(public.e), "use": "sig"}]}
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    tenant, client, principal = uuid4(), uuid4(), uuid4()
    nonce = "synthetic-nonce-value-123456"
    now = int(datetime.now(UTC).timestamp())
    claims = {
        "iss": f"https://login.microsoftonline.com/{tenant}/v2.0",
        "aud": str(client), "tid": str(tenant), "oid": str(principal),
        "sub": "synthetic-subject", "ver": "2.0", "nonce": nonce,
        "iat": now, "nbf": now, "exp": now + 3600,
    }
    def encode(payload=None, algorithm="RS256"):
        return jwt.encode({"alg": algorithm, "kid": "synthetic-key"},
                          payload or claims, RSAKey.import_key(private), algorithms=[algorithm])

    return tenant, client, principal, nonce, claims, jwks, encode


def test_valid_synthetic_id_token_yields_only_tenant_and_object_id(signed_identity):
    tenant, client, principal, nonce, _claims, jwks, encode = signed_identity
    identity = verify_id_token(encode(), jwks, tenant, client, nonce)
    assert identity.tenant_id == tenant and identity.principal_id == principal
    assert identity.username is None


@pytest.mark.parametrize(("claim", "expected"), [
    ("operator@example.test", "operator@example.test"), (" ", None),
    ("admin\nforged", None), ("a\u202euser", None), ("a" * 257, None), (12, None),
])
def test_verified_preferred_username_is_optional_display_data(signed_identity, claim, expected):
    tenant, client, principal, nonce, claims, jwks, encode = signed_identity
    identity = verify_id_token(encode({**claims, "preferred_username": claim}), jwks, tenant, client, nonce)
    assert (identity.tenant_id, identity.principal_id, identity.username) == (tenant, principal, expected)


@pytest.mark.parametrize("changed", ["iss", "aud", "tid", "oid", "nonce", "exp", "ver", "sub"])
def test_rejects_changed_identity_or_lifetime_claim(signed_identity, changed):
    tenant, client, _principal, nonce, claims, jwks, encode = signed_identity
    bad = dict(claims)
    bad[changed] = 0 if changed == "exp" else "" if changed == "sub" else "wrong"
    with pytest.raises(InvalidIdentity):
        verify_id_token(encode(bad), jwks, tenant, client, nonce)


def test_rejects_wrong_signing_key_and_symmetric_algorithm(signed_identity):
    tenant, client, _principal, nonce, claims, jwks, encode = signed_identity
    with pytest.raises(InvalidIdentity):
        verify_id_token(encode(), {"keys": [{**jwks["keys"][0], "kid": "other"}]},
                        tenant, client, nonce)
    symmetric = jwt.encode({"alg": "HS256"}, claims,
                           OctKey.import_key(b"synthetic-secret"), algorithms=["HS256"])
    with pytest.raises(InvalidIdentity):
        verify_id_token(symmetric, jwks, tenant, client, nonce)


@pytest.mark.parametrize(("given", "family", "label"), [
    ("jörgen Ernst", "  de la Cruz‑Sjöberg  ", "J. de la Cruz‑Sjöberg"),
    ("Émilie", "O’Connor", "É. O’Connor"),
    ("山田", "小林", "山. 小林"),
    ("n̈ame", "Svensson", "N̈. Svensson"),
    (None, "Svensson", None),
    ("First", "", None),
    ("First", "surname@example.test", None),
    ("Eve\u202e", "Svensson", None),
    ("a" * 129, "Svensson", None),
    ("First", ["Svensson"], None),
    ("First", "<script>", None),
])
def test_optional_account_label_uses_only_valid_verified_name_claims(signed_identity, given, family, label):
    tenant, client, principal, nonce, claims, jwks, encode = signed_identity
    verified = verify_id_token(
        encode({**claims, "given_name": given, "family_name": family,
                "preferred_username": "different@example.test", "name": "Unrelated Display Name"}),
        jwks, tenant, client, nonce,
    )
    assert verified.account_label == label
    assert (verified.tenant_id, verified.principal_id, verified.username) == (
        tenant, principal, "different@example.test",
    )


def test_full_assignment_label_does_not_change_short_header_label(signed_identity):
    tenant, client, _, nonce, claims, jwks, encode = signed_identity
    verified = verify_id_token(
        encode({**claims, "given_name": "jörgen Ernst", "family_name": "de la Cruz‑Sjöberg"}),
        jwks, tenant, client, nonce,
    )
    assert verified.account_label == "J. de la Cruz‑Sjöberg"
    assert verified.full_name == "jörgen Ernst de la Cruz‑Sjöberg"


@pytest.mark.parametrize(("roles", "expected"), [
    (["Beacon.Viewer"], "viewer"), (["Beacon.Technician"], "analyst"),
    (["Beacon.Viewer", "Beacon.Operator"], "admin"),
    (["Operator"], None), (["beacon.operator"], None),
    ("Beacon.Operator", None), (["Beacon.Operator", 1], None), ([], None),
])
def test_verified_app_roles_are_exact_and_fail_closed(signed_identity, roles, expected):
    tenant, client, _, nonce, claims, jwks, encode = signed_identity
    verified = verify_id_token(encode({**claims, "roles": roles}), jwks, tenant, client, nonce)
    assert beacon_app_role(verified) == expected
    assert verified.authorized_role is None  # Only the managed login creates an authorized session.
