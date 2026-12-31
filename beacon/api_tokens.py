"""Deliberately narrow bearer API. Cookie sessions never use this path."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import timedelta
from uuid import UUID, uuid4

from fastapi import HTTPException, Request
from sqlalchemy import Connection, Engine, func, select, text

from beacon.db import ManagedLocalAccount as Account
from beacon.feature_permissions import account_features
from beacon.local_auth import LocalAuthSettings
from beacon.token_restore import marker_state

SCOPE_LABELS = {
    "customers_read": "Customers and sites: Read",
    "devices_read": "Devices: Read",
    "devices_write": "Devices: Write",
    "advisories_read": "Advisories and findings: Read",
    "models_read": "Models: Read",
    "firmware_read": "Firmware catalog: Read",
}

# Exact route templates, not prefixes, and explicit methods. No fallback to GUI permissions.
ROUTES = {
    ("GET", "/api/msp/workspaces"): "customers_read",
    ("GET", "/api/sites"): "customers_read",
    ("GET", "/api/assets"): "devices_read",
    ("GET", "/api/assets/{asset_id}"): "devices_read",
    ("POST", "/api/assets"): "devices_write",
    ("PATCH", "/api/assets/{asset_id}/identity"): "devices_write",
    ("PATCH", "/api/assets/{asset_id}/version"): "devices_write",
    ("GET", "/api/advisories"): "advisories_read",
    ("GET", "/api/findings"): "advisories_read",
    ("GET", "/api/findings/{asset_id}/{vendor}/{advisory_id}/workflow"): "advisories_read",
    ("GET", "/api/device-models"): "models_read",
    ("GET", "/api/fortios-releases"): "firmware_read",
    ("GET", "/api/product-releases"): "firmware_read",
}
TOKEN = re.compile(r"bcn_([0-9a-f]{32})\.([A-Za-z0-9_-]{43})", re.ASCII)
TOKEN_FIELDS = "id,name,scopes,created_at,expires_at,last_used_at,revoked_at"


def failure(code: str, status: int = 403) -> HTTPException:
    headers = {"WWW-Authenticate": "Bearer"} if status == 401 else (
        {"Retry-After": "60"} if status == 429 else None
    )
    return HTTPException(status, detail={"code": code}, headers=headers)


def require_recovery_complete() -> None:
    try:
        blocked = marker_state() is not None
    except (OSError, ValueError):
        blocked = True
    if blocked:
        raise failure("API_TOKEN_RECOVERY_PENDING", 503)


def eligible(connection: Connection, principal: UUID, *, lock: bool = False) -> tuple[bool, frozenset[str]]:
    query = select(Account.api_access).where(
        Account.principal_id == principal, Account.blocked_at.is_(None),
        Account.removed_at.is_(None), Account.temporary_until.is_(None),
    )
    if lock:
        query = query.with_for_update(read=True)
    enabled = connection.scalar(query)
    if enabled is not True:
        return False, frozenset()
    access = account_features(connection, principal)
    if access is None:
        return False, frozenset()
    scopes = {
        scope for scope in SCOPE_LABELS
        if scope in access.permissions
        or (scope.endswith("_read") and access.legacy_read)
        or (scope == "devices_write" and access.unrestricted_write)
    }
    # Legacy edit_devices does not permit create and thus cannot grant devices_write.
    return True, frozenset(scopes)


def metadata(connection: Connection, principal: UUID) -> dict[str, object]:
    enabled, scopes = eligible(connection, principal)
    try:
        require_recovery_complete()
    except HTTPException:
        enabled, scopes = False, frozenset()
    now = connection.scalar(select(func.clock_timestamp()))
    rows = connection.execute(text(f"""
        SELECT {TOKEN_FIELDS} FROM public.api_tokens
        WHERE principal_id=:principal ORDER BY created_at DESC,id LIMIT 100
    """), {"principal": principal}).mappings()
    items = [
        {**dict(row), "effective_scopes": [s for s in row["scopes"] if s in scopes]
         if row["revoked_at"] is None and row["expires_at"] > now else []}
        for row in rows
    ]
    return {"enabled": enabled, "scopes": [
        {"id": sid, "label": label} for sid, label in SCOPE_LABELS.items() if sid in scopes
    ], "items": items}


def create(connection: Connection, principal: UUID, name: str, scopes: list[str],
           days: int) -> tuple[str, dict[str, object]]:
    require_recovery_complete()
    enabled, allowed = eligible(connection, principal, lock=True)
    if not enabled or not set(scopes) <= allowed:
        raise failure("API_SCOPE_DENIED")
    if (not scopes or len(scopes) != len(set(scopes)) or not name.strip()
            or name != name.strip() or any(ord(c) < 32 or ord(c) == 127 for c in name)
            or not 1 <= days <= 365):
        raise failure("INVALID_API_TOKEN", 422)
    # Serialize issuance for this account (exclusive lock is taken by route before eligible).
    if connection.scalar(text("SELECT count(*) FROM public.api_tokens WHERE principal_id=:p"),
                         {"p": principal}) >= 100:
        raise failure("API_TOKEN_LIMIT", 409)
    identifier = uuid4()
    token = f"bcn_{identifier.hex}.{secrets.token_urlsafe(32)}"
    now = connection.execute(select(func.clock_timestamp())).scalar_one()
    row = connection.execute(text(f"""
        INSERT INTO public.api_tokens (id,principal_id,name,digest,scopes,created_at,expires_at)
        VALUES (:id,:p,:name,:digest,:scopes,:now,:expires) RETURNING {TOKEN_FIELDS}
    """), {"id": identifier, "p": principal, "name": name, "digest": digest(token),
           "scopes": sorted(scopes), "now": now, "expires": now + timedelta(days=days)}).mappings().one()
    return token, {**dict(row), "effective_scopes": sorted(scopes)}


def digest(token: str) -> str:
    # 256 random bits independent from the public token identifier. Non-reversible.
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def revoke(connection: Connection, principal: UUID, identifier: UUID) -> bool:
    row = connection.execute(text("""
        UPDATE public.api_tokens SET revoked_at=clock_timestamp()
        WHERE principal_id=:p AND id=:id AND revoked_at IS NULL RETURNING id
    """), {"p": principal, "id": identifier}).scalar_one_or_none()
    return row is not None


@dataclass(frozen=True)
class TokenAccess:
    principal: UUID
    identifier: UUID
    scope: str


def token_values(request: Request) -> tuple[UUID, str] | None:
    values = request.headers.getlist("authorization")
    if len(values) != 1 or request.headers.get("cookie"):
        return None
    scheme, _, value = values[0].partition(" ")
    match = TOKEN.fullmatch(value) if scheme.lower() == "bearer" else None
    if not match:
        return None
    return UUID(hex=match[1]), digest(value)


def rate_admit(connection: Connection) -> bool:
    # Bounded singleton row shared by workers; no arbitrary attacker-chosen keys in storage.
    minute = connection.scalar(select(func.date_trunc("minute", func.clock_timestamp())))
    return bool(connection.scalar(text("""
        UPDATE public.api_token_intake SET
            rate_count=CASE WHEN rate_minute=:minute THEN rate_count+1 ELSE 1 END,
            rate_minute=:minute
        WHERE singleton AND (rate_minute<>:minute OR rate_count<1200)
        RETURNING singleton
    """), {"minute": minute}))


def authenticate(engine: Engine, auth: LocalAuthSettings, request: Request,
                 permission: str) -> TokenAccess:
    require_recovery_complete()
    # Parse + rate count committed even for rejected attempts. Do not retain request material.
    with engine.begin() as conn:
        admitted = rate_admit(conn)
    if not admitted:
        raise failure("API_RATE_LIMIT", 429)
    parsed = token_values(request)
    if parsed is None:
        raise failure("INVALID_API_TOKEN", 401)
    identifier, supplied = parsed
    with engine.begin() as conn:
        owner = conn.scalar(text("SELECT principal_id FROM public.api_tokens WHERE id=:id"),
                            {"id": identifier})
        if owner is None or auth.username_for(owner) is not None:
            raise failure("INVALID_API_TOKEN", 401)
        enabled, allowed = eligible(conn, owner, lock=True)
        row = conn.execute(text("""
            SELECT digest,scopes,revoked_at,expires_at,rate_count,rate_minute
            FROM public.api_tokens WHERE id=:id AND principal_id=:p FOR UPDATE
        """), {"id": identifier, "p": owner}).mappings().one_or_none()
        now = conn.execute(select(func.clock_timestamp())).scalar_one()
        if (row is None or not enabled or not hmac.compare_digest(row["digest"], supplied)
                or row["revoked_at"] is not None or row["expires_at"] <= now):
            raise failure("INVALID_API_TOKEN", 401)
        if permission not in row["scopes"] or permission not in allowed:
            raise failure("API_SCOPE_DENIED")
        minute = now.replace(second=0, microsecond=0)
        count = row["rate_count"] if row["rate_minute"] == minute else 0
        if count >= 120:
            raise failure("API_RATE_LIMIT", 429)
        conn.execute(text("""
            UPDATE public.api_tokens SET rate_count=:count,rate_minute=:minute,last_used_at=:now
            WHERE id=:id
        """), {"id": identifier, "count": count+1, "minute": minute, "now": now})
    return TokenAccess(owner, identifier, permission)


def revalidate(connection: Connection, access: TokenAccess) -> None:
    """Hold the account and credential grant stable throughout the data transaction."""
    require_recovery_complete()
    # Share the account administration lock so role changes cannot interleave.
    connection.execute(select(func.pg_advisory_xact_lock_shared(13486, 42)))
    enabled, allowed = eligible(connection, access.principal, lock=True)
    row = connection.execute(text("""
        SELECT scopes FROM public.api_tokens
        WHERE id=:id AND principal_id=:p AND revoked_at IS NULL
          AND expires_at>clock_timestamp() FOR SHARE
    """), {"id": access.identifier, "p": access.principal}).scalar_one_or_none()
    if not enabled or row is None or access.scope not in allowed or access.scope not in row:
        raise PermissionError("API token grant changed")
