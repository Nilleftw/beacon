"""Local-account recovery HTTP ingress for a verified private delivery stack."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
from typing import Literal
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import Connection, Engine, select, text
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from fortiwatch.account_invitations import invitation_principal, redeem_invitation
from fortiwatch.bootstrap_credential import BootMode
from fortiwatch.bootstrap_recovery import (
    _context,
    bootstrap_recovery_eligible,
    enqueue_bootstrap_enrollment,
    redeem_bootstrap_recovery,
    verify_bootstrap_recovery_email,
)
from fortiwatch.db import ManagedLocalAccount
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.local_auth import LocalAuthSettings
from fortiwatch.local_enrollment_mail import confirm_queued_enrollment, enqueue_managed_enrollment
from fortiwatch.local_recovery import (
    LOCAL,
    LocalRecoveryAddress,
    RecoveryPasswordReuse,
    _digest,
    _token_digest,
    _validate_origin,
    redeem_reset,
)
from fortiwatch.login_protection import lock_attempts
from fortiwatch.password_policy import PasswordPolicyError, origin_context
from fortiwatch.sessions import COOKIE_NAME, session_scope, verify_csrf
from fortiwatch.sessions import _digest as session_digest
from fortiwatch.smtp_delivery import SMTPConfigurationError
from fortiwatch.smtp_settings import load_gui_smtp_settings

Purpose = Literal["request", "redeem", "enroll", "confirm"]
HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
CAP = {"request": (3, 15, 160), "redeem": (6, 24, 120), "enroll": (4, 20, 120), "confirm": (6, 24, 120)}
COUNTER = text("""
    INSERT INTO public.local_recovery_rate_windows AS r (purpose, dimension, slot, window_id, attempts)
    VALUES (:purpose, :dimension, :slot, :window_id, 1)
    ON CONFLICT (purpose, dimension, slot) DO UPDATE SET
        attempts = CASE WHEN r.window_id < EXCLUDED.window_id THEN 1 ELSE r.attempts + 1 END,
        window_id = EXCLUDED.window_id
    WHERE r.window_id < EXCLUDED.window_id
       OR (r.window_id = EXCLUDED.window_id AND r.attempts < :cap)
    RETURNING r.attempts
""")


def _slot(key: str, kind: str, value: str, width: int) -> int:
    digest = hmac.new(key.encode(), f"local-recovery:{kind}:{value}".encode(), hashlib.sha256).digest()
    return int.from_bytes(digest[:8], "big") % width


def _peer_bucket(peer: str | None) -> str:
    """Use only the actual ASGI socket peer; Compose runs Uvicorn with proxy headers disabled."""
    try:
        address = ipaddress.ip_address(peer or "")
    except ValueError:
        return "unknown"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    prefix = 64 if address.version == 6 else 32
    return str(ipaddress.ip_network((address, prefix), strict=False))


def _limit(
    conn: Connection,
    key: str,
    purpose: Purpose,
    peer: str | None,
    account: str,
    *,
    account_only: bool = False,
) -> bool:
    window = conn.scalar(text("SELECT floor(extract(epoch FROM clock_timestamp()) / 600)::bigint"))
    account_cap, net_cap, global_cap = CAP[purpose]
    bucket = _peer_bucket(peer)
    dimensions: tuple[tuple[str, int, int], ...] = (
        ("account", _slot(key, "account", account, 2048), account_cap),
        ("network", _slot(key, "network", bucket, 1024), net_cap),
        ("global", 0, global_cap),
    )
    if account_only:
        dimensions = dimensions[:1]
    elif purpose in ("redeem", "confirm"):
        dimensions = dimensions[1:]
    return all(
        conn.scalar(
            COUNTER,
            {
                "purpose": purpose,
                "dimension": dimension,
                "slot": slot,
                "window_id": window,
                "cap": cap,
            },
        )
        is not None
        for dimension, slot, cap in dimensions
    )


def _submit_reset_intake(
    conn: Connection, auth: LocalAuthSettings, username: str, peer: str | None,
    *, managed: bool, protected_mode: BootMode | None = None,
) -> None:
    """Shared bounded neutral admission. No account lookup or SMTP happens here."""
    username = username.lower()
    normalized = username if re.fullmatch(r"[a-z0-9_.-]{3,80}", username) else ""
    if not _limit(conn, auth.session_key, "request", peer, normalized):
        return
    params = {"id": uuid4(), "digest": _digest(normalized)}
    if managed:
        conn.execute(
            text("INSERT INTO public.local_reset_intake (id, username_digest, expires_at) "
                 "VALUES (:id, :digest, clock_timestamp()+interval '2 minutes')"),
            params,
        )
    if protected_mode is not None and auth.bootstrap_database_credential:
        conn.execute(
            text("SELECT public.submit_bootstrap_reset_intake("
                 ":id,:digest,:principal,:workspace,:username,:mode,:marker)"),
            {**params, **_context(auth, protected_mode)},
        )


def _ready(engine: Engine, origin: str) -> bool:
    try:
        with engine.connect() as conn:
            return (
                conn.scalar(text("SELECT public.local_recovery_worker_ready(:origin)"), {"origin": origin})
                is True
            )
    except SQLAlchemyError:
        return False


def managed_recovery_ready(engine: Engine, origin: str | None) -> bool:
    if origin is None:
        return False
    if os.environ.get("FW_LOCAL_RECOVERY_ENABLED") == "auto":
        try:
            if load_gui_smtp_settings(os.environ) is None:
                return False
        except SMTPConfigurationError:
            return False
    return _ready(engine, origin)


async def _payload(
    request: Request, origin: str, fields: dict[str, tuple[int, int]]
) -> dict[str, str] | None:
    if (
        request.headers.get("Origin") != origin
        or request.query_params
        or request.headers.get("Sec-Fetch-Site") not in (None, "same-origin")
        or request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"
    ):
        return None
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 4096:
            return None
        raw.extend(chunk)
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(data, dict) or set(data) != fields.keys():
        return None
    if any(
        not isinstance(data[name], str) or not low <= len(data[name]) <= high
        for name, (low, high) in fields.items()
    ):
        return None
    return {name: data[name] for name in fields}


def register_recovery_http(
    app: FastAPI, engine: Engine, auth: LocalAuthSettings, configured_origin: str,
    *, mode: BootMode = "local",
) -> None:
    try:
        origin = _validate_origin(configured_origin)
        if origin not in {_validate_origin(value) for value in auth.allowed_origins}:
            return
    except ValueError:
        return

    def capabilities() -> tuple[bool, bool]:
        # Auto recovery uses the same Operator-managed relay as Settings → SMTP.
        # Disabled or unusable relay configuration must suppress recovery immediately,
        # even while a previous worker readiness signal is still fresh.
        if os.environ.get("FW_LOCAL_RECOVERY_ENABLED") == "auto":
            try:
                if load_gui_smtp_settings(os.environ) is None:
                    return False, False
            except SMTPConfigurationError:
                return False, False
        managed = mode == "local" and _ready(engine, origin)
        if not auth.bootstrap_database_credential:
            return managed, False
        try:
            with engine.begin() as conn:
                protected = (
                    conn.scalar(text("SELECT public.bootstrap_recovery_worker_ready(:origin)"),
                                {"origin": origin}) is True
                    and bootstrap_recovery_eligible(conn, auth, mode)
                )
        except (SQLAlchemyError, PermissionError):
            protected = False
        return managed, protected

    def current_scope(request: Request) -> tuple[UUID, UUID, str] | None:
        cookie = request.cookies.get(COOKIE_NAME, "")
        scope = session_scope(engine, auth.session_key, cookie)
        if (
            scope is None
            or scope[0].tenant_id != LOCAL
        ):
            return None
        try:
            verify_csrf(
                engine,
                auth.session_key,
                cookie,
                request.headers.get("X-CSRF-Token", ""),
                request.headers.get("Origin"),
                origin,
            )
        except PermissionError:
            return None
        return scope[0].principal_id, scope[1], session_digest(auth.session_key, cookie)

    def signed_out(request: Request) -> bool:
        return session_scope(engine, auth.session_key, request.cookies.get(COOKIE_NAME, "")) is None

    def limit(purpose: Purpose, request: Request, account: str) -> bool:
        with engine.begin() as conn:
            return _limit(
                conn, auth.session_key, purpose, request.client.host if request.client else None, account
            )

    def can_recover(principal: UUID, workspace: UUID, managed: bool, protected: bool) -> bool:
        if auth.username_for(principal) is None:
            return managed
        return protected and principal == auth.principal_id and workspace == auth.customer_tenant_id

    @app.get("/auth/local/recovery")
    def availability(request: Request) -> Response:
        managed, protected = capabilities()
        payload: dict[str, object] = {"available": managed or protected}
        if payload["available"]:
            try:
                scope = session_scope(engine, auth.session_key, request.cookies.get(COOKIE_NAME, ""))
                if scope is not None and scope[0].tenant_id == LOCAL:
                    principal, workspace = scope[0].principal_id, scope[1]
                    if can_recover(principal, workspace, managed, protected):
                        with engine.begin() as conn:
                            authorize(conn, TrustedPrincipal(principal), workspace)
                            if auth.username_for(principal) is None:
                                details = conn.execute(select(
                                    ManagedLocalAccount.recovery_email_hint,
                                    LocalRecoveryAddress.verified_email,
                                ).outerjoin(LocalRecoveryAddress,
                                    ManagedLocalAccount.principal_id == LocalRecoveryAddress.principal_id)
                                    .where(ManagedLocalAccount.principal_id == principal)).one_or_none()
                                if details and (details.verified_email or details.recovery_email_hint):
                                    payload["email"] = details.verified_email or details.recovery_email_hint
                                    payload["email_verified"] = details.verified_email is not None
                        payload["can_enroll"] = True
            except (SQLAlchemyError, PermissionError):
                pass  # The write path still validates the live session, origin and CSRF.
        return JSONResponse(payload, headers=HEADERS)

    @app.post("/auth/local/recovery/request")
    async def request_reset(request: Request) -> Response:
        managed, protected = await run_in_threadpool(capabilities)
        if not (managed or protected):
            return Response(status_code=404, headers=HEADERS)
        body = await _payload(request, origin, {"username": (3, 80)})
        if body is None or not await run_in_threadpool(signed_out, request):
            return Response(status_code=403, headers=HEADERS)

        def submit() -> None:
            with engine.begin() as conn:
                _submit_reset_intake(
                    conn, auth, body["username"], request.client.host if request.client else None,
                    managed=managed, protected_mode=mode if protected else None,
                )

        await run_in_threadpool(submit)
        return JSONResponse({"accepted": True}, status_code=202, headers=HEADERS)

    @app.post("/auth/local/recovery/redeem")
    async def redeem(request: Request) -> Response:
        managed, protected = await run_in_threadpool(capabilities)
        if not (managed or protected):
            return Response(status_code=404, headers=HEADERS)
        body = await _payload(request, origin, {"token": (43, 43), "new_password": (16, 1024)})
        if body is None:
            return Response(status_code=403, headers=HEADERS)

        def redeem_transaction() -> bool | str:
            if not limit("redeem", request, ""):
                return False
            digest = _token_digest(body["token"])
            if digest is None:
                return False
            if protected:
                with engine.begin() as conn:
                    lock_attempts(conn, auth.username)
                    matched = conn.scalar(text("SELECT public.probe_bootstrap_recovery_reset("
                                               ":principal,:workspace,:username,:mode,:marker,:digest)"),
                                          {**_context(auth, mode), "digest": digest})
                    if matched is True:
                        if not _limit(conn, auth.session_key, "redeem", None,
                                      str(auth.principal_id), account_only=True):
                            return False
                        try:
                            return redeem_bootstrap_recovery(conn, auth, mode=mode, token=body["token"],
                                                             new_password=body["new_password"],
                                                             explain_reuse=True)
                        except RecoveryPasswordReuse:
                            return "PASSWORD_REUSE"
                        except PasswordPolicyError as exc:
                            return exc.code
            if not managed:
                return False
            with engine.begin() as conn:
                principal = conn.scalar(
                    text(
                        "SELECT principal_id FROM local_recovery_challenges "
                        "WHERE digest=:digest AND purpose='reset'"
                    ),
                    {"digest": digest},
                )
                if principal is None or auth.username_for(principal) is not None:
                    return False
                if not _limit(conn, auth.session_key, "redeem", None, str(principal), account_only=True):
                    return False
            with engine.begin() as conn:
                try:
                    return redeem_reset(
                        conn, token=body["token"], new_password=body["new_password"],
                        tenant=auth.customer_tenant_id, check_tenant_grant=True, explain_reuse=True,
                        password_context=origin_context(*auth.allowed_origins),
                    )
                except RecoveryPasswordReuse:
                    return "PASSWORD_REUSE"
                except PasswordPolicyError as exc:
                    return exc.code

        try:
            success = await run_in_threadpool(redeem_transaction)
        except PermissionError:
            success = False
        if isinstance(success, str):
            return JSONResponse({"error": {"code": success}}, status_code=422, headers=HEADERS)
        return Response(status_code=204 if success else 400, headers=HEADERS)

    @app.post("/auth/local/recovery/invite")
    async def accept_invitation(request: Request) -> Response:
        if mode != "local":
            return Response(status_code=404, headers=HEADERS)
        body = await _payload(request, origin, {"token": (43, 43), "new_password": (16, 1024)})
        if body is None:
            return Response(status_code=403, headers=HEADERS)

        def transaction() -> bool | str:
            if not limit("redeem", request, ""):
                return False
            with engine.begin() as conn:
                principal = invitation_principal(conn, body["token"])
                if principal is None or not _limit(conn, auth.session_key, "redeem", None,
                                                   str(principal), account_only=True):
                    return False
            with engine.begin() as conn:
                try:
                    return redeem_invitation(conn, auth, body["token"], body["new_password"])
                except PasswordPolicyError as exc:
                    return exc.code

        try:
            success = await run_in_threadpool(transaction)
        except PermissionError:
            success = False
        if isinstance(success, str):
            return JSONResponse({"error": {"code": success}}, status_code=422, headers=HEADERS)
        return Response(status_code=204 if success else 400, headers=HEADERS)

    @app.post("/auth/local/recovery/enroll")
    async def enroll(request: Request) -> Response:
        managed, protected = await run_in_threadpool(capabilities)
        if not (managed or protected):
            return Response(status_code=404, headers=HEADERS)
        body = await _payload(request, origin, {"current_password": (16, 1024), "email": (3, 254)})
        scope = await run_in_threadpool(current_scope, request) if body is not None else None
        if body is None or scope is None:
            return Response(status_code=403, headers=HEADERS)
        principal, tenant, sid = scope
        primary = auth.username_for(principal) is not None
        if not can_recover(principal, tenant, managed, protected):
            return Response(status_code=403, headers=HEADERS)

        def submit() -> bool:
            if not limit("enroll", request, str(principal)):
                return False
            with engine.begin() as conn:
                authorize(conn, TrustedPrincipal(principal), tenant)
                if primary:
                    enqueue_bootstrap_enrollment(
                        conn, auth, mode=mode, verified_session_hash=sid,
                        current_password=body["current_password"], proposed_email=body["email"],
                        request_id=uuid4(),
                    )
                else:
                    enqueue_managed_enrollment(
                        conn, principal=principal, session_hash=sid,
                        current_password=body["current_password"], proposed_email=body["email"],
                        request_id=uuid4(),
                    )
                return True

        try:
            success = await run_in_threadpool(submit)
        except PermissionError:
            success = False
        if not success:
            return Response(status_code=400, headers=HEADERS)
        return JSONResponse({"accepted": True}, status_code=202, headers=HEADERS)

    @app.post("/auth/local/recovery/confirm")
    async def confirm(request: Request) -> Response:
        managed, protected = await run_in_threadpool(capabilities)
        if not (managed or protected):
            return Response(status_code=404, headers=HEADERS)
        body = await _payload(request, origin, {"token": (43, 43)})
        if body is None:
            return Response(status_code=403, headers=HEADERS)

        def submit() -> bool:
            if not limit("confirm", request, ""):
                return False
            digest = _token_digest(body["token"])
            if digest is None:
                return False
            with engine.begin() as conn:
                if protected and verify_bootstrap_recovery_email(conn, auth, mode=mode, token=body["token"]):
                    return True
                if not managed:
                    return False
                return confirm_queued_enrollment(
                    conn, token=body["token"], tenant=auth.customer_tenant_id,
                )

        try:
            success = await run_in_threadpool(submit)
        except PermissionError:
            success = False
        return Response(status_code=204 if success else 400, headers=HEADERS)
