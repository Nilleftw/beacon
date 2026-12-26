"""Recipient-only assignment inbox and optional authenticated work reminders."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, StrictBool
from sqlalchemy import Connection, Engine, select, text

from fortiwatch.auth_config import OidcSettings
from fortiwatch.db import Asset, FindingAssignmentEvent
from fortiwatch.finding_assignments import AssignmentAuth, _events, _finding
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.local_recovery import _validate_origin
from fortiwatch.mail_templates import render_email
from fortiwatch.smtp_delivery import SMTPDeliveryError, SMTPSettings, send_text

PATH = "/api/account/assignment-notifications"
ZERO = UUID(int=0)


class ReadNotice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID | None


class EmailPreference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool


def identity(
    auth: AssignmentAuth, principal: TrustedPrincipal, directory: Callable[..., dict[str, UUID | None]]
) -> dict[str, UUID]:
    if principal.entra_session_hash:
        config = directory()
        tenant, registration = config["directory"], config["registration"]
        if not tenant or not registration:
            raise PermissionError("Microsoft registration not available")
    elif isinstance(auth, OidcSettings) and not (
        auth.emergency and auth.emergency.username_for(principal.id)
    ):
        tenant = registration = auth.tenant_id
    else:
        tenant = registration = ZERO
    return {"person": principal.id, "directory": tenant, "registration": registration}


def inbox(
    conn: Connection,
    principal: TrustedPrincipal,
    recipient: dict[str, UUID],
    fixed_workspace: UUID | None = None,
    *, unread_only: bool = False, limit: int = 50, offset: int = 0,
    history: bool = False,
) -> dict[str, Any]:
    rows = (
        conn.execute(
            text("SELECT * FROM public.assignment_notice_history("
                 ":person,:directory,:registration,:unread,:limit,:offset)"),
            {**recipient, "unread": unread_only, "limit": limit, "offset": offset}
        )
        .mappings()
        .all()
    )
    items = []
    for row in rows:
        item = {"id": row["id"], "created_at": row["created_at"], "read": row["read_at"] is not None}
        available = False
        key = (row["asset_id"], row["vendor"], row["advisory"])
        if (history or not row["superseded"]) and (
            fixed_workspace is None or fixed_workspace == row["tenant_id"]
        ):
            try:
                scope = authorize(conn, principal, row["tenant_id"])
                can_read = not principal.restricted_features or "advisories_read" in (
                    principal.feature_permissions or ()
                )
                can_work = scope.role in {"admin", "analyst"} or "advisories_write" in (
                    principal.feature_permissions or ()
                )
                if can_read and can_work and _finding(conn, row["tenant_id"], key, write=False):
                    latest = _events(conn, row["tenant_id"], key)[0]
                    current = latest["assignee_id"] == principal.id and latest["revision"] == row["revision"]
                    if current or history:
                        hostname = conn.scalar(
                            select(Asset.hostname).where(
                                Asset.tenant_id == row["tenant_id"], Asset.id == row["asset_id"]
                            )
                        )
                        actor = conn.scalar(select(FindingAssignmentEvent.actor_label).where(
                            FindingAssignmentEvent.tenant_id == row["tenant_id"],
                            FindingAssignmentEvent.id == row["id"],
                            FindingAssignmentEvent.asset_id == row["asset_id"],
                            FindingAssignmentEvent.vendor == row["vendor"],
                            FindingAssignmentEvent.vendor_advisory_id == row["advisory"],
                            FindingAssignmentEvent.revision == row["revision"],
                        ))
                        item.update(
                            actor=actor, superseded=not current,
                            vendor=row["vendor"],
                            advisory=row["advisory"],
                            asset_id=row["asset_id"],
                            hostname=hostname,
                        )
                        available = True
            except (PermissionError, LookupError, IndexError):
                pass
        item["available"] = available
        items.append(item)
    counts = conn.scalar(
        text("SELECT public.assignment_notice_counts(:person,:directory,:registration)"), recipient
    )
    return {
        "items": items,
        "unread": counts["unread"],
        "total": counts["unread"] if unread_only else counts["total"],
        "preference": conn.scalar(
            text("SELECT public.assignment_notice_preference(:person,:directory,:registration)"), recipient
        ),
    }


def install_routes(
    app: FastAPI,
    engine: Engine,
    request_scope: Callable[..., Any],
    auth: AssignmentAuth,
    directory: Callable[..., dict[str, UUID | None]],
) -> None:
    def current(
        request: Request, write: bool = False,
    ) -> tuple[TrustedPrincipal, dict[str, UUID], UUID | None]:
        principal, tenant = request_scope(request, write=write)
        fixed = tenant if isinstance(auth, OidcSettings) and auth.viewer_id == principal.id else None
        return principal, identity(auth, principal, directory), fixed

    @app.get(PATH)
    def get_notices(
        request: Request, unread_only: bool = False, history: bool = False,
        limit: int = Query(default=50, ge=1, le=100), offset: int = Query(default=0, ge=0, le=2_147_483_647),
    ) -> dict[str, Any]:
        principal, recipient, fixed = current(request)
        with engine.begin() as conn:
            return inbox(conn, principal, recipient, fixed, unread_only=unread_only, history=history,
                         limit=limit, offset=offset)

    @app.post(PATH + "/read")
    def read_notices(
        request: Request, body: ReadNotice, unread_only: bool = False, history: bool = False,
        limit: int = Query(default=50, ge=1, le=100), offset: int = Query(default=0, ge=0, le=2_147_483_647),
    ) -> dict[str, Any]:
        principal, recipient, fixed = current(request, True)
        with engine.begin() as conn:
            conn.execute(
                text("SELECT public.read_assignment_notices(:person,:directory,:registration,:id)"),
                {**recipient, "id": body.id},
            )
            return inbox(conn, principal, recipient, fixed, unread_only=unread_only, history=history,
                         limit=limit, offset=offset)

    @app.put(PATH + "/preference")
    def preference(request: Request, body: EmailPreference) -> dict[str, Any]:
        principal, recipient, fixed = current(request, True)
        with engine.begin() as conn:
            if not conn.scalar(
                text(
                    "SELECT public.set_assignment_notice_preference("
                    ":person,:directory,:registration,:enabled)"
                ),
                {**recipient, "enabled": body.enabled},
            ):
                raise HTTPException(422, detail={"code": "ASSIGNMENT_EMAIL_UNAVAILABLE"})
            return inbox(conn, principal, recipient, fixed)


def deliver_assignment_notice_one(
    engine: Engine, settings: SMTPSettings | None, origin: str, sender: Callable[..., None] = send_text
) -> str | None:
    if settings is None:
        return None
    try:
        origin = _validate_origin(origin)
    except ValueError:
        return None
    with engine.begin() as conn:
        job = conn.execute(text("SELECT * FROM public.claim_assignment_notice_mail()")).one_or_none()
    if job is None:
        return None
    args = {"batch": job.batch, "destination": job.address}
    with engine.begin() as conn:
        sync = conn.scalar(text("SELECT public.request_assignment_notice_recheck(:batch,:destination)"), args)
    if sync == "WAIT":
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with engine.begin() as conn:
                sync = conn.scalar(
                    text("SELECT public.assignment_notice_recheck_status(:batch)"), {"batch": job.batch}
                )
            if sync != "WAIT":
                break
            time.sleep(0.25)
    with engine.begin() as conn:
        allowed = sync in {"LOCAL", "READY"} and conn.scalar(
            text("SELECT public.dispatch_assignment_notice(:batch,:destination)"), args
        )
    result = "CANCELLED"
    if allowed:
        title = "New assignments"
        paragraphs = ["You have new assignments in Beacon. Sign in to view your current work."]
        url = f"{origin}/#/my-work"
        try:
            sender(
                settings,
                recipients=[job.address],
                subject=f"Beacon: {title}",
                body=(f"{paragraphs[0]}\n\nOpen Beacon: {url}\n\n"
                      f"To change email preferences, sign in at {origin}/#/notifications "
                      "and open Settings → Notifications → My notifications."),
                html_body=render_email(
                    title, paragraphs, action=("Open My work", url),
                    footer_link=("Sign in to Beacon", f"{origin}/#/notifications"),
                    footer_suffix=("and open Settings → Notifications → My notifications "
                                   "to change email preferences."),
                ),
                message_id=job.batch,
            )
            result = "ACCEPTED"
        except SMTPDeliveryError as exc:
            result = "UNCERTAIN" if exc.outcome == "uncertain" else "FAILED"
        except Exception:  # noqa: BLE001 - ambiguous SMTP acceptance must never trigger replay
            result = "UNCERTAIN"
    with engine.begin() as conn:
        conn.execute(
            text("SELECT public.finish_assignment_notice_mail(:batch,:result)"),
            {"batch": job.batch, "result": result},
        )
    return result
