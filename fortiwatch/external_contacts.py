"""Verified, customer-scoped external notification contacts (not Beacon accounts)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from collections import Counter, defaultdict
from collections.abc import Callable
from typing import Any
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request, Response
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import IntegrityError

from fortiwatch.audit import record_audit
from fortiwatch.directory_admin import directory_role
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.local_recovery import _validate_origin
from fortiwatch.mail_templates import external_alert_html, render_email
from fortiwatch.smtp_delivery import (
    SMTPConfigurationError,
    SMTPDeliveryError,
    SMTPSettings,
    send_text,
    valid_mailbox,
)
from fortiwatch.smtp_settings import diagnostic_worker_ready, load_smtp_settings

MAX_CONTACTS = 25
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
PATH = "/api/settings/notification-contacts"


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def configured_origin() -> str:
    return _validate_origin(os.environ.get("FW_LOCAL_RECOVERY_ORIGIN", ""))


def cancel_jobs(conn: Connection, tenant: UUID, contact: UUID) -> None:
    conn.execute(
        text("""
        UPDATE finding_alert_jobs SET status='CANCELLED',completed_at=clock_timestamp()
        WHERE tenant_id=:tenant AND contact_id=:contact AND status='PENDING'
    """),
        {"tenant": tenant, "contact": contact},
    )


def list_contacts(conn: Connection, tenant: UUID) -> dict[str, object]:
    results = []
    for row in conn.execute(
        text("""
        SELECT c.id,c.name,c.role,c.email,c.verified_at IS NOT NULL AS verified,
          c.enabled,c.critical,c.high,c.kev,
          CASE WHEN c.verified_at IS NULL AND (
            (c.verification_status='PENDING' AND
             c.verification_requested_at<clock_timestamp()-interval '10 minutes')
            OR (c.verification_status IN ('ACCEPTED','UNCERTAIN') AND
                c.verification_requested_at<clock_timestamp()-interval '24 hours')
          ) THEN 'EXPIRED' ELSE c.verification_status END AS verification_status,
          (SELECT jsonb_build_object('status',j.status,'created_at',j.created_at,
                                     'completed_at',j.completed_at)
             FROM finding_alert_jobs j WHERE j.tenant_id=c.tenant_id AND j.contact_id=c.id
             ORDER BY j.created_at DESC LIMIT 1) AS last_result
        FROM external_notification_contacts c WHERE c.tenant_id=:tenant ORDER BY c.name,c.id
    """),
        {"tenant": tenant},
    ).mappings():
        item = dict(row)
        local, domain = item.pop("email").rsplit("@", 1)
        item["email_masked"] = local[:1] + "•••@" + domain
        results.append(item)
    return {"items": results}


def fields(body: dict[str, Any], *, create: bool) -> dict[str, Any]:
    required = {"name", "role", "critical", "kev"} | ({"email"} if create else {"enabled"})
    if not required <= body.keys() or body.keys() - (required | {"email", "high"}):
        raise ValueError("Invalid fields")
    for key, limit in (("name", 120), ("role", 80)):
        value = body[key]
        if (
            not isinstance(value, str)
            or value != value.strip()
            or len(value) > limit
            or (value and not value.isprintable())
            or (key == "name" and not value)
        ):
            raise ValueError("Invalid name or role")
    body = {**body, "high": body.get("high", False)}
    if any(type(body[key]) is not bool for key in ("critical", "high", "kev")) or not (
        body["critical"] or body["high"] or body["kev"]
    ):
        raise ValueError("Invalid priorities")
    if not create and type(body["enabled"]) is not bool:
        raise ValueError("Invalid subscription")
    if "email" in body and (not isinstance(body["email"], str) or not valid_mailbox(body["email"])):
        raise ValueError("Invalid email")
    return body


def add_contact(conn: Connection, tenant: UUID, actor: UUID, data: dict[str, Any]) -> UUID:
    data = fields(data, create=True)
    # Lock customer to serialize the fixed recipient limit.
    conn.execute(text("SELECT id FROM tenants WHERE id=:tenant FOR UPDATE"), {"tenant": tenant})
    count = conn.scalar(
        text("SELECT count(*) FROM external_notification_contacts WHERE tenant_id=:tenant"),
        {"tenant": tenant},
    )
    if count is None or count >= MAX_CONTACTS:
        raise ValueError("Contact limit reached")
    identifier = uuid4()
    conn.execute(
        text("""
        INSERT INTO external_notification_contacts
          (tenant_id,id,name,role,email,generation,address_version,critical,high,kev)
        VALUES (:tenant,:id,:name,:role,:email,:generation,:address_version,:critical,:high,:kev)
    """),
        {**data, "tenant": tenant, "id": identifier, "generation": uuid4(), "address_version": uuid4()},
    )
    record_audit(conn, tenant, actor, "NOTIFICATION_CONTACT_CREATED", identifier)
    return identifier


def _contact(conn: Connection, tenant: UUID, contact: UUID) -> dict[str, Any]:
    row = (
        conn.execute(
            text("""
        SELECT * FROM external_notification_contacts WHERE tenant_id=:tenant AND id=:id FOR UPDATE
    """),
            {"tenant": tenant, "id": contact},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise LookupError("Contact not found")
    return dict(row)


def update_contact(conn: Connection, tenant: UUID, actor: UUID, contact: UUID, data: dict[str, Any]) -> None:
    current = _contact(conn, tenant, contact)
    data = fields({**data, "high": data.get("high", current["high"])}, create=False)
    email = data.get("email", current["email"])
    changed_email = email != current["email"]
    # Adding High expands the consented volume/category. Require fresh
    # confirmation, including revocation of any old verification link.
    reconfirm = changed_email or (data["high"] and not current["high"])
    if data["enabled"] and (reconfirm or current["verified_at"] is None):
        raise ValueError("Recipient confirmation required")
    changed_prefs = any(data[key] != current[key] for key in ("enabled", "critical", "high", "kev"))
    if reconfirm or changed_prefs:
        cancel_jobs(conn, tenant, contact)
    if reconfirm:
        conn.execute(
            text("""DELETE FROM external_notification_tokens WHERE tenant_id=:tenant AND contact_id=:id
                    AND (:changed_email OR purpose='verify')"""),
            {"tenant": tenant, "id": contact, "changed_email": changed_email},
        )
    conn.execute(
        text("""
        UPDATE external_notification_contacts SET
          name=:name,role=:role,email=:email,critical=:critical,high=:high,kev=:kev,enabled=:enabled,
          generation=CASE WHEN :reset THEN :generation ELSE generation END,
          enabled_at=CASE WHEN :reset THEN clock_timestamp() ELSE enabled_at END,
          next_digest_at=CASE WHEN :reset THEN clock_timestamp() ELSE next_digest_at END,
          address_version=CASE WHEN :changed_email THEN :version ELSE address_version END,
          verified_at=CASE WHEN :reconfirm THEN NULL ELSE verified_at END,
          verification_status=CASE WHEN :reconfirm THEN 'NOT_REQUESTED' ELSE verification_status END,
          verification_job=CASE WHEN :reconfirm THEN NULL ELSE verification_job END,
          verification_requested_at=CASE WHEN :reconfirm THEN NULL ELSE verification_requested_at END,
          verification_lease_until=CASE WHEN :reconfirm THEN NULL ELSE verification_lease_until END
        WHERE tenant_id=:tenant AND id=:id
    """),
        {
            **data,
            "email": email,
            "tenant": tenant,
            "id": contact,
            "reset": reconfirm or changed_prefs,
            "reconfirm": reconfirm,
            "changed_email": changed_email,
            "generation": uuid4(),
            "version": uuid4(),
        },
    )
    record_audit(conn, tenant, actor, "NOTIFICATION_CONTACT_CHANGED", contact)


def disable_contact(conn: Connection, tenant: UUID, actor: UUID, contact: UUID) -> None:
    _contact(conn, tenant, contact)
    cancel_jobs(conn, tenant, contact)
    conn.execute(
        text("""
        UPDATE external_notification_contacts SET enabled=false,generation=:generation,
          verification_status=CASE WHEN verified_at IS NULL THEN 'CANCELLED' ELSE verification_status END,
          verification_job=NULL,verification_lease_until=NULL
        WHERE tenant_id=:tenant AND id=:id
    """),
        {"tenant": tenant, "id": contact, "generation": uuid4()},
    )
    conn.execute(
        text("""
        DELETE FROM external_notification_tokens
        WHERE tenant_id=:tenant AND contact_id=:id AND purpose='verify'
    """),
        {"tenant": tenant, "id": contact},
    )
    record_audit(conn, tenant, actor, "NOTIFICATION_CONTACT_CHANGED", contact)


def remove_contact(conn: Connection, tenant: UUID, actor: UUID, contact: UUID) -> None:
    _contact(conn, tenant, contact)
    cancel_jobs(conn, tenant, contact)
    conn.execute(
        text("DELETE FROM external_notification_contacts WHERE tenant_id=:tenant AND id=:id"),
        {"tenant": tenant, "id": contact},
    )
    record_audit(conn, tenant, actor, "NOTIFICATION_CONTACT_REMOVED", contact)


def request_verification(conn: Connection, tenant: UUID, actor: UUID, contact: UUID) -> None:
    current = _contact(conn, tenant, contact)
    if current["verified_at"] is not None:
        raise ValueError("Already verified")
    result = conn.scalar(
        text("""
        UPDATE external_notification_contacts SET verification_status='PENDING',
          verification_job=:job,verification_requested_at=clock_timestamp(),verification_lease_until=NULL
        WHERE tenant_id=:tenant AND id=:id
          AND (verification_requested_at IS NULL OR
               verification_requested_at<=clock_timestamp()-interval '15 minutes')
        RETURNING id
    """),
        {"tenant": tenant, "id": contact, "job": uuid4()},
    )
    if result is None:
        raise ValueError("Wait before requesting another verification")
    conn.execute(
        text("""
        DELETE FROM external_notification_tokens
        WHERE tenant_id=:tenant AND contact_id=:id AND purpose='verify'
    """),
        {"tenant": tenant, "id": contact},
    )
    record_audit(conn, tenant, actor, "NOTIFICATION_CONTACT_VERIFY_REQUESTED", contact)


def redeem_token(conn: Connection, token: str, purpose: str) -> bool:
    if not TOKEN.fullmatch(token) or purpose not in {"verify", "unsubscribe"}:
        return False
    return bool(
        conn.scalar(
            text("SELECT public.redeem_external_notification_token(:digest,:purpose)"),
            {"digest": token_digest(token), "purpose": purpose},
        )
    )


def deliver_verification_one(
    engine: Engine, settings: SMTPSettings | None, origin: str, sender: Callable[..., None] = send_text
) -> str | None:
    if settings is None:
        return None
    try:
        origin = _validate_origin(origin)
    except ValueError:
        return None
    token = secrets.token_urlsafe(32)
    with engine.begin() as conn:
        job = conn.execute(
            text("SELECT * FROM public.claim_external_verification_priorities(:digest)"),
            {"digest": token_digest(token)}
        ).one_or_none()
    if job is None:
        return None
    title = "Confirm vulnerability notifications"
    selected = ", ".join(label for selected, label in (
        (job.critical, "Critical severity"), (job.high, "High severity"), (job.kev, "CISA KEV")
    ) if selected)
    paragraphs = [
        "You have been invited to receive vulnerability notification emails from a Beacon installation.",
        f"Selected priorities: {selected}.",
        "Confirm within 24 hours if you agree to receive these emails. You do not need a Beacon account.",
        "If you did not expect this message, ignore it. No notification subscription will be enabled.",
    ]
    url = f"{origin}/#/contact-notifications/verify/{token}"
    try:
        sender(
            settings,
            recipients=[job.address],
            subject="Beacon notification email confirmation",
            body="\n\n".join([*paragraphs, url]),
            html_body=render_email(title, paragraphs, action=("Confirm email", url)),
            message_id=job.job_id,
        )
        result = "ACCEPTED"
    except SMTPDeliveryError as exc:
        result = "UNCERTAIN" if exc.outcome == "uncertain" else "FAILED"
    except Exception:  # noqa: BLE001 - security mail is not automatically replayed
        result = "UNCERTAIN"
    with engine.begin() as conn:
        conn.execute(
            text("SELECT public.finish_external_verification(:tenant,:contact,:id,:result)"),
            {"tenant": job.tenant_id, "contact": job.contact_id, "id": job.job_id, "result": result},
        )
    return result



def _external_alert_rating_text(severity: str, score: float | None, kev: bool) -> str:
    labels = [severity + (f" {score:.1f}" if score is not None else "")] if severity else []
    if kev:
        labels.append("KEV")
    return f" ({', '.join(labels)})" if labels else ""

def deliver_external_alert_one(
    engine: Engine, settings: SMTPSettings | None, origin: str, sender: Callable[..., None] = send_text
) -> str | None:
    if settings is None:
        return None
    try:
        origin = _validate_origin(origin)
    except ValueError:
        return None
    token = secrets.token_urlsafe(32)
    with engine.begin() as conn:
        job = conn.execute(
            text("SELECT * FROM public.claim_external_finding_alert(:digest)"),
            {"digest": token_digest(token)},
        ).one_or_none()
    if job is None:
        return None
    counts = Counter(
        cve for item in job.items for cve in item["cves"] if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve)
    )
    flags: dict[str, set[str]] = {cve: set() for cve in counts}
    for item in job.items:
        for cve in counts:
            if cve in item["critical_cves"]:
                flags[cve].add("Critical")
            if cve in item.get("high_cves", []):
                flags[cve].add("High")
            if cve in item["kev_cves"]:
                flags[cve].add("KEV")
    associations: dict[str, dict[tuple[str, str], Counter[str]]] = defaultdict(lambda: defaultdict(Counter))
    ratings: dict[str, list[tuple[str, float | None]]] = defaultdict(list)
    for item in job.items:
        title = item.get("advisory_title") or "Vendor advisory title unavailable"
        product = item.get("matched_product") or "Product unavailable"
        if item.get("matched_product") and item.get("matched_version"):
            product += " " + item["matched_version"]
        for cve in item["cves"]:
            if cve in counts:
                details = item.get("cve_details", {}).get(cve, {})
                description = details.get("description") or ""
                associations[cve][title, description][product] += 1
                ratings[cve].append((details.get("severity") or "", details.get("score")))
    items = []
    for cve, count in sorted(counts.items()):
        observed = set(ratings[cve])
        grade, score = next(iter(observed)) if len(observed) == 1 else ("", None)
        # Critical flag comes from the exact selected CVE match. If other
        # matched products disagree, never combine a score with that flag.
        severity = ("Critical" if "Critical" in flags[cve] else
                    "High" if "High" in flags[cve] else grade.title())
        if severity.upper() != grade or not isinstance(score, (float, int)) or not 0 <= score <= 10:
            score = None
        detail = [(title, description,
                   [f"{product} ({n} new {'match' if n == 1 else 'matches'})"
                    for product, n in sorted(products.items())])
                  for (title, description), products in sorted(associations[cve].items())]
        items.append((cve, count, severity, score, "KEV" in flags[cve], detail))
    paragraphs = [
        f"Security notification · {job.customer}",
        "New vulnerabilities matched to your devices",
        *(
            [
                "New matches have been identified for your registered devices.",
                *[
                    f"{cve}: {count} new {'match' if count == 1 else 'matches'}"
                    + _external_alert_rating_text(severity, score, kev)
                    + f"\nhttps://www.cve.org/CVERecord?id={cve}"
                    + "".join(f"\n{title}" + (f"\n{description}" if description else "")
                              + f"\nAffected products / versions: {', '.join(products)}"
                              for title, description, products in detail)
                    for cve, count, severity, score, kev, detail in items
                ],
                "A device may be affected by more than one CVE.",
                *(["KEV: Known to have been exploited in attacks."]
                  if any(item[4] for item in items) else []),
                "Recommended action: Review the affected software and install a compatible, supported fix "
                "where available.",
                "A software match does not establish that an attack has occurred.",
            ] if items else [
                "No CVE details are available for this notification. "
                "Ask your security team to review the advisory.",
            ]
        ),
        "Unsubscribe from vulnerability notifications:",
    ]
    url = f"{origin}/#/contact-notifications/unsubscribe/{token}"
    try:
        sender(
            settings,
            recipients=[job.address],
            subject="Beacon priority vulnerability update",
            body="\n\n".join([*paragraphs, url]),
            html_body=external_alert_html(job.customer, items, url),
            message_id=job.id,
        )
        result = "ACCEPTED"
    except SMTPDeliveryError as exc:
        result = {"temporary": "TEMPORARY", "permanent": "FAILED", "uncertain": "UNCERTAIN"}[exc.outcome]
    except Exception:  # noqa: BLE001 - ambiguous SMTP acceptance must never trigger replay
        result = "UNCERTAIN"
    with engine.begin() as conn:
        conn.execute(
            text("SELECT public.finish_finding_alert(:tenant,:id,:result)"),
            {"tenant": job.tenant_id, "id": job.id, "result": result},
        )
    return result


def install_routes(
    app: FastAPI, engine: Engine, request_scope: Callable[..., tuple[TrustedPrincipal, UUID]]
) -> None:
    def scope(request: Request, *, write: bool = False) -> tuple[TrustedPrincipal, UUID]:
        return request_scope(request, write=write)

    def check(conn: Connection, principal: TrustedPrincipal, tenant: UUID, *, write: bool = False) -> None:
        authorize(conn, principal, tenant, write=write)
        if (
            conn.scalar(
                text("SELECT id FROM tenants WHERE id=:tenant AND retired_at IS NULL AND deleted_at IS NULL"),
                {"tenant": tenant},
            )
            is None
        ):
            raise PermissionError("Active customer required")
        if directory_role(conn, principal, lock=write) != "admin":
            raise PermissionError("Operator required")

    async def body(request: Request) -> dict[str, Any]:
        try:
            raw = await request.body()
            value = json.loads(raw) if len(raw) <= 4096 else None
            if not isinstance(value, dict):
                raise ValueError
            return value
        except (ValueError, RecursionError):
            raise HTTPException(422, detail={"code": "INVALID_NOTIFICATION_CONTACT"}) from None

    def invalid(exc: Exception) -> HTTPException:
        if isinstance(exc, IntegrityError):
            return HTTPException(409, detail={"code": "NOTIFICATION_CONTACT_EXISTS"})
        if isinstance(exc, LookupError):
            return HTTPException(404, detail={"code": "NOTIFICATION_CONTACT_NOT_FOUND"})
        return HTTPException(422, detail={"code": "INVALID_NOTIFICATION_CONTACT"})

    def require_confirmation_delivery() -> None:
        try:
            configured_origin()
        except ValueError:
            raise HTTPException(409, detail={"code": "NOTIFICATION_ORIGIN_REQUIRED"}) from None
        try:
            if not load_smtp_settings(os.environ):
                raise HTTPException(409, detail={"code": "SMTP_ENABLE_FIRST"})
        except SMTPConfigurationError:
            raise HTTPException(409, detail={"code": "SMTP_ENABLE_FIRST"}) from None
        if diagnostic_worker_ready() is False:
            raise HTTPException(409, detail={"code": "SMTP_WORKER_UNAVAILABLE"})

    @app.get(PATH)
    def get_contacts(request: Request) -> dict[str, object]:
        principal, tenant = scope(request)
        with engine.begin() as conn:
            check(conn, principal, tenant)
            return list_contacts(conn, tenant)

    @app.post(PATH)
    async def create_contact(request: Request) -> dict[str, object]:
        principal, tenant = scope(request, write=True)
        data = await body(request)
        try:
            with engine.begin() as conn:
                check(conn, principal, tenant, write=True)
                require_confirmation_delivery()
                contact = add_contact(conn, tenant, principal.id, data)
                request_verification(conn, tenant, principal.id, contact)
                return list_contacts(conn, tenant)
        except (ValueError, IntegrityError) as exc:
            raise invalid(exc) from None

    @app.put(PATH + "/{contact_id}")
    async def edit_contact(contact_id: UUID, request: Request) -> dict[str, object]:
        principal, tenant = scope(request, write=True)
        data = await body(request)
        try:
            with engine.begin() as conn:
                check(conn, principal, tenant, write=True)
                update_contact(conn, tenant, principal.id, contact_id, data)
                return list_contacts(conn, tenant)
        except (ValueError, IntegrityError, LookupError) as exc:
            raise invalid(exc) from None

    @app.post(PATH + "/{contact_id}/verify")
    def verify_contact(contact_id: UUID, request: Request) -> dict[str, object]:
        principal, tenant = scope(request, write=True)
        try:
            with engine.begin() as conn:
                check(conn, principal, tenant, write=True)
                require_confirmation_delivery()
                request_verification(conn, tenant, principal.id, contact_id)
                return list_contacts(conn, tenant)
        except (ValueError, LookupError) as exc:
            raise invalid(exc) from None

    @app.post(PATH + "/{contact_id}/disable")
    def deactivate_contact(contact_id: UUID, request: Request) -> dict[str, object]:
        principal, tenant = scope(request, write=True)
        try:
            with engine.begin() as conn:
                check(conn, principal, tenant, write=True)
                disable_contact(conn, tenant, principal.id, contact_id)
                return list_contacts(conn, tenant)
        except LookupError as exc:
            raise invalid(exc) from None

    @app.delete(PATH + "/{contact_id}")
    def delete_contact(contact_id: UUID, request: Request) -> dict[str, object]:
        principal, tenant = scope(request, write=True)
        try:
            with engine.begin() as conn:
                check(conn, principal, tenant, write=True)
                remove_contact(conn, tenant, principal.id, contact_id)
                return list_contacts(conn, tenant)
        except LookupError as exc:
            raise invalid(exc) from None

    # A proof in the POST body, not an authenticated account or a GET URL, authorizes
    # only consent/revocation for one exact contact. Responses never reveal contact data.
    @app.post("/api/public/notification-contacts/{purpose}", status_code=204)
    async def redeem_contact(purpose: str, request: Request) -> Response:
        data = await body(request)
        if set(data) != {"token"} or not isinstance(data["token"], str):
            raise HTTPException(422, detail={"code": "INVALID_NOTIFICATION_LINK"})
        with engine.begin() as conn:
            if not redeem_token(conn, data["token"], purpose):
                raise HTTPException(422, detail={"code": "INVALID_NOTIFICATION_LINK"})
        return Response(
            status_code=204, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
        )
