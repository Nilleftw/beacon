"""Consented recurring advisory notifications without artificial tenants/accounts."""

from __future__ import annotations

import json
import os
import re
import secrets
from collections.abc import Callable, Iterable, Sequence
from html import escape
from typing import Any, cast
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request, Response
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import IntegrityError

from fortiwatch.audit import record_audit
from fortiwatch.directory_admin import directory_role
from fortiwatch.external_contacts import configured_origin, token_digest
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.local_recovery import _validate_origin
from fortiwatch.mail_templates import notification_footer, render_email, severity_pills
from fortiwatch.personal_advisories import MAX_MATCHES, VENDORS, _customer_evidence
from fortiwatch.smtp_delivery import (
    SMTPConfigurationError,
    SMTPDeliveryError,
    SMTPSettings,
    send_text,
    valid_mailbox,
)
from fortiwatch.smtp_settings import diagnostic_worker_ready, load_smtp_settings

PATH = "/api/settings/advisory-recipients"
PUBLIC = "/api/public/advisory-recipients"
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
APP_GRANTS = (
    "EXECUTE ON FUNCTION public.global_advisory_list()",
    "EXECUTE ON FUNCTION public.global_advisory_save(uuid,text,text,uuid[],text[],"
    "boolean,boolean,boolean,boolean)",
    "EXECUTE ON FUNCTION public.global_advisory_request(uuid)",
    "EXECUTE ON FUNCTION public.global_advisory_remove(uuid)",
    "EXECUTE ON FUNCTION public.global_advisory_invite(uuid[])",
    "EXECUTE ON FUNCTION public.redeem_global_advisory(text,text)",
    "EXECUTE ON FUNCTION public.global_advisory_candidates()",
    "EXECUTE ON FUNCTION public.enqueue_global_advisory(text,text,jsonb)",
)
SMTP_GRANTS = (
    "EXECUTE ON FUNCTION public.claim_global_advisory_invite()",
    "EXECUTE ON FUNCTION public.finish_global_advisory_invite(uuid,text)",
    "EXECUTE ON FUNCTION public.claim_global_advisory_verification(text)",
    "EXECUTE ON FUNCTION public.finish_global_advisory_verification(uuid,uuid,text)",
    "EXECUTE ON FUNCTION public.claim_global_advisory(text)",
    "EXECUTE ON FUNCTION public.dispatch_global_advisory(uuid,text)",
    "EXECUTE ON FUNCTION public.finish_global_advisory(uuid,text)",
)
QUARANTINE = """
DELETE FROM global_advisory_tokens;
UPDATE global_advisory_contacts SET enabled=false,verified_at=NULL,verification_status='CANCELLED',
  generation=gen_random_uuid(),consent_version=gen_random_uuid(),verification_job=NULL;
UPDATE global_advisory_jobs SET status='CANCELLED',completed_at=clock_timestamp()
 WHERE status IN ('PENDING','RUNNING');
UPDATE global_advisory_invites SET status='CANCELLED' WHERE status IN ('PENDING','RUNNING');
"""


def _ids(value: object, maximum: int, *, empty: bool = False) -> list[UUID]:
    if not isinstance(value, list) or len(value) > maximum or (not value and not empty):
        raise ValueError("Invalid selection")
    if any(not isinstance(item, str) for item in value):
        raise ValueError("Invalid selection")
    ids = sorted({UUID(item) for item in value})
    if len(ids) != len(value):
        raise ValueError("Duplicate selection")
    return ids


def _fields(data: dict[str, Any], *, create: bool) -> dict[str, object]:
    required = {"scope", "customer_ids", "vendors", "critical", "high", "kev"} | (
        {"email", "kind"} if create else {"enabled"}
    )
    if not required <= data.keys() or data.keys() - (required | {"email"}):
        raise ValueError("Invalid fields")
    if create and data["kind"] != "external":
        raise ValueError("Invalid recipient kind")
    scope = data["scope"]
    if scope not in {"all", "customers"}:
        raise ValueError("Invalid scope")
    ids = _ids(data["customer_ids"], 500, empty=scope == "all")
    if scope == "all" and ids:
        raise ValueError("Invalid scope")
    vendors = data["vendors"]
    if (
        not isinstance(vendors, list)
        or not 1 <= len(vendors) <= len(VENDORS)
        or any(not isinstance(vendor, str) or vendor not in VENDORS for vendor in vendors)
        or len(set(vendors)) != len(vendors)
    ):
        raise ValueError("Invalid vendors")
    if any(type(data[key]) is not bool for key in ("critical", "high", "kev")):
        raise ValueError("Invalid priorities")
    if not create and type(data["enabled"]) is not bool:
        raise ValueError("Invalid status")
    address = data.get("email")
    if "email" in data and (not isinstance(address, str) or not valid_mailbox(address)):
        raise ValueError("Invalid email")
    if isinstance(address, str):
        local, domain = address.rsplit("@", 1)
        address = local + "@" + domain.lower()
    return {
        "address": address,
        "scope": scope,
        "customers": ids,
        "vendors": sorted(vendors),
        "critical": data["critical"],
        "high": data["high"],
        "kev": data["kev"],
        "enabled": data.get("enabled", True),
    }


def list_recipients(conn: Connection, principal_id: UUID | None = None) -> dict[str, Any]:
    result = cast(dict[str, Any], conn.scalar(text("SELECT public.global_advisory_list()")))
    if principal_id is not None:
        for account in result["accounts"]:
            account["is_self"] = str(account["id"]) == str(principal_id)
    return result


def list_external_recipients(conn: Connection) -> dict[str, Any]:
    """The recipient settings API never returns personal account preferences."""
    return cast(dict[str, Any], conn.scalar(text("SELECT public.global_advisory_list() - 'accounts'")))


def save_contact(conn: Connection, value: dict[str, Any], contact: UUID | None = None) -> UUID:
    data = _fields(value, create=contact is None)
    identifier = conn.scalar(
        text("""
      SELECT public.global_advisory_save(:person,:address,:scope,CAST(:customers AS uuid[]),
        CAST(:vendors AS text[]),:critical,:high,:kev,:enabled)
    """),
        {"person": contact, **data},
    )
    if identifier is None:
        raise ValueError("Invalid scope, duplicate recipient or existing account")
    return cast(UUID, identifier)


def stage_global_advisories(engine: Engine, principal: TrustedPrincipal, tenant_ids: Iterable[Any]) -> int:
    with engine.begin() as conn:
        candidates = conn.execute(text("SELECT * FROM public.global_advisory_candidates()")).mappings().all()
    total = 0
    tenants = tuple(tenant_ids)
    for candidate in candidates:
        groups: list[dict[str, Any]] = []
        count = 0
        try:
            for tenant in tenants:
                items, cves = _customer_evidence(
                    engine, principal, tenant, candidate["vendor"], candidate["advisory_id"]
                )
                count += len(items)
                if count > MAX_MATCHES:
                    raise ValueError("Advisory exceeds safe digest evidence bound")
                if items and cves:
                    groups.append({"tenant": str(tenant), "items": items})
        except (PermissionError, ValueError):
            continue  # never silently publish incomplete global data
        if not groups:
            continue
        with engine.begin() as conn:
            total += int(
                conn.scalar(
                    text("""
              SELECT public.enqueue_global_advisory(:vendor,:advisory,CAST(:snapshot AS jsonb))
            """),
                    {
                        "vendor": candidate["vendor"],
                        "advisory": candidate["advisory_id"],
                        "snapshot": json.dumps(groups),
                    },
                )
                or 0
            )
    return total


def deliver_global_verification_one(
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
            text("SELECT * FROM public.claim_global_advisory_verification(:digest)"),
            {"digest": token_digest(token)},
        ).one_or_none()
    if job is None:
        return None
    title = "Confirm vulnerability notifications"
    scope = "all customers" if job.scope == "all" else f"{job.customer_count} selected customers"
    priorities = ", ".join(
        label for flag, label in ((job.critical, "Critical"), (job.high, "High"), (job.kev, "KEV")) if flag
    )
    paragraphs = [
        f"You have been invited to receive recurring Beacon vulnerability emails for {scope}.",
        "Products: " + ", ".join(VENDORS[v] for v in job.vendors) + ".",
        "Priorities: " + (priorities or "All") + ".",
        "Confirm within 24 hours to subscribe. No Beacon account is needed.",
        "If you did not expect this message, ignore it. Your subscription will not be enabled.",
    ]
    url = f"{origin}/#/advisory-recipients/verify/{token}"
    result = _send(
        sender,
        settings,
        job.address,
        job.job_id,
        title,
        paragraphs + [url],
        render_email(title, paragraphs, action=("Confirm subscription", url)),
        retry=False,
    )
    with engine.begin() as conn:
        conn.execute(
            text("SELECT public.finish_global_advisory_verification(:id,:job,:result)"),
            {"id": job.id, "job": job.job_id, "result": result},
        )
    return result


def deliver_global_invite_one(
    engine: Engine, settings: SMTPSettings | None, origin: str, sender: Callable[..., None] = send_text
) -> str | None:
    if settings is None:
        return None
    try:
        origin = _validate_origin(origin)
    except ValueError:
        return None
    with engine.begin() as conn:
        job = conn.execute(text("SELECT * FROM public.claim_global_advisory_invite()")).one_or_none()
    if job is None:
        return None
    title = "Subscribe to new vulnerabilities"
    paragraphs = [
        "You have been invited to receive Beacon advisory notifications.",
        "Sign in and open Settings → Notifications → My notifications "
        "to choose your preferences and subscribe.",
        "You will not receive recurring emails unless you choose to subscribe.",
    ]
    result = _send(
        sender,
        settings,
        job.address,
        job.id,
        title,
        paragraphs + [origin],
        render_email(title, paragraphs, action=("Open Beacon", origin)),
        retry=False,
    )
    with engine.begin() as conn:
        conn.execute(
            text("SELECT public.finish_global_advisory_invite(:id,:result)"), {"id": job.id, "result": result}
        )
    return result


def _send(
    sender: Callable[..., None],
    settings: SMTPSettings,
    address: str,
    message_id: UUID,
    title: str,
    plain: list[str],
    html: str,
    *,
    retry: bool,
) -> str:
    try:
        sender(
            settings,
            recipients=[address],
            subject=f"Beacon: {title}",
            body="\n\n".join(plain),
            html_body=html,
            message_id=message_id,
        )
        return "ACCEPTED"
    except SMTPDeliveryError as exc:
        if exc.outcome == "uncertain":
            return "UNCERTAIN"
        return "TEMPORARY" if retry and exc.outcome == "temporary" else "FAILED"
    except Exception:  # noqa: BLE001 - ambiguous SMTP acceptance must never trigger replay
        return "UNCERTAIN"


def global_digest_mail(advisories: Sequence[dict[str, Any]], unsubscribe: str) -> tuple[list[str], str]:
    """Approved compact external mail layout, with counts per advisory, never per CVE."""
    records: list[str] = []
    plain: list[str] = []
    listed = False
    for advisory in advisories:
        cves = sorted({cve for cve in advisory["cves"] if isinstance(cve, str) and CVE.fullmatch(cve)})
        vendor = VENDORS.get(advisory["vendor"], "Vendor")
        advisory_id = str(advisory["id"])
        label = f"{vendor} — {advisory_id}" if advisory_id not in cves else vendor
        cve_links = ", ".join(
            f'<a style="color:#78a9ff;text-decoration:underline" '
            f'href="https://www.cve.org/CVERecord?id={cve}">{cve}</a>'
            for cve in cves[:20]
        )
        more = f" (+{len(cves) - 20} more CVEs)" if len(cves) > 20 else ""
        if cves:
            plain.append(", ".join(cves[:20]) + more)
        plain.append(label)
        kev = sorted(set(advisory.get("kev_cves", [])) & set(cves))
        listed |= bool(kev)
        severity = advisory.get("severity", "Unscored")
        if severity not in {"Critical", "High", "Medium", "Low", "None", "Unscored"}:
            severity = "Unscored"
        raw_score = advisory.get("cvss_base_score")
        score = (
            float(raw_score)
            if severity != "Unscored" and isinstance(raw_score, (float, int))
            and type(raw_score) in (float, int) and 0 <= raw_score <= 10
            else None
        )
        note = ", ".join(kev) if kev and set(kev) != set(cves) else ""
        tags = severity_pills(severity, score, bool(kev))
        plain.append(
            severity
            + (f" {score:.1f}" if score is not None else "")
            + (" · KEV" + (": " + note if note else "") if kev else "")
        )
        title = advisory.get("title")
        context = ""
        if isinstance(title, str) and title:
            plain.append(title)
            context += f'<p style="font-size:16px;line-height:24px;margin:4px 0">{escape(title)}</p>'
        for item in advisory.get("source_context", []):
            description = item.get("description")
            if not isinstance(description, str) or not description or description == title:
                continue
            cve = item.get("cve")
            if cve not in cves:
                continue
            line = f"{cve}: {description}" if len(cves) > 1 else description
            plain.append(line)
            context += f'<p style="font-size:16px;line-height:24px;margin:4px 0">{escape(line)}</p>'
        products = advisory.get("products", [])
        if products:
            line = "Affected products: " + ", ".join(products)
            plain.append(line)
            context += (
                f'<p style="font-size:14px;line-height:20px;margin:0 0 8px;color:#c6c6c6">{escape(line)}</p>'
            )
        count = advisory["devices"]
        line = f"{count} affected {'device' if count == 1 else 'devices'} in your subscription scope."
        plain.append(line)
        plain.extend(f"{cve}: https://www.cve.org/CVERecord?id={cve}" for cve in cves[:20])
        records.append(
            '<tr><td style="padding:12px 0;border-bottom:1px solid #525252;overflow-wrap:anywhere">'
            '<p style="font-size:20px;line-height:28px;margin:0 0 4px">'
            f"<strong>{cve_links or escape(label)}{escape(more)}</strong></p>"
            + (
                f'<p style="font-size:14px;line-height:20px;color:#c6c6c6;margin:0 0 4px">{escape(label)}</p>'
                if cves
                else ""
            )
            + f'{context}<p style="margin:0 0 4px;font-size:16px;line-height:24px">{escape(line)}</p>'
            + (f'<p style="margin:0">{tags}</p>' if tags else "")
            + (
                f'<p style="font-size:14px;line-height:20px;margin:4px 0 0;color:#c6c6c6">'
                f"KEV: {escape(note)}</p>"
                if note
                else ""
            )
            + "</td></tr>"
        )
    count_note = "Counts are per advisory. A device may be affected by more than one advisory or CVE."
    kev_note = "KEV: Known to have been exploited in attacks."
    action = "Review the affected software and install a compatible, supported fix where available."
    explanation = "A software match does not establish that an attack has occurred."
    plain += (
        [count_note] + ([kev_note] if listed else []) + [action, explanation, f"Unsubscribe: {unsubscribe}"]
    )
    content = (
        '<p style="font-size:16px;line-height:24px;margin:8px 0 12px">'
        "New matches have been identified for registered devices in your subscription scope.</p>"
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
        f'style="border-collapse:collapse;table-layout:fixed">{"".join(records)}</table>'
        f'<p style="font-size:14px;line-height:20px;color:#c6c6c6;margin:8px 0 16px">{escape(count_note)}</p>'
        + (
            f'<p style="font-size:14px;line-height:20px;color:#c6c6c6;margin:0 0 12px">{escape(kev_note)}</p>'
            if listed
            else ""
        )
        + '<h2 style="font-size:16px;line-height:24px;margin:16px 0 8px;font-weight:600">'
        "Recommended action</h2>"
        f'<p style="font-size:16px;line-height:24px;margin:0 0 12px">{escape(action)}</p>'
        f'<p style="font-size:12px;line-height:16px;color:#c6c6c6;margin:8px 0">{escape(explanation)}</p>'
    )
    html = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="color-scheme" content="dark"><meta name="supported-color-schemes" content="dark">'
        '<meta name="viewport" content="width=device-width, initial-scale=1"></head>'
        '<body style="margin:0;background:#161616;color:#f4f4f4;font-family:Arial,Helvetica,sans-serif">'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr><td align="center">'
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
        'style="max-width:600px;background:#262626;border-collapse:collapse;table-layout:fixed">'
        '<tr><td style="padding:24px 16px;overflow-wrap:anywhere">'
        '<img src="cid:beacon-wordmark" width="156" alt="Beacon" style="max-width:100%;height:auto">'
        '<p style="font-size:14px;line-height:20px;color:#c6c6c6;margin:8px 0 12px">Security notification</p>'
        '<h1 style="font-size:20px;line-height:28px;font-weight:400;margin:8px 0 12px">'
        "New vulnerabilities matched to registered devices</h1>"
        f"{content}"
        + notification_footer(("Unsubscribe", unsubscribe), "from vulnerability notifications.")
        + "</td></tr></table></td></tr></table></body></html>"
    )
    return plain, html


def deliver_global_advisory_one(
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
            text("SELECT * FROM public.claim_global_advisory(:digest)"), {"digest": token_digest(token)}
        ).one_or_none()
    if job is None:
        return None
    title = "New vulnerabilities matched to registered devices"
    unsubscribe = f"{origin}/#/advisory-recipients/unsubscribe/{token}"
    plain, html = global_digest_mail(job.advisories, unsubscribe)
    with engine.begin() as conn:
        if not conn.scalar(
            text("SELECT public.dispatch_global_advisory(:batch,:destination)"),
            {"batch": job.batch_id, "destination": job.address},
        ):
            return None
    result = _send(sender, settings, job.address, job.batch_id, title, plain, html, retry=True)
    with engine.begin() as conn:
        conn.execute(
            text("SELECT public.finish_global_advisory(:batch,:result)"),
            {"batch": job.batch_id, "result": result},
        )
    return result


def install_routes(
    app: FastAPI, engine: Engine, request_scope: Callable[..., tuple[TrustedPrincipal, UUID]]
) -> None:
    async def body(request: Request) -> dict[str, Any]:
        try:
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 32768:
                    raise ValueError
                raw.extend(chunk)
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError
            return value
        except (ValueError, RecursionError):
            raise HTTPException(422, detail={"code": "INVALID_ADVISORY_RECIPIENT"}) from None

    def operator(conn: Connection, principal: TrustedPrincipal, tenant: UUID, *, write: bool = False) -> None:
        authorize(conn, principal, tenant, write=write)
        if directory_role(conn, principal, lock=write) != "admin":
            raise PermissionError("Operator required")

    def require_mail() -> None:
        try:
            configured_origin()
            if not load_smtp_settings(os.environ):
                raise ValueError
        except (ValueError, SMTPConfigurationError):
            raise HTTPException(409, detail={"code": "SMTP_OR_ORIGIN_REQUIRED"}) from None
        if diagnostic_worker_ready() is False:
            raise HTTPException(409, detail={"code": "SMTP_WORKER_UNAVAILABLE"})

    @app.get(PATH)
    def get(request: Request) -> dict[str, Any]:
        principal, tenant = request_scope(request)
        with engine.begin() as conn:
            operator(conn, principal, tenant)
            return list_external_recipients(conn)

    @app.post(PATH)
    async def create(request: Request) -> dict[str, Any]:
        principal, tenant = request_scope(request, write=True)
        data = await body(request)
        try:
            with engine.begin() as conn:
                operator(conn, principal, tenant, write=True)
                require_mail()
                identifier = save_contact(conn, data)
                record_audit(conn, tenant, principal.id, "NOTIFICATION_SETTINGS_CHANGED", identifier)
                return list_external_recipients(conn)
        except IntegrityError:
            raise HTTPException(409, detail={"code": "DUPLICATE_ADVISORY_RECIPIENT"}) from None
        except (ValueError, TypeError):
            raise HTTPException(422, detail={"code": "INVALID_OR_DUPLICATE_ADVISORY_RECIPIENT"}) from None

    @app.put(PATH + "/{contact}")
    async def update(contact: UUID, request: Request) -> dict[str, Any]:
        principal, tenant = request_scope(request, write=True)
        data = await body(request)
        try:
            with engine.begin() as conn:
                operator(conn, principal, tenant, write=True)
                if data.get("enabled"):
                    require_mail()
                save_contact(conn, data, contact)
                record_audit(conn, tenant, principal.id, "NOTIFICATION_SETTINGS_CHANGED", contact)
                return list_external_recipients(conn)
        except IntegrityError:
            raise HTTPException(409, detail={"code": "DUPLICATE_ADVISORY_RECIPIENT"}) from None
        except (ValueError, TypeError):
            raise HTTPException(422, detail={"code": "INVALID_OR_DUPLICATE_ADVISORY_RECIPIENT"}) from None

    @app.post(PATH + "/{contact}/verify")
    def verify(contact: UUID, request: Request) -> dict[str, Any]:
        principal, tenant = request_scope(request, write=True)
        with engine.begin() as conn:
            operator(conn, principal, tenant, write=True)
            require_mail()
            if not conn.scalar(text("SELECT public.global_advisory_request(:contact)"), {"contact": contact}):
                raise HTTPException(409, detail={"code": "CONFIRMATION_UNAVAILABLE"})
            record_audit(conn, tenant, principal.id, "NOTIFICATION_SETTINGS_CHANGED", contact)
            return list_external_recipients(conn)

    @app.delete(PATH + "/{contact}")
    def remove(contact: UUID, request: Request) -> dict[str, Any]:
        principal, tenant = request_scope(request, write=True)
        with engine.begin() as conn:
            operator(conn, principal, tenant, write=True)
            if not conn.scalar(text("SELECT public.global_advisory_remove(:contact)"), {"contact": contact}):
                raise HTTPException(404, detail={"code": "ADVISORY_RECIPIENT_NOT_FOUND"})
            record_audit(conn, tenant, principal.id, "NOTIFICATION_SETTINGS_CHANGED", contact)
            return list_external_recipients(conn)

    async def redeem(request: Request, operation: str) -> Response:
        data = await body(request)
        token = data.get("token")
        if set(data) != {"token"} or not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise HTTPException(422, detail={"code": "INVALID_NOTIFICATION_LINK"})
        with engine.begin() as conn:
            if not conn.scalar(
                text("SELECT public.redeem_global_advisory(:digest,:operation)"),
                {"digest": token_digest(token), "operation": operation},
            ):
                raise HTTPException(422, detail={"code": "INVALID_NOTIFICATION_LINK"})
        return Response(
            status_code=204, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
        )

    @app.post(PUBLIC + "/verify", status_code=204)
    async def public_verify(request: Request) -> Response:
        return await redeem(request, "verify")

    @app.post(PUBLIC + "/unsubscribe", status_code=204)
    async def public_unsubscribe(request: Request) -> Response:
        return await redeem(request, "unsubscribe")
