"""One-time report mail. Preview, recipient and content are bound on the server."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import Connection, Engine, RowMapping, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.sql import bindparam

from fortiwatch.audit import record_audit
from fortiwatch.internal_advisory_report import AdvisoryReportTooLarge, internal_advisory_report
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.smtp_delivery import (
    SMTPConfigurationError,
    SMTPDeliveryError,
    SMTPSettings,
    send_text,
    valid_mailbox,
)
from fortiwatch.smtp_settings import diagnostic_worker_ready, load_smtp_settings

PATH = "/api/report-mail"
MAX_BODY_BYTES = 262144
_MAX_REQUEST = 4096


def _error(code: str, status: int = 422) -> HTTPException:
    return HTTPException(status, detail={"code": code})


def _scope(conn: Connection, principal: TrustedPrincipal, tenant: UUID, *, report: bool = True) -> None:
    scope = authorize(conn, principal, tenant)
    if (
        report
        and scope.role not in {"admin", "analyst"}
        and "reports_export" not in (principal.feature_permissions or ())
    ):
        raise PermissionError("report permission required")
    conn.execute(
        text("SELECT set_config('fortiwatch.report_mail_actor',:actor,true)"), {"actor": str(principal.id)}
    )


def _mailbox(value: object) -> str:
    if not isinstance(value, str) or not valid_mailbox(value) or not value.isascii():
        raise _error("SMTP_INVALID_RECIPIENT")
    return value


def _identifier(value: object) -> UUID:
    try:
        if not isinstance(value, str):
            raise ValueError
        return UUID(value)
    except ValueError:
        raise _error("INVALID_REPORT_MAIL") from None


def _check_data(data: dict[str, Any], area: str | None) -> tuple[str, str, str, UUID | None, str]:
    if set(data) - {"kind", "vendor", "advisory_id", "customer_id", "locale", "recipient", "recipients"}:
        raise _error("INVALID_REPORT_MAIL")
    kind, vendor, advisory_id, locale = (data.get(key) for key in ("kind", "vendor", "advisory_id", "locale"))
    if (
        kind not in ("internal", "customer", "notification")
        or vendor not in ("fortinet", "cisco", "microsoft")
        or not isinstance(advisory_id, str)
        or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", advisory_id)
        or locale not in ("en", "sv")
        or (kind == "internal" and locale != "en")
        or (kind == "notification" and data.get("customer_id") is None and locale != "en")
        or area not in (None, "network", "servers")
        or (vendor == "microsoft") != (area == "servers")
    ):
        raise _error("INVALID_REPORT_MAIL")
    if kind == "customer" or (kind == "notification" and data.get("customer_id") is not None):
        customer = _identifier(data.get("customer_id"))
    else:
        if data.get("customer_id") is not None:
            raise _error("INVALID_REPORT_MAIL")
        customer = None
    if kind == "notification":
        if (
            "recipient" in data
            or not isinstance(data.get("recipients"), list)
            or not 1 <= len(data["recipients"]) <= 10
        ):
            raise _error("INVALID_REPORT_MAIL")
    elif "recipients" in data:
        raise _error("INVALID_REPORT_MAIL")
    return kind, vendor, advisory_id, customer, locale


def _fetch_report(
    engine: Engine, principal: TrustedPrincipal, vendor: str, advisory: str, customer: UUID | None
) -> tuple[dict[str, Any], list[UUID], str]:
    try:
        report = internal_advisory_report(
            engine, principal, vendor, advisory, customer_id=customer, include_mail_scope=True
        )
    except AdvisoryReportTooLarge:
        raise _error("REPORT_TOO_LARGE", 413) from None
    except LookupError:
        raise _error("ADVISORY_OR_CUSTOMER_NOT_FOUND", 404) from None
    ids = sorted(UUID(value) for value in cast(list[str], report.pop("_mail_scope")))
    affected_products = report.pop("_mail_affected_products")
    uncertain = report.pop("_mail_uncertain_count")
    # Reports always carry an explicit as-of time. A new fetch's timestamp/derived
    # textual summaries are not data changes; the structured projection is.
    content = {key: value for key, value in report.items() if key not in {"as_of", "summary", "summaries"}}
    digest = hashlib.sha256(
        json.dumps(
            [list(map(str, ids)), content, affected_products, uncertain],
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode()
    ).hexdigest()
    report["_notification_products"] = affected_products
    report["_notification_uncertain_count"] = uncertain
    return report, ids, digest


def _check_session(conn: Connection, principal: TrustedPrincipal, session: str, ids: list[UUID]) -> None:
    if not session or not conn.scalar(
        text("SELECT public.report_mail_actor_valid(:actor,:session,:scope)").bindparams(
            bindparam("scope", type_=ARRAY(PGUUID(as_uuid=True)))
        ),
        {"actor": principal.id, "session": session, "scope": ids},
    ):
        raise PermissionError("current report sender session required")


def _rate(
    conn: Connection, principal: TrustedPrincipal, session: str, ids: list[UUID], send: bool, count: int = 1
) -> None:
    _check_session(conn, principal, session, ids)
    if not conn.scalar(
        text("SELECT public.report_mail_rate(:actor,:session,:scope,:send,:count)").bindparams(
            bindparam("scope", type_=ARRAY(PGUUID(as_uuid=True)))
        ),
        {"actor": principal.id, "session": session, "scope": ids, "send": send, "count": count},
    ):
        raise _error("REPORT_MAIL_THROTTLED", 429)


def _address(
    conn: Connection,
    principal: TrustedPrincipal,
    session: str,
    ids: list[UUID],
    kind: str,
    customer: UUID | None,
    selection: object,
) -> tuple[str, UUID | None, UUID | None, UUID | None]:
    if not isinstance(selection, dict) or len(selection) != 1:
        raise _error("SMTP_INVALID_RECIPIENT")
    if "address" in selection:
        return _mailbox(selection["address"]), None, None, None
    if "contact_id" in selection and kind in ("customer", "notification") and customer:
        contact = _identifier(selection["contact_id"])
        _scope(conn, principal, customer)
        row = conn.execute(
            text("""
            SELECT email,address_version FROM external_notification_contacts
            WHERE tenant_id=:tenant AND id=:id AND verified_at IS NOT NULL
        """),
            {"tenant": customer, "id": contact},
        ).one_or_none()
        if row is None:
            raise _error("REPORT_MAIL_CONTACT_UNAVAILABLE", 409)
        return _mailbox(row.email), contact, row.address_version, None
    if "account_id" in selection and kind in ("internal", "notification"):
        account = _identifier(selection["account_id"])
        address = conn.scalar(
            text(
                "SELECT public.report_mail_account_address(:actor,:session,:scope,:recipient,:notification)"
            ).bindparams(bindparam("scope", type_=ARRAY(PGUUID(as_uuid=True)))),
            {
                "actor": principal.id,
                "session": session,
                "scope": ids,
                "recipient": account,
                "notification": kind == "notification",
            },
        )
        if address is None:
            raise _error("REPORT_MAIL_CONTACT_UNAVAILABLE", 409)
        return _mailbox(address), None, None, account
    raise _error("SMTP_INVALID_RECIPIENT")


def _require_smtp() -> None:
    try:
        if load_smtp_settings(os.environ) is None:
            raise _error("SMTP_ENABLE_FIRST", 409)
    except SMTPConfigurationError:
        raise _error("SMTP_ENABLE_FIRST", 409) from None
    if diagnostic_worker_ready() is False:
        raise _error("SMTP_WORKER_UNAVAILABLE", 503)


def _smtp_ready() -> bool:
    try:
        _require_smtp()
    except HTTPException:
        return False
    return True


def _render(report: dict[str, Any], kind: str, locale: str) -> tuple[str, str, str]:
    # The same server-rendered fixed template is returned and queued.
    from fortiwatch.report_mail_template import render_report_mail

    products = report.pop("_notification_products")
    uncertain = report.pop("_notification_uncertain_count")
    if kind == "notification":
        # Explicit aggregate allowlist: no internal workflow or per-device rows in notification HTML/plain.
        report = {
            key: value
            for key, value in report.items()
            if key
            in {
                "title",
                "advisory_id",
                "cves",
                "vendor",
                "source_url",
                "source_context",
                "severity",
                "cvss_base_score",
                "kev_matches",
                "kev_label",
                "published",
                "as_of",
                "asset_count",
                "customer_count",
                "customer",
                "revision",
            }
        } | {
            "affected_products": products[:12],
            "affected_products_omitted": max(0, len(products) - 12),
            "affected_devices_omitted": sum(item["count"] for item in products[12:]),
            "customer_uncertain_count": uncertain,
            "counts": {"affected_firmware": sum(item["count"] for item in products)},
        }
    result = render_report_mail(report, kind, locale)
    subject, plain, html = (result[key] for key in ("subject", "plain", "html"))
    if (
        not all(isinstance(value, str) for value in (subject, plain, html))
        or not 1 <= len(subject) <= 160
        or any(ord(char) < 32 or ord(char) == 127 for char in subject)
        or max(len(plain.encode()), len(html.encode())) > MAX_BODY_BYTES
    ):
        raise _error("REPORT_TOO_LARGE", 413)
    return subject, plain, html


def _preview_html(html: str) -> str:
    # CID inside HTML is meaningful to SMTP clients. Use identical packaged
    # bytes in the browser preview without a network request.
    if "cid:beacon-wordmark" in html:
        logo = Path(__file__).with_name("assets") / "beacon-wordmark.png"
        data = base64.b64encode(logo.read_bytes()).decode()
        return html.replace('src="cid:beacon-wordmark"', f'src="data:image/png;base64,{data}"')
    return html


def _response(data: dict[str, object], status: int = 200) -> JSONResponse:
    return JSONResponse(data, status_code=status, headers={"Cache-Control": "no-store"})


async def _bounded_body(request: Request) -> bytes:
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > _MAX_REQUEST:
            raise _error("INVALID_REPORT_MAIL", 413)
        raw.extend(chunk)
    return bytes(raw)


async def _body(request: Request) -> dict[str, Any]:
    try:
        if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/json":
            raise ValueError
        raw = await _bounded_body(request)
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError
        return data
    except (ValueError, RecursionError):
        raise _error("INVALID_REPORT_MAIL") from None


def install_routes(
    app: FastAPI,
    engine: Engine,
    request_scope: Callable[..., tuple[TrustedPrincipal, UUID]],
    session_digest: Callable[[Request], str | None],
) -> None:
    def principal_for(request: Request, *, write: bool = False) -> tuple[TrustedPrincipal, UUID, str]:
        principal, tenant = request_scope(request, write=write)
        session = session_digest(request)
        if session is None:  # no delivery from development-only/static demo auth
            raise PermissionError("authenticated browser session required")
        return principal, tenant, session

    @app.get(PATH + "/recipients")
    def recipients(
        request: Request, customer_id: UUID | None = None, purpose: str = "report"
    ) -> JSONResponse:
        if purpose not in {"report", "notification"}:
            raise _error("INVALID_REPORT_MAIL")
        principal, tenant, session = principal_for(request)
        with engine.begin() as conn:
            _scope(conn, principal, customer_id or tenant)
            _check_session(conn, principal, session, [customer_id or tenant])
            options = []
            if customer_id is None or purpose == "notification":
                rows = conn.execute(
                    text(
                        "SELECT * FROM public.report_mail_account_options(:actor,:session,"
                        "ARRAY[CAST(:tenant AS uuid)],:notify)"
                    ),
                    {
                        "actor": principal.id,
                        "session": session,
                        "tenant": customer_id or tenant,
                        "notify": purpose == "notification",
                    },
                ).mappings()
                options += [
                    {"kind": "account", "id": str(r["id"]), "name": r["name"], "email_masked": r["masked"]}
                    for r in rows
                ]
            if customer_id is not None:
                rows = conn.execute(
                    text("""
                    SELECT id,name,email FROM external_notification_contacts WHERE tenant_id=:tenant
                    AND verified_at IS NOT NULL ORDER BY name,id LIMIT 100
                """),
                    {"tenant": customer_id},
                ).mappings()
                options += [
                    {
                        "kind": "contact",
                        "id": str(r["id"]),
                        "name": r["name"],
                        "email_masked": r["email"][:1] + "•••@" + r["email"].rsplit("@", 1)[1],
                    }
                    for r in rows
                ]
            return _response({"items": options, "smtp_ready": _smtp_ready()})

    @app.post(PATH + "/preview")
    async def preview(request: Request) -> JSONResponse:
        principal, tenant, session = principal_for(request, write=True)
        data = await _body(request)
        kind, vendor, advisory, customer, locale = _check_data(data, request.query_params.get("area"))
        _require_smtp()
        report, ids, digest = _fetch_report(engine, principal, vendor, advisory, customer)
        subject, plain, html = _render(report, kind, locale)
        batch = uuid4() if kind == "notification" else None
        selections = data["recipients"] if batch else [data.get("recipient")]
        with engine.begin() as conn:
            _scope(conn, principal, tenant, report=False)
            resolved = [
                _address(conn, principal, session, ids, kind, customer, selection) for selection in selections
            ]
            if len({item[0].casefold() for item in resolved}) != len(resolved):
                raise _error("REPORT_MAIL_DUPLICATE_RECIPIENT")
            _scope(conn, principal, tenant, report=False)
            _rate(conn, principal, session, ids, False, len(resolved))
            expires = conn.scalar(text("SELECT clock_timestamp()+interval '10 minutes'"))
            items = []
            for recipient, contact, version, account in resolved:
                key = uuid4()
                conn.execute(
                    text("""
                    INSERT INTO report_mail_jobs(tenant_id,id,actor_id,session_hash,scope_ids,kind,batch_id,
                      customer_id,locale,vendor,advisory_id,revision,snapshot_digest,recipient,
                      contact_id,contact_version,account_id,subject,plain,html,expires_at)
                    VALUES(:tenant,:id,:actor,:session,:scope,:kind,:batch,:customer,:locale,:vendor,:advisory,
                      :revision,:digest,:recipient,:contact,:version,:account,:subject,:plain,:html,:expires)
                """).bindparams(bindparam("scope", type_=ARRAY(PGUUID(as_uuid=True)))),
                    {
                        "tenant": tenant,
                        "id": key,
                        "actor": principal.id,
                        "session": session,
                        "scope": ids,
                        "kind": kind,
                        "batch": batch,
                        "customer": customer,
                        "locale": locale,
                        "vendor": vendor,
                        "advisory": advisory,
                        "revision": report["revision"],
                        "digest": digest,
                        "recipient": recipient,
                        "contact": contact,
                        "version": version,
                        "account": account,
                        "subject": subject,
                        "plain": plain,
                        "html": html,
                        "expires": expires,
                    },
                )
                items.append({"id": str(key), "status": "PREVIEW", "recipient": recipient})
        payload = {
            "subject": subject,
            "html": _preview_html(html),
            "plain": plain,
            "expires_at": expires.isoformat(),
        }
        return _response(payload | ({"batch_id": str(batch), "items": items} if batch else items[0]))

    @app.post(PATH + "/batch-send")
    async def enqueue_batch(request: Request) -> JSONResponse:
        principal, tenant, session = principal_for(request, write=True)
        data = await _body(request)
        if set(data) != {"batch_id"}:
            raise _error("INVALID_REPORT_MAIL")
        batch = _identifier(data["batch_id"])
        parameters = {"tenant": tenant, "actor": principal.id, "batch": batch}

        def current_jobs(conn: Connection, *, lock: bool = False) -> Sequence[RowMapping]:
            query = """SELECT q.id,q.status,q.session_hash,q.vendor,q.advisory_id,q.customer_id,
                      q.snapshot_digest,
                      q.queued_at,public.report_mail_ready(q) AS ready FROM report_mail_jobs q
                      WHERE q.tenant_id=:tenant AND q.actor_id=:actor AND q.batch_id=:batch ORDER BY q.id"""
            return conn.execute(text(query + (" FOR UPDATE" if lock else "")), parameters).mappings().all()

        def verify(rows: Sequence[RowMapping]) -> bool:
            if not 1 <= len(rows) <= 10:
                raise _error("REPORT_MAIL_NOT_FOUND", 404)
            if all(row["queued_at"] is not None for row in rows):
                return False
            if (
                not all(
                    row["status"] == "PREVIEW" and row["session_hash"] == session and row["ready"]
                    for row in rows
                )
                or len({row["snapshot_digest"] for row in rows}) != 1
            ):
                raise _error("REPORT_MAIL_PREVIEW_CHANGED", 409)
            return True

        def statuses(rows: Sequence[RowMapping]) -> dict[str, object]:
            return {"items": [{"id": str(row["id"]), "status": row["status"]} for row in rows]}

        with engine.begin() as conn:
            _scope(conn, principal, tenant, report=False)
            jobs = current_jobs(conn)
            if not verify(jobs):
                return _response(statuses(jobs), 202)
            job = jobs[0]
        _require_smtp()
        _, ids, digest = _fetch_report(
            engine, principal, job["vendor"], job["advisory_id"], job["customer_id"]
        )
        if digest != job["snapshot_digest"]:
            raise _error("REPORT_MAIL_PREVIEW_CHANGED", 409)
        with engine.begin() as conn:
            _scope(conn, principal, tenant, report=False)
            jobs = current_jobs(conn, lock=True)
            if not verify(jobs):
                return _response(statuses(jobs), 202)
            _rate(conn, principal, session, ids, True, len(jobs))
            conn.execute(
                text("""
                UPDATE report_mail_jobs SET status='PENDING',queued_at=clock_timestamp(),
                  next_attempt_at=clock_timestamp()
                  WHERE tenant_id=:tenant AND actor_id=:actor AND batch_id=:batch
            """),
                parameters,
            )
            for row in jobs:
                record_audit(conn, tenant, principal.id, "REPORT_MAIL_QUEUED", row["id"])
        return _response({"items": [{"id": str(row["id"]), "status": "PENDING"} for row in jobs]}, 202)

    @app.post(PATH + "/{key}/send")
    async def enqueue(key: UUID, request: Request) -> JSONResponse:
        principal, tenant, session = principal_for(request, write=True)
        # No client-supplied recipient, body, or locale is ever accepted on send.
        raw = await _bounded_body(request)
        if raw:
            try:
                if json.loads(raw) != {}:
                    raise ValueError
            except (ValueError, RecursionError):
                raise _error("INVALID_REPORT_MAIL") from None
        with engine.begin() as conn:
            _scope(conn, principal, tenant, report=False)
            job = (
                conn.execute(
                    text("""
                SELECT * FROM report_mail_jobs WHERE tenant_id=:tenant AND actor_id=:actor AND id=:id
            """),
                    {"tenant": tenant, "actor": principal.id, "id": key},
                )
                .mappings()
                .one_or_none()
            )
            if job is None:
                raise _error("REPORT_MAIL_NOT_FOUND", 404)
            if job["batch_id"] is not None:
                raise _error("INVALID_REPORT_MAIL")
            if job["status"] != "PREVIEW":
                return _response({"id": str(key), "status": job["status"]}, 202)
            if job["session_hash"] != session:
                raise PermissionError("preview belongs to another session")
            if not conn.scalar(
                text(
                    "SELECT expires_at>clock_timestamp() FROM report_mail_jobs WHERE "
                    "tenant_id=:tenant AND id=:id"
                ),
                {"tenant": tenant, "id": key},
            ):
                raise _error("REPORT_MAIL_PREVIEW_EXPIRED", 409)
        _require_smtp()
        _, ids, digest = _fetch_report(
            engine, principal, job["vendor"], job["advisory_id"], job["customer_id"]
        )
        if digest != job["snapshot_digest"]:
            raise _error("REPORT_MAIL_PREVIEW_CHANGED", 409)
        with engine.begin() as conn:
            _scope(conn, principal, tenant, report=False)
            current = (
                conn.execute(
                    text("""
                SELECT q.status,q.session_hash,public.report_mail_ready(q) AS ready
                 FROM report_mail_jobs q WHERE q.tenant_id=:tenant AND q.actor_id=:actor AND q.id=:id
                 FOR UPDATE
            """),
                    {"tenant": tenant, "actor": principal.id, "id": key},
                )
                .mappings()
                .one_or_none()
            )
            if current is None:
                raise _error("REPORT_MAIL_NOT_FOUND", 404)
            if current["status"] != "PREVIEW":
                return _response({"id": str(key), "status": current["status"]}, 202)
            if current["session_hash"] != session or not current["ready"]:
                raise _error("REPORT_MAIL_PREVIEW_CHANGED", 409)
            _rate(conn, principal, session, ids, True)
            conn.execute(
                text("""
                UPDATE report_mail_jobs SET status='PENDING',queued_at=clock_timestamp(),
                  next_attempt_at=clock_timestamp() WHERE tenant_id=:tenant AND id=:id
            """),
                {"tenant": tenant, "id": key},
            )
            record_audit(conn, tenant, principal.id, "REPORT_MAIL_QUEUED", key)
        return _response({"id": str(key), "status": "PENDING"}, 202)

    @app.get(PATH + "/{key}")
    def status(key: UUID, request: Request) -> JSONResponse:
        principal, tenant, session = principal_for(request)
        with engine.begin() as conn:
            _scope(conn, principal, tenant, report=False)
            row = (
                conn.execute(
                    text("""
                SELECT status,scope_ids FROM report_mail_jobs
                 WHERE tenant_id=:tenant AND actor_id=:actor AND id=:id
            """),
                    {"tenant": tenant, "actor": principal.id, "id": key},
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                raise _error("REPORT_MAIL_NOT_FOUND", 404)
            _check_session(conn, principal, session, row["scope_ids"])
            return _response({"id": str(key), "status": row["status"]})


def deliver_report_mail_one(
    engine: Engine, settings: SMTPSettings | None, sender: Callable[..., None] = send_text
) -> str | None:
    if settings is None:
        # Even with delivery disabled, never retain an expired address/body.
        with engine.begin() as conn:
            conn.execute(text("SELECT public.prune_report_mail()"))
        return None
    with engine.begin() as conn:
        job = conn.execute(text("SELECT * FROM public.claim_report_mail()")).one_or_none()
    if job is None:
        return None
    try:
        sender(
            settings,
            recipients=[job.address],
            subject=job.subject,
            body=job.plain,
            html_body=job.html,
            message_id=job.id,
        )
        result = "ACCEPTED"
    except SMTPDeliveryError as exc:
        result = {"temporary": "TEMPORARY", "permanent": "FAILED", "uncertain": "UNCERTAIN"}[exc.outcome]
    except Exception:  # noqa: BLE001 - ambiguous result, never replay
        result = "UNCERTAIN"
    with engine.begin() as conn:
        return cast(str | None, conn.scalar(
            text("SELECT public.finish_report_mail(:tenant,:id,:attempt,:result)"),
            {"tenant": job.tenant_id, "id": job.id, "attempt": job.attempt, "result": result},
        ))
