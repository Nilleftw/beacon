"""Own-mailbox notifications for newly published advisories with confirmed inventory impact."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from urllib.parse import quote
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request, Response
from sqlalchemy import Connection, Engine, text

from beacon.advisory_metadata import SEVERITY_RANK
from beacon.feature_permissions import account_features
from beacon.findings import list_findings
from beacon.inventory import TrustedPrincipal, authorize
from beacon.local_recovery import _validate_origin
from beacon.mail_templates import render_email
from beacon.smtp_delivery import SMTPDeliveryError, SMTPSettings, send_text, valid_mailbox
from beacon.windows import max_age_setting

PATH = "/api/account/advisory-subscription"
VENDORS = {
    "fortinet": "Fortinet", "cisco": "Cisco", "microsoft": "Windows Server",
    "juniper": "Juniper", "palo_alto": "Palo Alto Networks", "ubiquiti": "Ubiquiti",
    "mikrotik": "MikroTik", "hpe": "HPE Aruba", "netgate": "Netgate",
}
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
MAX_MATCHES = 10_000


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _entra_action(conn: Connection, principal: TrustedPrincipal, operation: str,
                  value: str | None = None, vendors: list[str] | None = None) -> dict[str, Any]:
    result = conn.scalar(text("""
        SELECT public.entra_advisory_action(:person,:session,:operation,:value,:choices)
    """), {"person": principal.id, "session": principal.entra_session_hash,
           "operation": operation, "value": value, "choices": sorted(set(vendors or []))})
    if result is None:
        raise ValueError("Invalid or expired mailbox request")
    return cast(dict[str, Any], result)


SCOPE_GRANTS = (
    "EXECUTE ON FUNCTION public.personal_scope_status(uuid,text)",
    "EXECUTE ON FUNCTION public.configure_personal_scope(uuid,text,text,uuid[])",
)


def _scope_status(conn: Connection, principal: TrustedPrincipal) -> dict[str, Any]:
    value = conn.scalar(text("SELECT public.personal_scope_status(:person,:session)"),
                        {"person": principal.id, "session": principal.entra_session_hash})
    return cast(dict[str, Any], value)


def _scope_fields(body: dict[str, Any]) -> tuple[str | None, list[UUID] | None]:
    if not ({"scope", "customer_ids"} & body.keys()):
        return None, None
    scope = body.get("scope")
    values = body.get("customer_ids")
    if (scope not in ("all", "customers") or not isinstance(values, list) or len(values) > 500
            or any(not isinstance(item, str) for item in values)):
        raise ValueError("Invalid customer scope")
    ids = sorted({UUID(item) for item in values})
    if len(ids) != len(values) or (scope == "all" and ids) or (scope == "customers" and not ids):
        raise ValueError("Invalid customer scope")
    return cast(str, scope), ids


def subscription_status(conn: Connection, principal: TrustedPrincipal) -> dict[str, Any]:
    empty = {
        "available": False,
        "reason": "ENTRA_NOT_SUPPORTED",
        "email_masked": None,
        "enabled": False,
        "vendors": [],
        "last_result": None,
        "scope": "all", "customer_ids": [], "customers": [],
    }
    if principal.entra_session_hash is not None:
        try:
            status = _entra_action(conn, principal, "status")
            if status.get("reason") == "ENTRA_APPROVAL":
                status["reason"] = "ENTRA_SYNC_REQUIRED"
        except ValueError:
            return {**empty, "reason": "ENTRA_SIGN_IN"}
        try:
            _validate_origin(os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", ""))
        except ValueError:
            status.update(available=False, reason="ORIGIN_REQUIRED")
        status.update(_scope_status(conn, principal))
        return status
    status = cast(
        dict[str, Any],
        conn.scalar(text("SELECT public.personal_advisory_status(:person)"), {"person": principal.id}),
    )
    features = account_features(conn, principal.id)
    if features is not None and not (features.legacy_read or "advisories_read" in features.permissions):
        status.update(available=False, reason="NO_ADVISORY_ACCESS", enabled=False)
    try:
        _validate_origin(os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", ""))
    except ValueError:
        if status["available"]:
            status.update(available=False, reason="ORIGIN_REQUIRED")
    status.update(_scope_status(conn, principal))
    return status


def configure_subscription(
    conn: Connection, principal: TrustedPrincipal, enabled: bool, vendors: list[str],
    verification: str | None = None, *, scope: str | None = None, customer_ids: list[UUID] | None = None,
) -> dict[str, Any]:
    status = subscription_status(conn, principal)
    if enabled and not status["available"]:
        raise ValueError("Verified authorized mailbox required")
    if principal.entra_session_hash is not None:
        _entra_action(conn, principal, "enable" if enabled else "disable", verification, vendors=vendors)
    else:
        ok = conn.scalar(
            text("SELECT public.configure_personal_advisory_subscription(:person,:enabled,:vendors)"),
            {"person": principal.id, "enabled": enabled, "vendors": sorted(set(vendors))},
        )
        if not ok:
            raise ValueError("Invalid subscription")
    if scope is not None:
        # Consent/state update and scope selection share one transaction.
        ok = conn.scalar(
            text("SELECT public.configure_personal_scope(:person,:session,:scope,CAST(:ids AS uuid[]))"),
            {"person": principal.id, "session": principal.entra_session_hash,
             "scope": scope, "ids": customer_ids},
        )
        if not ok and enabled:
            raise ValueError("Invalid or unauthorized customer scope")
    return subscription_status(conn, principal)



def _matched_mail_rating(row: dict[str, Any], exact_cves: set[str]) -> dict[str, str | float | None]:
    """Highest exact matched rating; a numeric value requires agreement for every CVE."""
    ratings = [entry for entry in row.get("matched_cvss_scores", [])
               if entry.get("cve") in exact_cves and entry.get("severity") in SEVERITY_RANK]
    grades = {entry["severity"] for entry in ratings}
    grade = max(grades, key=SEVERITY_RANK.__getitem__) if grades else None
    numeric = [entry.get("score") for entry in ratings]
    score = None
    if (len(grades) == 1 and exact_cves and {entry["cve"] for entry in ratings} == exact_cves
            and all(isinstance(value, (int, float)) and 0 <= value <= 10 for value in numeric)
            and len(set(numeric)) == 1):
        score = float(numeric[0])
    return {"mail_severity": grade, "mail_score": score}


def _matched_mail_context(row: dict[str, Any], exact_cves: set[str]) -> dict[str, object]:
    from beacon.finding_alerts import _external_alert_context

    context = _external_alert_context(row, sorted(exact_cves))
    details = cast(dict[str, dict[str, object]], context["cve_details"])
    # No installed versions or other inventory fields in this personal digest.
    return {
        "mail_title": context["advisory_title"],
        "mail_product": context["matched_product"],
        "mail_context": [{"cve": cve, "description": detail["description"]}
                         for cve, detail in sorted(details.items()) if detail["description"]][:2],
    }

def _customer_evidence(
    engine: Engine, principal: TrustedPrincipal, tenant: Any, vendor: str, advisory: str
) -> tuple[list[dict[str, Any]], set[str]]:
    items: list[dict[str, Any]] = []
    cves: set[str] = set()
    with engine.begin() as conn:
        authorize(conn, principal, tenant)
        checked_at = datetime.now(UTC)
        expires = checked_at + timedelta(days=7)
        if vendor == "microsoft":
            latest_source = conn.scalar(
                text("""
                SELECT completed_at FROM ingestion_runs WHERE source='MSRC' AND status='COMPLETE'
                ORDER BY completed_at DESC,id DESC LIMIT 1
            """)
            )
            if latest_source is None:
                return [], set()
            expires = min(expires, latest_source + max_age_setting("BEACON_MSRC_MAX_AGE_DAYS"))
        for offset in range(0, MAX_MATCHES + 1, 100):
            rows = list_findings(
                engine,
                principal,
                tenant,
                limit=100,
                offset=offset,
                match_state="AFFECTED",
                vendor=vendor,
                advisory_id=advisory,
                connection=conn,
            )
            if not rows:
                break
            eligible = [row for row in rows if not row["evaluation_stale"] and not row["retired_at"]]
            if eligible:
                snapshots = {
                    row["id"]: dict(row)
                    for row in conn.execute(
                        text("""
                    SELECT a.id,encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex') AS asset_snapshot,
                      (SELECT w.id::text FROM workflow_events w
                       WHERE w.tenant_id=a.tenant_id AND w.asset_id=a.id AND w.vendor=:vendor
                         AND w.vendor_advisory_id=:advisory
                       ORDER BY w.created_at DESC,w.id DESC LIMIT 1) AS work_id
                    FROM assets a WHERE a.tenant_id=:tenant AND a.id=ANY(:ids)
                """),
                        {
                            "tenant": tenant,
                            "vendor": vendor,
                            "advisory": advisory,
                            "ids": [row["asset_id"] for row in eligible],
                        },
                    ).mappings()
                }
                for row in eligible:
                    exact_cves = {
                        cve for cve in cast(list[str], row.get("matched_cves", [])) if CVE.fullmatch(cve)
                    }
                    asset_id = row["asset_id"]
                    snapshot = snapshots.get(asset_id)
                    if snapshot is None:
                        continue
                    item_expires = expires
                    if vendor == "microsoft":
                        item_expires = min(
                            expires,
                            cast(datetime, row["last_verified_at"])
                            + max_age_setting("BEACON_WINDOWS_OBSERVATION_MAX_AGE_DAYS"),
                        )
                    if item_expires <= checked_at:
                        continue
                    cves.update(exact_cves)
                    matched_ratings = cast(list[dict[str, Any]], row.get("matched_cvss_scores", []))
                    items.append(
                        {
                            "asset": str(asset_id),
                            "revision": row["latest_revision_sha256"],
                            "fingerprint": row["latest_asset_fingerprint"],
                            "asset_snapshot": snapshot["asset_snapshot"],
                            "work_id": snapshot["work_id"],
                            "expires": item_expires.isoformat(),
                            "checked_at": checked_at.isoformat(),
                            "mail_cves": sorted(exact_cves),
                            "mail_critical_cves": sorted({r["cve"] for r in matched_ratings
                                if r.get("cve") in exact_cves and r.get("severity") == "CRITICAL"}),
                            "mail_high_cves": sorted({r["cve"] for r in matched_ratings
                                if r.get("cve") in exact_cves and r.get("severity") == "HIGH"}),
                            "mail_ratings": [{"cve": r["cve"], "severity": r["severity"]}
                                for r in matched_ratings
                                if r.get("cve") in exact_cves and r.get("severity") in SEVERITY_RANK],
                            **_matched_mail_rating(row, exact_cves),
                            **_matched_mail_context(row, exact_cves),
                        }
                    )
            if len(rows) < 100:
                return items, cves
        if len(items) >= MAX_MATCHES:
            raise ValueError("Advisory exceeds safe digest evidence bound")
    return items, cves


def stage_personal_advisories(engine: Engine, principal: TrustedPrincipal, tenant_ids: Iterable[Any]) -> int:
    """One bounded global pass, using all active customers visible to the evaluator."""
    with engine.begin() as conn:
        candidates = (
            conn.execute(text("SELECT * FROM public.personal_advisory_candidates()")).mappings().all()
        )
    total = 0
    tenants = tuple(tenant_ids)
    for candidate in candidates:
        groups: list[dict[str, Any]] = []
        cves: set[str] = set()
        count = 0
        try:
            for tenant in tenants:
                items, found = _customer_evidence(
                    engine, principal, tenant, candidate["vendor"], candidate["advisory_id"]
                )
                count += len(items)
                if count > MAX_MATCHES:
                    raise ValueError("Advisory exceeds safe digest evidence bound")
                if items:
                    groups.append({"tenant": str(tenant), "items": items})
                    cves.update(found)
        except (PermissionError, ValueError):
            # Do not publish partial aggregate counts when a customer cannot be read.
            continue
        if not groups or not cves:
            continue
        with engine.begin() as conn:
            total += int(
                conn.scalar(
                    text("""
                SELECT public.enqueue_personal_advisory(:vendor,:advisory,:cves,CAST(:snapshot AS jsonb))
            """),
                    {
                        "vendor": candidate["vendor"],
                        "advisory": candidate["advisory_id"],
                        "cves": sorted(cves),
                        "snapshot": json.dumps(groups),
                    },
                )
                or 0
            )
    return total


def deliver_entra_code_one(engine: Engine, settings: SMTPSettings | None, origin: str,
                           sender: Callable[..., None] = send_text) -> str | None:
    if settings is None:
        return None
    try:
        _validate_origin(origin)
    except ValueError:
        return None
    code = secrets.token_hex(16)
    with engine.begin() as conn:
        address = conn.scalar(text("SELECT address FROM public.claim_entra_advisory_code(:digest)"),
                              {"digest": _digest(code)})
    if address is None:
        return None
    title = "Verify your advisory email"
    paragraphs = ["Sign in to Beacon and enter this code in Settings → Notifications → My notifications.",
                  code, "The code expires 10 minutes after your request. Never share it.",
                  "If you did not request this code, ignore this email."]
    try:
        sender(settings, recipients=[address], subject=f"Beacon: {title}", body="\n\n".join(paragraphs),
               html_body=render_email(title, paragraphs))
    except Exception:  # noqa: BLE001 - never replay a verification after uncertain acceptance
        return "UNCERTAIN"
    return "ACCEPTED"


def deliver_personal_advisory_one(
    engine: Engine,
    settings: SMTPSettings | None,
    origin: str,
    sender: Callable[..., None] = send_text,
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
            text("SELECT * FROM public.claim_personal_advisory(:digest)"), {"digest": _digest(token)}
        ).one_or_none()
    if job is None:
        return None
    paragraphs: list[str] = []
    plain: list[str] = []
    links: dict[int, tuple[str, str]] = {}
    pills: dict[int, tuple[str, float | None, bool, str]] = {}
    for advisory in job.advisories:
        vendor = VENDORS.get(advisory["vendor"], advisory["vendor"])
        cves = advisory["cves"]
        identifier = str(advisory["id"])
        distinct_id = identifier if identifier not in cves else ""
        label = f"{vendor} — {distinct_id}" if distinct_id else vendor
        if cves:
            label = f"{cves[0]}: {label}"
            if len(cves) > 1:
                label += f" ({', '.join(cves[1:])})"
        elif not distinct_id:
            label += f" — {identifier}"
        paragraphs.append(label)
        plain.append(label)
        severity = advisory.get("severity", "Unscored")
        if severity not in {"Critical", "High", "Medium", "Low", "None", "Unscored"}:
            severity = "Unscored"
        raw_score = advisory.get("cvss_base_score")
        score = (float(raw_score) if severity != "Unscored" and isinstance(raw_score, (int, float))
                 and 0 <= raw_score <= 10 else None)
        kev = sorted(set(advisory.get("kev_cves", [])) & set(cves))
        note = ", ".join(kev) if kev and set(kev) != set(cves) else ""
        pills[len(paragraphs) - 1] = (severity, score, bool(kev), note)
        plain.append("Highest matched severity: " + severity + (f" {score:.1f}" if score is not None else "")
                     + (" · KEV" + (f": {note}" if note else "") if kev else ""))
        source_title = advisory.get("title")
        if isinstance(source_title, str) and source_title:
            paragraphs.append(source_title)
            plain.append(source_title)
        for context in advisory.get("source_context", []):
            description = context.get("description")
            if isinstance(description, str) and description:
                line = f"{context['cve']}: {description}" if len(cves) > 1 else description
                paragraphs.append(line)
                plain.append(line)
        products = advisory.get("products", [])
        if products:
            line = "Affected products: " + ", ".join(products)
            paragraphs.append(line)
            plain.append(line)
        customers, devices = advisory["customers"], advisory["devices"]
        count = (
            f"Confirmed affected: {customers} {'customer' if customers == 1 else 'customers'}, "
            f"{devices} {'device' if devices == 1 else 'devices'}."
        )
        assessed = (
            datetime.fromisoformat(advisory["assessed_at"]).astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
        )
        count += f" Assessed {assessed}."
        paragraphs.append(count)
        plain.append(count)
        path = quote(advisory["vendor"] + ":" + advisory["id"], safe="")
        area = "?area=servers" if advisory["vendor"] == "microsoft" else ""
        url = f"{origin}/{area}#/advisories/{path}/home"
        links[len(paragraphs) - 1] = ("Open advisory in Beacon", url)
        plain.append(f"Open advisory in Beacon: {url}")
    explanation = "Only confirmed matches are included."
    plain.append(explanation)
    unsubscribe = f"{origin}/#/advisory-subscription/unsubscribe/{token}"
    plain.append(f"Unsubscribe: {unsubscribe}")
    title = "New matched security advisories"
    html = render_email(title, paragraphs, emphasize_cve=True, paragraph_links=links,
                        footer_link=("Unsubscribe", unsubscribe),
                        footer_suffix="from vulnerability notifications.", footer_note=explanation,
                        paragraph_ratings=pills)
    # For Entra mail, request a new Graph proof for this exact claimed batch.
    # The dedicated worker has directory access; SMTP never sees those credentials.
    with engine.begin() as conn:
        sync = conn.scalar(text("SELECT public.request_personal_advisory_recheck(:batch,:destination)"),
                           {"batch": job.batch_id, "destination": job.address})
    if sync == "WAIT":
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with engine.begin() as conn:
                sync = conn.scalar(text("SELECT public.personal_advisory_recheck_status(:batch)"),
                                   {"batch": job.batch_id})
            if sync != "WAIT":
                break
            time.sleep(0.25)
    with engine.begin() as conn:
        if not conn.scalar(text("SELECT public.personal_advisory_dispatch(:batch,:destination)"),
                           {"batch": job.batch_id, "destination": job.address}):
            return None
    try:
        sender(
            settings,
            recipients=[job.address],
            subject=f"Beacon: {title}",
            body="\n\n".join(plain),
            html_body=html,
            message_id=job.batch_id,
        )
        result = "ACCEPTED"
    except SMTPDeliveryError as exc:
        result = {"temporary": "TEMPORARY", "permanent": "FAILED", "uncertain": "UNCERTAIN"}[exc.outcome]
    except Exception:  # noqa: BLE001 - ambiguous SMTP acceptance must never trigger replay
        result = "UNCERTAIN"
    with engine.begin() as conn:
        conn.execute(
            text("SELECT public.finish_personal_advisory(:id,:result)"),
            {"id": job.batch_id, "result": result},
        )
    return result


def install_routes(
    app: FastAPI,
    engine: Engine,
    request_scope: Callable[..., tuple[TrustedPrincipal, Any]],
    *,
    local_auth_mode: bool = True,
) -> None:
    @app.get(PATH)
    def get_subscription(request: Request) -> dict[str, Any]:
        principal, _ = request_scope(request)
        if not local_auth_mode:
            return {
                "available": False,
                "reason": "ENTRA_NOT_SUPPORTED",
                "email_masked": None,
                "enabled": False,
                "vendors": [],
                "last_result": None,
                "scope": "all", "customer_ids": [], "customers": [],
            }
        with engine.begin() as conn:
            return subscription_status(conn, principal)

    @app.post(PATH + "/sync")
    def request_sync(request: Request) -> dict[str, Any]:
        principal, _ = request_scope(request, write=True)
        if not local_auth_mode or principal.entra_session_hash is None:
            raise PermissionError
        try:
            _validate_origin(os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", ""))
            with engine.begin() as conn:
                return _entra_action(conn, principal, "sync") | _scope_status(conn, principal)
        except ValueError:
            raise HTTPException(422, detail={"code": "ENTRA_SYNC_UNAVAILABLE"}) from None

    @app.post(PATH + "/mailbox")
    async def mailbox(request: Request) -> dict[str, Any]:
        principal, _ = request_scope(request, write=True)
        if not local_auth_mode or principal.entra_session_hash is None:
            raise PermissionError
        try:
            _validate_origin(os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN", ""))
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > 1024:
                    raise ValueError
                raw.extend(chunk)
            data = json.loads(raw)
            if not isinstance(data, dict) or len(data) != 1:
                raise ValueError
            field, value = next(iter(data.items()))
            if not isinstance(value, str):
                raise ValueError
            if field == "email" and valid_mailbox(value):
                local, domain = value.split("@")
                action, proof = "request", local + "@" + domain.lower()
            elif field == "code" and re.fullmatch("[0-9a-f]{32}", value):
                action, proof = "verify", _digest(value)
            else:
                raise ValueError
            with engine.begin() as conn:
                return _entra_action(conn, principal, action, proof) | _scope_status(conn, principal)
        except (ValueError, RecursionError):
            raise HTTPException(422, detail={"code": "INVALID_MAILBOX_REQUEST"}) from None

    @app.put(PATH)
    async def put_subscription(request: Request) -> dict[str, Any]:
        principal, _ = request_scope(request, write=True)
        if not local_auth_mode:
            raise PermissionError("Verified local mailbox required")
        try:
            raw = await request.body()
            value = json.loads(raw) if len(raw) <= 4096 else None
            if (
                not isinstance(value, dict)
                or set(value) - {"scope", "customer_ids"} != ({"enabled", "vendors", "verification"}
                                  if principal.entra_session_hash and value.get("enabled")
                                  else {"enabled", "vendors"})
                or ("verification" in value and not isinstance(value["verification"], str))
                or type(value["enabled"]) is not bool
                or not isinstance(value["vendors"], list)
                or len(value["vendors"]) > len(VENDORS)
                or any(not isinstance(vendor, str) or vendor not in VENDORS for vendor in value["vendors"])
                or (value["enabled"] and not value["vendors"])
            ):
                raise ValueError
            scope, customer_ids = _scope_fields(value)
            with engine.begin() as conn:
                return configure_subscription(
                    conn, principal, value["enabled"], value["vendors"], value.get("verification"),
                    scope=scope, customer_ids=customer_ids,
                )
        except (ValueError, RecursionError):
            raise HTTPException(422, detail={"code": "INVALID_ADVISORY_SUBSCRIPTION"}) from None

    @app.post("/api/public/advisory-subscription/unsubscribe", status_code=204)
    async def unsubscribe(request: Request) -> Response:
        try:
            raw = await request.body()
            value = json.loads(raw) if len(raw) <= 4096 else None
            if (
                not isinstance(value, dict)
                or set(value) != {"token"}
                or not isinstance(value["token"], str)
                or not TOKEN.fullmatch(value["token"])
            ):
                raise ValueError
            with engine.begin() as conn:
                if not conn.scalar(
                    text("SELECT public.unsubscribe_personal_advisory(:digest)"),
                    {"digest": _digest(value["token"])},
                ):
                    raise ValueError
        except (ValueError, RecursionError):
            raise HTTPException(422, detail={"code": "INVALID_NOTIFICATION_LINK"}) from None
        return Response(
            status_code=204, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
        )
