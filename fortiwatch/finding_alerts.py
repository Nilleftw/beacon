"""Opt-in digests based on the same current finding evidence shown in Beacon."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, text

from fortiwatch.findings import list_findings
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.mail_templates import render_email
from fortiwatch.smtp_delivery import SMTPDeliveryError, SMTPSettings, send_text
from fortiwatch.windows import max_age_setting
from fortiwatch.workflow_status import COMPLETED_DECISIONS


def alert_settings(conn: Connection, tenant: UUID) -> dict[str, object]:
    options = [
        dict(row)
        for row in conn.execute(
            text("SELECT principal_id,name FROM public.finding_alert_options()")
        ).mappings()
    ]
    subscription = (
        conn.execute(
            text("""
        SELECT s.recipient_id,s.enabled,s.critical,s.kev,
          EXISTS(SELECT 1 FROM public.finding_alert_options() r
                 WHERE r.principal_id=s.recipient_id AND r.verified_at=s.verified_at) AS recipient_valid
        FROM finding_alert_subscriptions s WHERE tenant_id=:tenant
    """),
            {"tenant": tenant},
        )
        .mappings()
        .one_or_none()
    )
    last = (
        conn.execute(
            text("""
        SELECT status,created_at,completed_at FROM finding_alert_jobs
        WHERE tenant_id=:tenant AND contact_id IS NULL ORDER BY created_at DESC LIMIT 1
    """),
            {"tenant": tenant},
        )
        .mappings()
        .one_or_none()
    )
    return {
        "recipients": options,
        "subscription": dict(subscription) if subscription else None,
        "last_result": dict(last) if last else None,
    }


def configure_alerts(
    conn: Connection, tenant: UUID, recipient: UUID | None, *, enabled: bool, critical: bool, kev: bool
) -> None:
    if not enabled:
        conn.execute(
            text("""
            UPDATE finding_alert_subscriptions SET enabled=false WHERE tenant_id=:tenant
        """),
            {"tenant": tenant},
        )
        return
    if not (critical or kev) or recipient is None:
        raise ValueError("Select recipient and priority")
    verified = conn.scalar(
        text("""
        SELECT verified_at FROM public.finding_alert_options() WHERE principal_id=:recipient
    """),
        {"recipient": recipient},
    )
    if verified is None:
        raise ValueError("Recipient not eligible")
    conn.execute(
        text("""
        INSERT INTO finding_alert_subscriptions AS s
          (tenant_id,generation,recipient_id,verified_at,enabled,critical,kev)
        VALUES (:tenant,:generation,:recipient,:verified,true,:critical,:kev)
        ON CONFLICT (tenant_id) DO UPDATE SET generation=EXCLUDED.generation,
          recipient_id=EXCLUDED.recipient_id,verified_at=EXCLUDED.verified_at,enabled=true,
          critical=EXCLUDED.critical,kev=EXCLUDED.kev,
          enabled_at=clock_timestamp(),next_digest_at=clock_timestamp()
        WHERE NOT s.enabled OR s.recipient_id<>EXCLUDED.recipient_id OR
          s.verified_at<>EXCLUDED.verified_at OR s.critical<>EXCLUDED.critical OR s.kev<>EXCLUDED.kev
    """),
        {
            "tenant": tenant,
            "generation": uuid4(),
            "recipient": recipient,
            "verified": verified,
            "critical": critical,
            "kev": kev,
        },
    )


def stage_digest(engine: Engine, principal: TrustedPrincipal, tenant: UUID) -> int:
    with engine.begin() as conn:
        authorize(conn, principal, tenant)
        sub = (
            conn.execute(
                text("""
            SELECT s.* FROM finding_alert_subscriptions s
            WHERE tenant_id=:tenant AND enabled AND next_digest_at<=clock_timestamp()
            AND EXISTS(SELECT 1 FROM public.finding_alert_options() r
                       WHERE r.principal_id=s.recipient_id AND r.verified_at=s.verified_at)
            FOR UPDATE SKIP LOCKED
        """),
                {"tenant": tenant},
            )
            .mappings()
            .one_or_none()
        )
        count = _stage_subscription(engine, conn, principal, tenant, dict(sub), None) if sub else 0
        contacts = (
            conn.execute(
                text("""
            SELECT c.* FROM external_notification_contacts c WHERE c.tenant_id=:tenant
              AND c.enabled AND c.verified_at IS NOT NULL AND c.next_digest_at<=clock_timestamp()
            ORDER BY c.next_digest_at,c.id LIMIT 5 FOR UPDATE SKIP LOCKED
        """),
                {"tenant": tenant},
            )
            .mappings()
            .all()
        )
        for contact in contacts:
            count += _stage_subscription(engine, conn, principal, tenant, dict(contact), contact["id"])
        return count


def _stage_subscription(
    engine: Engine,
    conn: Connection,
    principal: TrustedPrincipal,
    tenant: UUID,
    sub: Mapping[str, object],
    contact_id: UUID | None,
) -> int:
    prefix = f"contact:{contact_id}:" if contact_id is not None else ""
    # A stable per-customer device identity prevents duplicate mail on reimport.
    # No inventory identifier leaves the application database.
    snapshot = conn.scalar(
        text("""
        SELECT sha256 FROM kev_snapshots ORDER BY released_at DESC,imported_at DESC,sha256 DESC LIMIT 1
    """)
    )
    scan_key = (snapshot or "none") if sub["kev"] else "disabled"
    events = (
        conn.execute(
            text("""
        SELECT o.*,encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex') AS asset_snapshot,
          COALESCE(a.external_id,a.site_id::text||':'||lower(a.hostname)) AS device_key,
          (SELECT w.id::text FROM workflow_events w
           WHERE w.tenant_id=o.tenant_id AND w.asset_id=o.asset_id AND w.vendor=o.vendor
             AND w.vendor_advisory_id=o.vendor_advisory_id
           ORDER BY w.created_at DESC,w.id DESC LIMIT 1) AS work_id
        FROM notification_outbox o JOIN assets a ON a.tenant_id=o.tenant_id AND a.id=o.asset_id
        WHERE o.tenant_id=:tenant AND o.event_type='NEW_AFFECTED'
          AND o.created_at>=:enabled_at AND o.created_at>=clock_timestamp()-interval '7 days'
          AND NOT EXISTS(SELECT 1 FROM finding_alert_seen s WHERE s.tenant_id=o.tenant_id
                         AND s.identity IN (:prefix||'event:'||o.id::text,
                                            :prefix||'scan:'||o.id::text||':'||:scan_key))
        ORDER BY o.created_at,o.id LIMIT 100
    """),
            {"tenant": tenant, "enabled_at": sub["enabled_at"], "scan_key": scan_key, "prefix": prefix},
        )
        .mappings()
        .all()
    )
    items: list[dict[str, object]] = []
    for event in events:
        if len(items) == 25:
            break

        def mark(identity: str) -> bool:
            return (
                conn.scalar(
                    text("""
                INSERT INTO finding_alert_seen(tenant_id,identity) VALUES (:tenant,:identity)
                ON CONFLICT DO NOTHING RETURNING identity
            """),
                    {"tenant": tenant, "identity": prefix + identity},
                )
                is not None
            )

        if not mark("scan:" + str(event["id"]) + ":" + scan_key):
            continue
        rows = list_findings(
            engine,
            principal,
            tenant,
            limit=1,
            asset_id=event["asset_id"],
            vendor=event["vendor"],
            advisory_id=event["vendor_advisory_id"],
            connection=conn,
        )
        if not rows:
            continue
        row = rows[0]
        if (
            row["match_state"] != "AFFECTED"
            or row["evaluation_stale"]
            or row["retired_at"]
            or row["workflow_state"] in COMPLETED_DECISIONS
            or row["latest_revision_sha256"] != event["revision_sha256"]
            or row["latest_asset_fingerprint"] != event["asset_fingerprint"]
        ):
            continue
        critical_cves = {
            score["cve"]
            for score in cast(list[dict[str, str]], row.get("matched_cvss_scores", []))
            if sub["critical"] and score["severity"].upper() == "CRITICAL"
        }
        kev_cves = {
            entry["cve"] for entry in cast(list[dict[str, str]], row.get("matched_kev", [])) if sub["kev"]
        }
        cves = sorted(critical_cves | kev_cves)
        if not cves:
            continue
        identity = hashlib.sha256(
            json.dumps(
                [
                    event["device_key"],
                    event["vendor"],
                    event["vendor_advisory_id"],
                ]
            ).encode()
        ).hexdigest()
        mark("event:" + str(event["id"]))
        if not mark("finding:" + identity):
            continue
        # Recheck freshness at the last possible moment: a Windows observation
        # or source checkpoint about to expire must not enter the SMTP queue.
        expires = datetime.now(UTC) + timedelta(minutes=10)
        if event["vendor"] == "microsoft":
            expires = min(
                expires,
                cast(datetime, row["last_verified_at"])
                + max_age_setting("BEACON_WINDOWS_OBSERVATION_MAX_AGE_DAYS"),
            )
            latest_source = conn.scalar(
                text("""
                SELECT completed_at FROM ingestion_runs WHERE source='MSRC'
                AND status='COMPLETE' ORDER BY completed_at DESC,id DESC LIMIT 1
            """)
            )
            if latest_source is None:
                continue
            expires = min(expires, latest_source + max_age_setting("BEACON_MSRC_MAX_AGE_DAYS"))
        items.append(
            {
                "event": str(event["id"]),
                "asset_snapshot": event["asset_snapshot"],
                "work_id": event["work_id"],
                "expires": expires.isoformat(),
                "cves": cves,
                "critical_cves": sorted(critical_cves),
                "kev_cves": sorted(kev_cves),
                "kev": bool(kev_cves),
                "kev_snapshot": snapshot,
            }
        )
    if items:
        conn.execute(
            text("""
            INSERT INTO finding_alert_jobs(tenant_id,id,generation,items,contact_id)
            VALUES (:tenant,:id,:generation,CAST(:items AS jsonb),:contact_id)
        """),
            {
                "tenant": tenant,
                "id": uuid4(),
                "generation": sub["generation"],
                "items": json.dumps(items),
                "contact_id": contact_id,
            },
        )
        if contact_id is None:
            conn.execute(
                text("""
                UPDATE finding_alert_subscriptions
                SET next_digest_at=clock_timestamp()+interval '15 minutes' WHERE tenant_id=:tenant
            """),
                {"tenant": tenant},
            )
        else:
            conn.execute(
                text("""
                UPDATE external_notification_contacts
                SET next_digest_at=clock_timestamp()+interval '15 minutes'
                WHERE tenant_id=:tenant AND id=:contact_id
            """),
                {"tenant": tenant, "contact_id": contact_id},
            )
    elif contact_id is not None:
        conn.execute(
            text("""
            UPDATE external_notification_contacts
            SET next_digest_at=clock_timestamp()+interval '60 seconds'
            WHERE tenant_id=:tenant AND id=:contact_id
        """),
            {"tenant": tenant, "contact_id": contact_id},
        )
    return len(items)


def finding_alert_paragraphs(items: list[dict[str, Any]], customer: str) -> list[str]:
    counts = Counter(cve for item in items for cve in item["cves"])
    flags: dict[str, set[str]] = {cve: set() for cve in counts}
    for item in items:
        for cve in item["cves"]:
            if cve in item["critical_cves"]:
                flags[cve].add("Critical")
            if cve in item["kev_cves"]:
                flags[cve].add("KEV")
    # No hostnames, site IDs, IP addresses, or technical inventory data in email.
    paragraphs = [
        f"Beacon identified {len(items)} new priority device/advisory "
        f"{'match' if len(items) == 1 else 'matches'} for {customer}.",
        *[
            f"{cve}: {count} {'match' if count == 1 else 'matches'} "
            f"(includes {', '.join(sorted(flags[cve]))})"
            for cve, count in sorted(counts.items())
        ],
        "Open Beacon, select the customer and review the current software and exposure evidence. "
        "A software match does not establish that exploitation has occurred.",
    ]
    return paragraphs


def deliver_finding_alert_one(
    engine: Engine, settings: SMTPSettings | None, sender: Callable[..., None] = send_text
) -> str | None:
    if settings is None:
        return None
    with engine.begin() as conn:
        job = conn.execute(text("SELECT * FROM public.claim_finding_alert()")).one_or_none()
    if job is None:
        return None
    title = "New priority vulnerability matches"
    paragraphs = finding_alert_paragraphs(job.items, job.customer)
    try:
        sender(
            settings,
            recipients=[job.address],
            subject=f"Beacon: {title}",
            body="\n\n".join(paragraphs),
            html_body=render_email(title, paragraphs, emphasize_cve=True),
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
