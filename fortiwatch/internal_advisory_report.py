"""Build the internal email and device projection from one authorized snapshot."""
from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import cast
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import Engine, func, literal, select

from fortiwatch.advisory_metadata import advisory_severity
from fortiwatch.advisory_revisions import advisory_revision_order
from fortiwatch.cisco_matching import cisco_catalog_ratings, cisco_finding_metadata
from fortiwatch.csaf import normalize_csaf
from fortiwatch.cvrf import CVRF_URL_PREFIX, normalize_cvrf
from fortiwatch.db import AdvisoryRevision, Asset, Site, Tenant
from fortiwatch.descriptions import complete_vendor_ratings, ratings_for_revisions
from fortiwatch.findings import list_findings
from fortiwatch.inventory import TrustedPrincipal, authorize, effective_team
from fortiwatch.msp_overview import msp_workspaces
from fortiwatch.product_scope import eligible_product
from fortiwatch.software_identity import inventory_vendor_sql
from fortiwatch.workflow_status import COMPLETED_DECISIONS

MAX_DEVICES = 5000
MAX_CUSTOMERS = 500


class AdvisoryReportTooLarge(Exception):
    """Reject rather than omit part of the selected scope."""


def row_outcome(finding: dict[str, object] | None) -> tuple[str, str, str]:
    if finding is None:
        return "Not assessed", "Not assessed", "Unassessed"
    match = finding["match_state"]
    workflow = str(finding["workflow_state"])
    if finding["evaluation_stale"] or workflow == "RECHECK_PENDING":
        return "Reassessment pending", "Reassessment pending", "Needs review"
    if match == "UNKNOWN":
        return "Not confirmed", "Needs review", "Needs review"
    if match == "NOT_AFFECTED":
        if finding.get("fixed_firmware_from"):
            return "Fixed", "Fixed", "Completed"
        return "Not affected", "Not affected", "Not affected"
    status = {
        "PLANNED": "Planned", "INVESTIGATING": "Investigating",
        "AWAITING_VERIFICATION": "Awaiting verification", "NEEDS_REVIEW": "Decision needs review",
        "RESOLVED": "Resolved", "ACCEPTED_RISK": "Risk accepted", "NOT_APPLICABLE": "Not applicable",
    }.get(workflow, "Unresolved")
    bucket = ("Completed" if workflow in COMPLETED_DECISIONS else "Needs review"
              if workflow in {"AWAITING_VERIFICATION", "NEEDS_REVIEW"} else "Unresolved")
    assessment = ("Affected firmware; exposure unverified" if finding["exposure_state"] == "UNKNOWN"
                  else "Affected firmware")
    return assessment, status, bucket


def project_row(
    customer: str, asset: dict[str, object], finding: dict[str, object] | None,
) -> dict[str, object]:
    assessment, status, bucket = row_outcome(finding)
    evidence = finding or {}
    fix_ref = cast(dict[str, object], evidence.get("cisco_first_fixed") or {})
    fix = "Not confirmed"
    if status == "Fixed":
        fix = str(evidence["fixed_firmware_from"])
    elif bucket == "Not affected":
        fix = "Not applicable"
    elif status != "Reassessment pending" and evidence.get("lifecycle_action") in {
        "NO_COMPATIBLE_PATCH", "NO_COMPATIBLE_VENDOR_FIX_LISTED",
    }:
        fix = "No compatible fix confirmed"
    elif (bucket == "Unresolved" and fix_ref.get("version")
          and fix_ref.get("revision") == evidence.get("latest_revision_sha256")):
        fix = str(fix_ref["version"])
    return {
        "customer": customer, "site": asset["site"], "device": asset["hostname"],
        "device_id": asset.get("external_id"),
        "model": asset["model"], "firmware": asset["version"],
        "product": asset["product"], "team": asset["responsible_team"] or "Unassigned",
        "assessment": assessment, "status": status, "bucket": bucket, "fix": fix,
        # Workflow states do not encode a structured remediation decision or its owner.
        "decision": (status if status in {"Fixed", "Risk accepted", "Resolved", "Not applicable"}
                     else "Not recorded"),
        "owner": "Not assigned",
    }


def internal_advisory_report(
    engine: Engine, principal: TrustedPrincipal, vendor: str, advisory_id: str,
    *, customer_id: UUID | None = None,
) -> dict[str, object]:
    with engine.execution_options(isolation_level="REPEATABLE READ").begin() as connection:
        if customer_id is not None:
            if authorize(connection, principal, customer_id).role not in {"admin", "analyst"}:
                raise PermissionError("advisory export requires Operator or Technician access")
            name = connection.scalar(select(Tenant.name).where(
                Tenant.id == customer_id, Tenant.deleted_at.is_(None), Tenant.retired_at.is_(None),
            ))
            if name is None:
                raise LookupError("customer not found")
            scope = [{"id": customer_id, "name": name}]
        else:
            scope = []
            for offset in range(0, MAX_CUSTOMERS + 1, 100):
                page = msp_workspaces(engine, principal, 100, offset, connection=connection)
                scope.extend(item for item in cast(list[dict[str, object]], page["items"])
                             if item.get("can_record"))
                if not page["has_more"]:
                    break
            else:
                raise AdvisoryReportTooLarge("customer scope exceeds the report limit")
            if len(scope) > MAX_CUSTOMERS:
                raise AdvisoryReportTooLarge("customer scope exceeds the report limit")
            if not scope:
                raise PermissionError("advisory export requires Operator or Technician access")
        source = connection.execute(select(
            AdvisoryRevision.raw_evidence, AdvisoryRevision.content_sha256, AdvisoryRevision.source_url,
        ).where(AdvisoryRevision.vendor == vendor, AdvisoryRevision.vendor_advisory_id == advisory_id)
          .order_by(*advisory_revision_order()).limit(1)).one_or_none()
        if source is None:
            raise LookupError("advisory not found")
        timestamp = cast(datetime, connection.scalar(select(func.transaction_timestamp())))
        as_of = timestamp.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
        title, severity = advisory_id, None
        cves = []
        try:
            if vendor == "cisco":
                metadata = cisco_finding_metadata(source.raw_evidence, advisory_id)
                title = metadata.title or advisory_id
                cves = list(metadata.cves.values())
                _, severity, _ = cisco_catalog_ratings(metadata)
            else:
                if source.source_url.startswith(CVRF_URL_PREFIX):
                    cvrf = normalize_cvrf(source.raw_evidence, source.source_url)
                    title = cvrf.title or advisory_id
                    cves = cvrf.cves()
                    score = cvrf.base_score
                else:
                    doc = normalize_csaf(source.raw_evidence, source.source_url)
                    title = cast(str | None, doc["title"]) or advisory_id
                    entries = cast(list[dict[str, object]], doc["entries"])
                    cves = [cve for entry in entries if isinstance(cve := entry.get("cve"), str)]
                    severity = advisory_severity(entries)
                    score = None
                key = (vendor, advisory_id, source.content_sha256)
                description = ratings_for_revisions(connection, {key}).get(key)
                severity, _ = complete_vendor_ratings(severity, score, description)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            pass
        rows: list[dict[str, object]] = []
        for item in scope:
            tenant = cast(UUID, item["id"])
            if authorize(connection, principal, tenant).role not in {"admin", "analyst"}:
                raise PermissionError("customer scope no longer permits export")
            all_rows = list_findings(
                engine, principal, tenant, limit=MAX_DEVICES + 1, vendor=vendor,
                advisory_id=advisory_id, connection=connection, report_as_of=timestamp,
            )
            if len(all_rows) > MAX_DEVICES:
                raise AdvisoryReportTooLarge("device scope exceeds the report limit")
            findings = {row["asset_id"]: row for row in all_rows}
            predicate = (inventory_vendor_sql(Asset.vendor) == vendor) & eligible_product(
                literal(vendor), literal(advisory_id), literal(source.content_sha256), Asset.product,
            )
            if findings:
                predicate = predicate | Asset.id.in_(list(findings))
            query = select(
                Asset.id, Asset.hostname, Asset.external_id, Asset.model, Asset.product, Asset.version,
                effective_team(tenant).label("responsible_team"), Site.name.label("site"), Site.site_code,
            ).join(Site, (Site.tenant_id == Asset.tenant_id) & (Site.id == Asset.site_id)).where(
                Asset.tenant_id == tenant, Asset.retired_at.is_(None), predicate,
            ).order_by(Site.name, Asset.hostname, Asset.id).limit(MAX_DEVICES - len(rows) + 1)
            for asset in connection.execute(query).mappings():
                if len(rows) >= MAX_DEVICES:
                    raise AdvisoryReportTooLarge("device scope exceeds the report limit")
                finding = findings.get(asset["id"])
                row = project_row(cast(str, item["name"]), dict(asset), finding)
                if customer_id is not None:
                    row["site_code"] = asset["site_code"]
                rows.append(row)

    if customer_id is not None:
        return {"summary": customer_advisory_summary(
            cast(str, scope[0]["name"]), advisory_id, severity, as_of, rows, cves,
        )}

    tallies = Counter(row["bucket"] for row in rows)
    statuses = Counter(row["status"] for row in rows)
    device_types = Counter(
        str(row["model"] or row["product"]) for row in rows
        if str(row["assessment"]).startswith("Affected firmware")
    )
    equipment = ", ".join(f"{kind}: {count}" for kind, count in device_types.most_common(4))
    if len(device_types) > 4:
        equipment += f", +{len(device_types) - 4} more types in Excel"
    counts = {
        "unresolved": tallies["Unresolved"], "needs_review": tallies["Needs review"],
        "completed": tallies["Completed"], "fixed": statuses["Fixed"],
        "risk_accepted": statuses["Risk accepted"], "not_affected": tallies["Not affected"],
        "unassessed": tallies["Unassessed"],
        "affected_firmware": sum(str(r["assessment"]).startswith("Affected firmware") for r in rows),
    }
    confirmed_paths = [r for r in rows if r["bucket"] == "Unresolved"
                       and r["fix"] not in {"Not confirmed", "No compatible fix confirmed"}]
    incompatible = sum(r["bucket"] == "Unresolved" and r["fix"] == "No compatible fix confirmed"
                       for r in rows)
    next_steps = []
    if confirmed_paths:
        next_steps.append(f"Review patch plans for {len(confirmed_paths)} devices with a confirmed fix.")
    if incompatible:
        next_steps.append(f"Review alternatives for {incompatible} devices with no confirmed compatible fix.")
    if counts["needs_review"] or counts["unassessed"]:
        next_steps.append("Verify pending or uncertain assessments.")
    if counts["unresolved"] and not confirmed_paths and not incompatible:
        next_steps.append("Verify a compatible upgrade path for outstanding findings.")
    if not next_steps:
        next_steps.append("No open work in this snapshot.")
    if counts["unresolved"] or counts["needs_review"] or counts["unassessed"]:
        next_steps.append("Action owner: not assigned in this report.")
    rating = severity.title() if severity else "Unscored"
    source_url = source.source_url
    parts = urlsplit(source_url)
    source_line = (f"\nVendor source: {source_url}" if parts.scheme == "https"
                   and parts.hostname and not parts.username and not parts.password else "")
    equipment_line = f"Models/products with affected firmware: {equipment}\n" if equipment else ""
    summary = (
        f"{rating} | {advisory_id}: {' '.join(title.split())}\n"
        f"As of {as_of} · {len(scope)} customers in scope · {len(rows)} devices\n"
        f"Affected firmware: {counts['affected_firmware']} (does not always confirm exposure)\n"
        f"{equipment_line}"
        f"Unresolved: {counts['unresolved']} · Needs review: {counts['needs_review']} · "
        f"Not assessed: {counts['unassessed']}\n"
        f"Completed: {counts['completed']} (fixed: {counts['fixed']}, "
        f"risk accepted: {counts['risk_accepted']}) · Not affected: {counts['not_affected']}\n"
        f"Next step in Beacon: {' '.join(next_steps)}"
        f"{source_line}"
    )
    return {
        "title": title, "advisory_id": advisory_id, "severity": rating, "as_of": as_of,
        "revision": source.content_sha256, "customer_count": len(scope),
        "counts": counts, "summary": summary, "rows": rows,
    }


def _display(value: object) -> str:
    return " ".join(str(value).split()) if value is not None else ""


def _device_name(row: dict[str, object]) -> str:
    # Customer updates use registered device names, never literal addresses.
    name = _display(row["device"])
    try:
        ip_address(name)
    except ValueError:
        if name:
            return name
    candidate = _display(row.get("device_id"))
    if candidate:
        try:
            ip_address(candidate)
        except ValueError:
            return f"Enhet {candidate}"
    return "Enhet utan visningsnamn"


def customer_advisory_summary(
    customer: str, advisory_id: str, severity: str | None, as_of: str,
    rows: list[dict[str, object]], cves: list[str],
) -> str:
    """Return one customer's shareable inventory status, never internal notes."""
    grade = {"critical": "Kritisk", "high": "Hög", "medium": "Medel", "low": "Låg",
             "informational": "Information"}.get((severity or "").lower(), "Ej angiven")
    identifier = ", ".join(dict.fromkeys(cves)) if cves else advisory_id
    lines = [
        f"Sårbarhetsinformation: {identifier}",
        f"{_display(customer)} · Allvarlighetsgrad: {grade} · Status {as_of}",
    ]
    groups: dict[tuple[str, str], list[tuple[int, str]]] = {}
    statuses = {
        "Fixed": (3, "Kör firmware med bekräftad fix"),
        "Resolved": (3, "Hanterad på annat sätt"),
        "Not applicable": (3, "Bedömd som ej tillämplig"),
        "Risk accepted": (2, "Risk accepterad; inte åtgärdad"),
        "Reassessment pending": (1, "Behöver bedömas på nytt"),
        "Not assessed": (1, "Ännu inte bedömd"),
    }
    headings = (
        "Berörd firmware – arbete kvar",
        "Behöver kontrolleras",
        "Accepterad risk",
        "Åtgärdat eller utrett",
    )
    open_firmware = 0
    for row in rows:
        status = row["status"]
        if row["bucket"] == "Not affected":
            continue
        if isinstance(status, str) and status in statuses:
            group, description = statuses[status]
        elif row["bucket"] == "Needs review":
            group, description = 1, "Bedömningen behöver bekräftas"
        elif row["bucket"] == "Unresolved":
            group, description = 0, "Installerad firmware omfattas"
            open_firmware += 1
        else:
            continue
        site_key = (_display(row["site"]), _display(row.get("site_code")))
        model = _display(row.get("model"))
        device = _device_name(row)
        equipment = f" ({model})" if model else ""
        groups.setdefault(site_key, []).append((group, f"• {device}{equipment}: {description}."))
    if not rows:
        lines += [
            "",
            "Vi hittade inga matchande enheter i vårt register. "
            "Det räcker inte för att bekräfta att ni är opåverkade.",
        ]
    elif not groups:
        lines += ["", "Ingen av de bedömda enheterna omfattas enligt nuvarande underlag."]
    else:
        if open_firmware:
            lines += [
                "",
                "Firmwareträffen visar vilka enheter som kan beröras. "
                "Den bekräftar inte att enheterna är exponerade.",
            ]
        for (site, code), devices in sorted(
            groups.items(), key=lambda entry: (entry[0][0].casefold(), entry[0][1])
        ):
            site_label = site or code or "Site saknas"
            if code and code.casefold() != site_label.casefold():
                site_label += f" ({code})"
            lines += ["", site_label]
            for group, heading in enumerate(headings):
                items = [line for kind, line in devices if kind == group]
                if items:
                    lines += [heading, *items]
        lines += ["", "Enheter som bedömts som opåverkade visas inte i listan."]
    return "\n".join(lines)
