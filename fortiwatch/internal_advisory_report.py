"""Build the internal email and device projection from one authorized snapshot."""
from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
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
from fortiwatch.fortinet import PRODUCTS as FORTINET_PRODUCTS
from fortiwatch.inventory import TrustedPrincipal, authorize, effective_team
from fortiwatch.kev_db import advisory_kev
from fortiwatch.msp_overview import msp_workspaces
from fortiwatch.product_scope import eligible_product
from fortiwatch.software_identity import inventory_product, inventory_vendor, inventory_vendor_sql
from fortiwatch.windows import PRODUCTS as WINDOWS_PRODUCTS
from fortiwatch.windows import advisory_rating as windows_advisory_rating
from fortiwatch.workflow_status import COMPLETED_DECISIONS

MAX_DEVICES = 5000
MAX_CUSTOMERS = 500
_FORTINET_LABELS = {family: label for label, (family, platform) in FORTINET_PRODUCTS.items() if not platform}
_CISCO_LABELS = {"asa": "Cisco ASA", "ftd": "Cisco FTD", "ios_xe": "Cisco IOS XE", "ios": "Cisco IOS",
                 "meraki_mx": "Meraki MX", "meraki_z": "Meraki Z", "meraki_ms": "Meraki MS",
                 "meraki_mr": "Meraki MR"}


class AdvisoryReportTooLarge(Exception):
    """Reject rather than omit part of the selected scope."""


def _windows_fix(finding: dict[str, object]) -> str | None:
    if finding.get("evaluation_stale") or finding.get("vendor") != "microsoft":
        return None
    build, kb = finding.get("fixed_build"), finding.get("fix_kb")
    reason = str(finding.get("reason", ""))
    from fortiwatch.windows import verified_update, verified_winre_update

    if build and kb and verified_update(reason) == (build, kb):
        return f"{kb} (build {build})"
    winre = verified_winre_update(reason, str(finding.get("product", "")))
    if winre:
        return f"{winre[1]} (WinRE build {winre[0]}; verify separately)"
    return None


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
        if _windows_fix(finding):
            return "Patch covered", "Fixed", "Completed"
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
    affected = "Affected OS build" if finding.get("vendor") == "microsoft" else "Affected firmware"
    assessment = (f"{affected}; exposure unverified" if finding["exposure_state"] == "UNKNOWN"
                  else affected)
    return assessment, status, bucket


def project_row(
    customer: str, asset: dict[str, object], finding: dict[str, object] | None,
) -> dict[str, object]:
    assessment, status, bucket = row_outcome(finding)
    evidence = finding or {}
    fix_ref = cast(dict[str, object], evidence.get("cisco_first_fixed") or {})
    fix = "Not confirmed"
    if status == "Fixed":
        fix = _windows_fix(evidence) or str(evidence["fixed_firmware_from"])
    elif bucket == "Not affected":
        fix = "Not applicable"
    elif status != "Reassessment pending" and evidence.get("lifecycle_action") in {
        "NO_COMPATIBLE_PATCH", "NO_COMPATIBLE_VENDOR_FIX_LISTED",
    }:
        fix = "No compatible fix confirmed"
    elif status != "Reassessment pending" and (windows_fix := _windows_fix(evidence)):
        fix = windows_fix
    elif bucket == "Unresolved" and (fix_ref.get("version")
            and fix_ref.get("revision") == evidence.get("latest_revision_sha256")):
        fix = str(fix_ref["version"])
    assignee = cast(dict[str, object], evidence.get("assignee") or {})
    vendor = inventory_vendor(str(asset["vendor"]))
    product = inventory_product(vendor, str(asset["product"]))
    product = ({"microsoft": WINDOWS_PRODUCTS, "fortinet": _FORTINET_LABELS,
                "cisco": _CISCO_LABELS}.get(vendor, {}).get(product, str(asset["product"])))
    return {
        "customer": customer, "site": asset["site"], "device": asset["hostname"],
        "device_id": asset.get("external_id"),
        "model": asset["model"], "firmware": asset["version"],
        "product": product, "team": asset["responsible_team"] or "Unassigned",
        "assessment": assessment, "status": status, "bucket": bucket, "fix": fix,
        # Workflow closure is not interchangeable with a verified software fix.
        "decision": (status if status in {"Fixed", "Risk accepted", "Resolved", "Not applicable"}
                     else "Not recorded"),
        "owner": assignee.get("label") or "Not assigned",
    }


def _display(value: object) -> str:
    return " ".join(str(value).split()) if value is not None else ""


def _safe_source(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        if (parts.scheme == "https" and parts.hostname and not parts.username
                and not parts.password and not any(c.isspace() or ord(c) < 32 for c in url)):
            return url
    except ValueError:
        pass
    return None


def _counts(rows: list[dict[str, object]]) -> dict[str, int]:
    tallies = Counter(row["bucket"] for row in rows)
    statuses = Counter(row["status"] for row in rows)
    return {
        "unresolved": tallies["Unresolved"], "needs_review": tallies["Needs review"],
        "completed": tallies["Completed"], "fixed": statuses["Fixed"],
        "risk_accepted": statuses["Risk accepted"], "not_affected": tallies["Not affected"],
        "unassessed": tallies["Unassessed"],
        "affected_firmware": sum(str(row["assessment"]).startswith("Affected ") for row in rows),
    }


def _targets(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    # Keep report text bounded independently of the 5,000-row workbook.
    groups = Counter(
        (_display(row["product"]), _display(row["fix"])) for row in rows
        if row["bucket"] == "Unresolved"
    )
    return [{"product": product, "fix": fix, "count": n}
            for (product, fix), n in groups.most_common()]


def internal_advisory_report(
    engine: Engine, principal: TrustedPrincipal, vendor: str, advisory_id: str,
    *, customer_id: UUID | None = None,
) -> dict[str, object]:
    with engine.execution_options(isolation_level="REPEATABLE READ").begin() as connection:
        if customer_id is not None:
            if (authorize(connection, principal, customer_id).role not in {"admin", "analyst"}
                    and "reports_export" not in (principal.feature_permissions or ())):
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
                             if item.get("can_report", item.get("can_record")))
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
            AdvisoryRevision.published_date, AdvisoryRevision.updated_date,
        ).where(AdvisoryRevision.vendor == vendor, AdvisoryRevision.vendor_advisory_id == advisory_id)
          .order_by(*advisory_revision_order()).limit(1)).one_or_none()
        if source is None:
            raise LookupError("advisory not found")
        timestamp = cast(datetime, connection.scalar(select(func.transaction_timestamp())))
        as_of = timestamp.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
        title, severity = advisory_id, None
        cves = []
        try:
            if vendor == "microsoft":
                record = json.loads(source.raw_evidence)
                title = record.get("title") or advisory_id
                if record.get("cve") == advisory_id:
                    cves = [advisory_id]
                severity, _ = windows_advisory_rating(record)
            elif vendor == "cisco":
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
        except (ValueError, TypeError, UnicodeError, RecursionError, KeyError):
            pass
        cves = list(dict.fromkeys(cves))
        kev = advisory_kev(connection, source.raw_evidence, verified_cves=cves if cves else None)
        rows: list[dict[str, object]] = []
        for item in scope:
            tenant = cast(UUID, item["id"])
            if (authorize(connection, principal, tenant).role not in {"admin", "analyst"}
                    and "reports_export" not in (principal.feature_permissions or ())):
                raise PermissionError("customer scope no longer permits export")
            all_rows = list_findings(
                engine, principal, tenant, limit=MAX_DEVICES + 1, vendor=vendor,
                advisory_id=advisory_id, connection=connection, report_as_of=timestamp,
                include_assignment=customer_id is None, servers=vendor == "microsoft",
            )
            if len(all_rows) > MAX_DEVICES:
                raise AdvisoryReportTooLarge("device scope exceeds the report limit")
            findings = {row["asset_id"]: row for row in all_rows}
            predicate = (inventory_vendor_sql(Asset.vendor) == vendor) & eligible_product(
                literal(vendor), literal(advisory_id), literal(source.content_sha256), Asset.product,
            )
            if findings:
                predicate = predicate | Asset.id.in_(list(findings))
            predicate = predicate & ((inventory_vendor_sql(Asset.vendor) == "microsoft")
                                     == (vendor == "microsoft"))
            query = select(
                Asset.id, Asset.hostname, Asset.external_id, Asset.model,
                Asset.vendor, Asset.product, Asset.version,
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

    counts = _counts(rows)
    targets = _targets(rows)
    affected_label = "Affected OS builds" if vendor == "microsoft" else "Affected firmware"
    source_url = _safe_source(source.source_url)
    kev_matches = [str(match["cve"]) for match in cast(list[dict[str, object]], kev["matches"])]
    kev_snapshot = cast(dict[str, object], kev.get("snapshot") or {})
    released_at = kev_snapshot.get("released_at")
    kev_released_at = (released_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
                       if isinstance(released_at, datetime) else None)
    # Positive entries are evidence, not proof this installation was exploited.
    kev_label = (f"Listed ({', '.join(kev_matches[:20])}"
                 + (f", +{len(kev_matches) - 20} more" if len(kev_matches) > 20 else "") + ")"
                 if kev_matches else "No listed CVEs in saved catalog"
                 if kev_snapshot and kev.get("cves_readable") and cves else "Unavailable")
    rating = severity.title() if severity else "Unscored"
    meta = {
        "title": title, "advisory_id": advisory_id, "severity": rating, "as_of": as_of,
        "revision": source.content_sha256, "customer_count": len(scope), "vendor": vendor,
        "asset_count": len(rows),
        "published": source.published_date.isoformat() if source.published_date else None,
        "updated": source.updated_date.isoformat() if source.updated_date else None,
        "cves": list(dict.fromkeys(cves)), "source_url": source_url,
        "kev_label": kev_label, "kev_matches": kev_matches, "kev_released_at": kev_released_at,
        "counts": counts, "remediation_targets": targets[:12],
        "remediation_target_groups_omitted": max(0, len(targets) - 12),
    }
    if customer_id is not None:
        return {"summary": customer_advisory_summary(
            cast(str, scope[0]["name"]), meta, len(rows), targets,
        ), "customer": scope[0]["name"], **meta}

    device_types = Counter(str(row["product"]) for row in rows
                           if str(row["assessment"]).startswith("Affected "))
    equipment = ", ".join(f"{kind}: {count}" for kind, count in device_types.most_common(4))
    if len(device_types) > 4:
        equipment += f", +{len(device_types) - 4} more types in Excel"
    confirmed = sum(cast(int, target["count"]) for target in targets
                    if target["fix"] not in {"Not confirmed", "No compatible fix confirmed"})
    next_steps = []
    if confirmed:
        next_steps.append(f"Review patch plans for {confirmed} device{'' if confirmed == 1 else 's'} "
                          "with a confirmed fix.")
    if counts["unresolved"] > confirmed:
        next_steps.append("Verify compatible alternatives or vendor guidance before promising a fix.")
    if counts["needs_review"] or counts["unassessed"]:
        next_steps.append("Verify pending, stale or uncertain assessments.")
    if not next_steps:
        next_steps.append("No open work in this snapshot; check inventory and advisory coverage.")
    if counts["risk_accepted"]:
        next_steps.append("Review accepted risks separately; they are not verified fixes.")
    assignment = Counter(str(row["owner"]) for row in rows if row["bucket"] in {"Unresolved", "Needs review"})
    if assignment:
        next_steps.append(f"Open assessed findings without an assignee: {assignment['Not assigned']}.")
    meta["next_steps"] = next_steps
    scope_label = (f"As of {as_of} · {len(scope)} customer{'' if len(scope) == 1 else 's'} in scope · "
                   f"{len(rows)} device{'' if len(rows) == 1 else 's'}")
    source_line = f"Vendor source: {source_url}" if source_url else "Vendor source: unavailable"
    summary = "\n".join([
        f"{rating} | {advisory_id}: {_display(title)}",
        scope_label,
        *([] if cves == [advisory_id] else [
            "CVE IDs: " + (", ".join(cves[:20]) if cves else "Unavailable")
            + (f" (+{len(cves) - 20} more in source)" if len(cves) > 20 else "")
        ]),
        f"Published: {source.published_date or 'Unavailable'} · "
        f"Updated: {source.updated_date or 'Unavailable'}",
        f"CISA KEV: {kev_label}" + (f" · Catalog: {kev_released_at}" if kev_released_at else ""),
        f"{affected_label}: {counts['affected_firmware']} (does not always confirm exposure)",
        *([f"Products: {equipment}"] if equipment else []),
        f"Unresolved: {counts['unresolved']} · Needs review: {counts['needs_review']} · "
        f"Not assessed: {counts['unassessed']}",
        f"Completed: {counts['completed']} (fixed: {counts['fixed']}, "
        f"risk accepted: {counts['risk_accepted']}) · Not affected: {counts['not_affected']}",
        *(["Remediation for unresolved devices:"] + [
            f"• {target['product']}: {target['count']} – {target['fix']}" for target in targets[:12]
        ] if targets else []),
        *([f"{len(targets) - 12} additional groups in Excel."] if len(targets) > 12 else []),
        f"Next step in Beacon: {' '.join(next_steps)}",
        source_line,
        "Generated by Beacon.",
    ])
    return {**meta, "summary": summary, "rows": rows}


def customer_advisory_summary(
    customer: str, meta: dict[str, object], total: int, targets: list[dict[str, object]],
) -> str:
    """One customer's aggregate status only, with no hostnames, IDs or internal notes."""
    grade = {"critical": "Kritisk", "high": "Hög", "medium": "Medel", "low": "Låg",
             "informational": "Information"}.get(str(meta["severity"]).lower(), "Ej angiven")
    cves = cast(list[str], meta["cves"])
    identifier = ", ".join(cves[:20]) if cves else str(meta["advisory_id"])
    if len(cves) > 20:
        identifier += f" (+{len(cves) - 20} fler i leverantörens information)"
    counts = cast(dict[str, int], meta["counts"])
    software = "OS-versioner" if meta["vendor"] == "microsoft" else "firmwareversioner"
    kev = cast(list[str], meta["kev_matches"])
    kev_label = ("Listad i CISA KEV" if kev else "Ingen listad CVE i sparad CISA KEV-katalog"
                 if meta["kev_released_at"] and cves else "CISA KEV-uppgifter saknas")
    if meta["kev_released_at"]:
        kev_label += f" (katalog {meta['kev_released_at']})"
    lines = [
        f"Sårbarhetsinformation: {identifier}",
        f"{_display(customer)} · Allvarlighetsgrad: {grade} · Status {meta['as_of']}",
        f"{_display(meta['title'])}",
        f"Publicerad: {meta['published'] or 'Uppgift saknas'} · "
        f"Uppdaterad: {meta['updated'] or 'Uppgift saknas'}",
        kev_label,
        "",
        f"Enheter i underlaget: {total}",
        f"Enheter med berörda {software}: {counts['affected_firmware']} "
        "(träffen bekräftar inte att enheterna är exponerade)",
        f"Arbete kvar: {counts['unresolved']}",
        f"Behöver kontrolleras: {counts['needs_review']}",
        f"Ännu inte bedömda: {counts['unassessed']}",
        f"Åtgärdat eller utrett: {counts['completed']} "
        f"(åtgärd verifierad: {counts['fixed']}, accepterad risk: {counts['risk_accepted']})",
        f"Ej berörda enligt bedömningen: {counts['not_affected']}",
    ]
    if targets:
        lines += ["", "Rekommenderad åtgärd:"]
        for target in targets[:12]:
            fix = str(target["fix"])
            action = ("Verifiera kompatibel åtgärd med leverantören" if fix == "Not confirmed"
                      else "Ingen kompatibel fix bekräftad; utred alternativ"
                      if fix == "No compatible fix confirmed" else f"Planera uppdatering till {fix}")
            lines.append(f"• {_display(target['product'])}: {target['count']} – {action}.")
        if len(targets) > 12:
            lines.append(f"Ytterligare {len(targets) - 12} åtgärdsgrupper behöver granskas separat.")
    if counts["unassessed"] or counts["needs_review"]:
        lines += ["", "Obekräftade eller inaktuella bedömningar behöver kontrolleras på nytt."]
    if counts["risk_accepted"]:
        lines += ["", "Accepterad risk innebär inte att sårbarheten är åtgärdad."]
    if not total:
        lines += ["", "Vi hittade inga matchande enheter i vårt register. "
                  "Det räcker inte för att bekräfta att ni är opåverkade."]
    else:
        lines += ["", "Underlaget avser registrerade enheter vid angiven tidpunkt; "
                  "det bekräftar inte fullständig täckning eller frånvaro av exponering."]
    if meta["source_url"]:
        lines += ["", f"Leverantörens information: {meta['source_url']}"]
    lines += ["", "Framtaget med Beacon."]
    return "\n".join(lines)
