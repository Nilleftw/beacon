"""Build the internal email and device projection from one authorized snapshot."""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import UTC, datetime
from typing import cast
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import Engine, func, literal, select, text

from beacon import cvelist
from beacon import direct_vendor_evidence as direct
from beacon.advisory_metadata import advisory_cvss_base_score, advisory_severity, common_cvss_rating
from beacon.advisory_revisions import advisory_revision_order
from beacon.cisco_matching import cisco_catalog_ratings, cisco_finding_metadata
from beacon.csaf import normalize_csaf
from beacon.cvrf import CVRF_URL_PREFIX, normalize_cvrf
from beacon.db import AdvisoryRevision, Asset, Site, Tenant
from beacon.descriptions import complete_vendor_ratings, ratings_for_revisions
from beacon.findings import list_findings
from beacon.inventory import TrustedPrincipal, authorize, effective_team
from beacon.kev_db import advisory_kev
from beacon.msp_overview import msp_workspaces
from beacon.product_scope import eligible_product
from beacon.software_identity import inventory_product, inventory_vendor, inventory_vendor_sql
from beacon.source_descriptions import short_matched_description
from beacon.vendor_catalog import MATRIX, supports, version_key
from beacon.vendor_products import PRODUCTS
from beacon.windows import advisory_rating as windows_advisory_rating
from beacon.workflow_status import COMPLETED_DECISIONS

MAX_DEVICES = 5000
MAX_CUSTOMERS = 500


class AdvisoryReportTooLarge(Exception):
    """Reject rather than omit part of the selected scope."""


def _windows_fix(finding: dict[str, object]) -> str | None:
    if finding.get("evaluation_stale") or finding.get("vendor") != "microsoft":
        return None
    build, kb = finding.get("fixed_build"), finding.get("fix_kb")
    reason = str(finding.get("reason", ""))
    from beacon.windows import verified_update, verified_winre_update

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


def _archive_or_direct_fix(
    evidence: dict[str, object], pan_models: dict[str, dict[str, object]],
) -> tuple[str | None, bool]:
    """Use exactly the current finding proof, not another product's advisory solution.

    Return (published version with provenance, known incompatible). The source
    describes a version boundary, not a supported upgrade path for the model.
    """
    vendor = str(evidence.get("vendor", ""))
    advisory = evidence.get("vendor_advisory_id")
    url = evidence.get("source_url")
    if direct.is_source(vendor, url):
        if evidence.get("source_format") != direct.FORMATS[vendor]:
            return None, False
        key, label = "direct_first_fixed", direct.SOURCE_LABELS[vendor]
    elif cvelist.is_cvelist(url) and url == cvelist.SOURCE_PREFIX + str(advisory):
        key, label = "cvelist_first_fixed", "CVE List CNA"
    else:
        return None, False
    fix = evidence.get(key)
    if not isinstance(fix, dict) or not advisory or not evidence.get("latest_revision_sha256"):
        return None, False
    if (evidence.get("match_state") != "AFFECTED" or evidence.get("evaluation_stale") is not False
            or evidence.get("workflow_state") == "RECHECK_PENDING" or fix.get("source") != label
            or fix.get("advisory") != advisory or fix.get("revision") != evidence["latest_revision_sha256"]
            or fix.get("product") != evidence.get("product")
            or fix.get("installed") != evidence.get("version")
            or any(fix.get(field) != evidence.get(field) for field in ("model", "platform", "edition"))):
        return None, False
    version = fix.get("version")
    if not isinstance(version, str) or not version:
        return None, False
    if vendor == "palo_alto":
        model = str(evidence.get("model") or "").strip().upper()
        if model in {"PA-220", "PA-220R"} and not re.match(r"^10\.[12]\.", version):
            return None, True
        known = pan_models.get(model)
        trains = known.get("trains") if known is not None else None
        if (known is not None and known.get("compatibility_known") is not False
                and isinstance(trains, dict) and version_key(version) is not None
                and not supports(trains, version)):
            return None, True
    return f"{version} ({label}; model compatibility not verified)", False


def project_row(
    customer: str, asset: dict[str, object], finding: dict[str, object] | None,
    *, customer_report: bool = False, pan_models: dict[str, dict[str, object]] | None = None,
) -> dict[str, object]:
    assessment, status, bucket = row_outcome(finding)
    evidence = finding or {}
    fix_ref = cast(dict[str, object],
                   evidence.get("cisco_first_fixed") or evidence.get("fortinet_first_fixed") or {})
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
    elif (status != "Reassessment pending" and evidence.get("match_state") == "AFFECTED"
            and fix_ref.get("version") and fix_ref.get("revision") == evidence.get("latest_revision_sha256")):
        fix = str(fix_ref["version"])
    elif status != "Reassessment pending":
        source_fix, incompatible = _archive_or_direct_fix(evidence, pan_models or {})
        if incompatible:
            fix = "No compatible fix confirmed"
        elif source_fix:
            fix = source_fix
    assignee = cast(dict[str, object], evidence.get("assignee") or {})
    vendor = inventory_vendor(str(asset["vendor"]))
    product = inventory_product(vendor, str(asset["product"]))
    product = PRODUCTS.get(vendor, {}).get(product, str(asset["product"]))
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


def _cve_links(cves: list[str], advisory_id: str) -> list[str]:
    if cves == [advisory_id]:
        return []
    return [f"https://www.cve.org/CVERecord?id={cve.upper()}" for cve in cves[:20]
            if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve, re.I)]


def _has_fix(targets: list[dict[str, object]]) -> bool:
    return any(target["fix"] not in {"Not confirmed", "No compatible fix confirmed"} for target in targets)


def _kev_text(cves: list[str], kev: list[str], label: str, *, sv: bool = False) -> str:
    if kev:
        message = "Har utnyttjats i attacker (CISA KEV)" if sv else "Has been used in attacks (CISA KEV)"
        if set(kev) != set(cves):
            message += ": " + ", ".join(kev[:20])
            if len(kev) > 20:
                message += f" (+{len(kev) - 20} {'fler' if sv else 'more'})"
        return message
    if label == "No listed CVEs in saved catalog":
        return "CISA KEV: ingen CVE listad" if sv else "CISA KEV: Not listed"
    return "CISA KEV: uppgift saknas" if sv else "CISA KEV: Unavailable"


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


def _targets(rows: list[dict[str, object]], *, customer_report: bool = False) -> list[dict[str, object]]:
    # Keep report text bounded independently of the 5,000-row workbook.
    groups = Counter(
        (_display(row["product"]), _display(row["firmware"]), _display(row["fix"])) for row in rows
        if (str(row["assessment"]).startswith("Affected ") if customer_report
            else row["bucket"] == "Unresolved")
    )
    return [{"product": product, "installed_version": installed, "fix": fix, "count": n}
            for (product, installed, fix), n in groups.most_common()]


def internal_advisory_report(
    engine: Engine, principal: TrustedPrincipal, vendor: str, advisory_id: str,
    *, customer_id: UUID | None = None, include_mail_scope: bool = False,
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
        title, severity, score = advisory_id, None, None
        cves = []
        source_specific = (vendor not in {"fortinet", "cisco", "microsoft"}
                           or cvelist.is_cvelist(source.source_url))
        verified_source = False
        cna_description = None
        try:
            if vendor == "microsoft":
                record = json.loads(source.raw_evidence)
                title = record.get("title") or advisory_id
                if record.get("cve") == advisory_id:
                    cves = [advisory_id]
                severity, score = windows_advisory_rating(record)
            elif cvelist.is_cvelist(source.source_url):
                record = cvelist.parse(source.raw_evidence, source.source_url)
                if record.digest != source.content_sha256 or record.cve != advisory_id:
                    raise ValueError("retained CVE evidence identity mismatch")
                info = cvelist.metadata(record, vendor)
                title, cves = info["title"], info["cves"]
                severity, score = info["advisory_severity"], info["advisory_cvss_base_score"]
                descriptions = record.cna.get("descriptions")
                if isinstance(descriptions, list):
                    english = {_display(item["value"]) for item in descriptions
                               if isinstance(item, dict) and item.get("lang") == "en"
                               and isinstance(item.get("value"), str) and len(item["value"]) <= 4000}
                    if len(english) == 1:
                        candidate = next(iter(english))
                        if 20 <= len(candidate) <= 500 and candidate.isprintable():
                            cna_description = candidate
                verified_source = True
            elif direct.is_source(vendor, source.source_url):
                info = direct.metadata(vendor, source.raw_evidence, source.source_url,
                                       expected_digest=source.content_sha256, expected_id=advisory_id)
                title, cves = info["title"], info["cves"]
                severity, score = info["advisory_severity"], info["advisory_cvss_base_score"]
                verified_source = True
            elif vendor == "cisco":
                metadata = cisco_finding_metadata(source.raw_evidence, advisory_id)
                title = metadata.title or advisory_id
                cves = list(metadata.cves.values())
                _, severity, score = cisco_catalog_ratings(metadata)
            elif vendor == "fortinet":
                ambiguous_score = False
                if source.source_url.startswith(CVRF_URL_PREFIX):
                    cvrf = normalize_cvrf(source.raw_evidence, source.source_url)
                    title = cvrf.title or advisory_id
                    cves = cvrf.cves()
                    score = cvrf.base_score
                    ambiguous_score = cvrf.ambiguous_base_score
                else:
                    doc = normalize_csaf(source.raw_evidence, source.source_url)
                    title = cast(str | None, doc["title"]) or advisory_id
                    entries = cast(list[dict[str, object]], doc["entries"])
                    cves = [cve for entry in entries if isinstance(cve := entry.get("cve"), str)]
                    severity = advisory_severity(entries)
                    score = advisory_cvss_base_score(entries, severity)
                    ambiguous_score = (len({entry.get("cve") for entry in entries}) > 1
                                       and common_cvss_rating(entries, severity) is None)
                key = (vendor, advisory_id, source.content_sha256)
                description = ratings_for_revisions(connection, {key}).get(key)
                severity, score = complete_vendor_ratings(
                    severity, score, description, ambiguous_score=ambiguous_score,
                )
        except direct.SOURCE_ERRORS:
            pass
        cves = list(dict.fromkeys(cves))
        kev_source = b"" if source_specific else source.raw_evidence
        kev = advisory_kev(connection, kev_source, verified_cves=cves if cves or verified_source else None)
        pan_models: dict[str, dict[str, object]] = {}
        if vendor == "palo_alto":
            payload = connection.scalar(text(
                "SELECT payload FROM vendor_catalog_snapshots WHERE vendor='palo_alto'"
            ))
            if (isinstance(payload, dict) and payload.get("vendor") == vendor
                    and isinstance(payload.get("sources"), list) and isinstance(payload.get("models"), list)
                    and any(isinstance(item, dict) and item.get("url") == MATRIX
                            for item in payload["sources"])):
                pan_models = {str(item["name"]): item for item in payload["models"]
                              if isinstance(item, dict) and isinstance(item.get("name"), str)}
        rows: list[dict[str, object]] = []
        source_context: dict[str, set[str]] = {}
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
                if finding and source_specific and not verified_source:
                    # Corrupt/unreadable retained evidence is not a current verified assessment.
                    finding = {**finding, "evaluation_stale": True}
                row = project_row(cast(str, item["name"]), dict(asset), finding,
                                  customer_report=customer_id is not None, pan_models=pan_models)
                if (finding and finding["match_state"] == "AFFECTED" and not finding["evaluation_stale"]
                        and finding["latest_revision_sha256"] == source.content_sha256):
                    for cve in cast(list[str], finding.get("matched_cves", [])):
                        if cve in cves:
                            matched_description = cna_description or short_matched_description(finding, cve)
                            if matched_description:
                                source_context.setdefault(cve, set()).add(matched_description)

                # The report uses the same revision-scoped finding proof as the advisory row.
                if customer_id is not None:
                    row["site_code"] = asset["site_code"]
                rows.append(row)

    counts = _counts(rows)
    targets = _targets(rows, customer_report=customer_id is not None)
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
    context = [{"cve": cve, "description": next(iter(descriptions))}
               for cve, descriptions in sorted(source_context.items()) if len(descriptions) == 1][:2]
    meta = {
        "title": title, "advisory_id": advisory_id, "severity": rating,
        "cvss_base_score": score, "as_of": as_of,
        "revision": source.content_sha256, "customer_count": len(scope), "vendor": vendor,
        "asset_count": len(rows),
        "published": source.published_date.isoformat() if source.published_date else None,
        "updated": source.updated_date.isoformat() if source.updated_date else None,
        "cves": list(dict.fromkeys(cves)), "source_url": source_url, "source_context": context,
        "kev_label": kev_label, "kev_matches": kev_matches, "kev_released_at": kev_released_at,
        "counts": counts, "remediation_targets": targets[:12],
        "remediation_target_groups_omitted": max(0, len(targets) - 12),
        "remediation_target_devices_omitted": sum(cast(int, t["count"]) for t in targets[12:]),
    }
    if include_mail_scope:
        meta["_mail_scope"] = [str(item["id"]) for item in scope]
        meta["_mail_affected_products"] = [
            {"product": product, "installed_version": version, "count": count}
            for (product, version), count in Counter(
                (_display(row["product"]), _display(row["firmware"])) for row in rows
                if str(row["assessment"]).startswith("Affected ")
            ).most_common()
        ]
        meta["_mail_uncertain_count"] = sum(row["assessment"] in {
            "Not assessed", "Not confirmed", "Reassessment pending",
        } for row in rows)
    if customer_id is not None:
        meta["customer_has_unconfirmed_fix"] = any(
            target["fix"] in {"Not confirmed", "No compatible fix confirmed"} for target in targets
        )
        meta["customer_uncertain_count"] = sum(row["assessment"] in {
            "Not assessed", "Not confirmed", "Reassessment pending",
        } for row in rows)
        summaries = {language: customer_advisory_summary(
            cast(str, scope[0]["name"]), meta, len(rows), targets, sv=language == "sv",
        ) for language in ("en", "sv")}
        return {"summary": summaries["en"], "summaries": summaries, "customer": scope[0]["name"], **meta}

    next_steps = []
    if counts["needs_review"] or counts["unassessed"]:
        next_steps.append("Check devices with missing, old or uncertain assessments.")
    if counts["risk_accepted"]:
        next_steps.append("Review accepted risks separately. They are not fixes.")
    assignment = Counter(str(row["owner"]) for row in rows if row["bucket"] in {"Unresolved", "Needs review"})
    if assignment["Not assigned"]:
        next_steps.append(f"Open findings with no assignee: {assignment['Not assigned']}.")
    meta["next_steps"] = next_steps
    scope_label = (f"Report includes {len(scope)} customer{'' if len(scope) == 1 else 's'} · "
                   f"{len(rows)} device{'' if len(rows) == 1 else 's'} · Report as of: {as_of}")
    identifier = ", ".join(cves[:20]) if cves else advisory_id
    if len(cves) > 20:
        identifier += f" (+{len(cves) - 20} more in source)"
    rating_label = f"{rating} {score:.1f}" if score is not None else rating
    distinct_id = advisory_id if advisory_id not in cves and cves else None
    source_line = (f"{distinct_id or 'Vendor advisory'}: {source_url}" if source_url
                   else distinct_id or "Vendor advisory: unavailable")
    other_closed = counts["completed"] - counts["fixed"] - counts["risk_accepted"]
    shown = sum(cast(int, target["count"]) for target in targets[:12])
    summary = "\n".join([
        identifier,
        _display(title),
        *[f"{entry['cve']}: {entry['description']}" if len(cves) > 1 else entry["description"]
          for entry in context],
        rating_label,
        source_line,
        *_cve_links(cves, advisory_id),
        f"Published: {source.published_date or 'Unavailable'}",
        scope_label,
        _kev_text(cves, kev_matches, kev_label),
        f"Devices running affected software: {counts['affected_firmware']}",
        f"Work remaining: {counts['unresolved']}",
        "Affected versions may include closed findings.",
        *(["Recommended action (fix / next step):"] + [
            f"• {target['product']} {target['installed_version']}: {target['count']} – {target['fix']}"
            for target in targets[:12]
        ] if targets else []),
        *(["First verified fix shown. Choose a compatible, supported version."]
          if _has_fix(targets[:12]) else []),
        *([f"Showing {shown} of {counts['unresolved']} devices. "
           f"{counts['unresolved'] - shown} devices in {len(targets) - 12} more version groups are in Excel."]
          if len(targets) > 12 else []),
        f"Status for all {len(rows)} devices:",
        f"Work remaining: {counts['unresolved']} · Needs review: {counts['needs_review']} · "
        f"Not assessed: {counts['unassessed']}",
        f"Completed: {counts['completed']} (verified fixes: {counts['fixed']}, "
        f"risk accepted: {counts['risk_accepted']}"
        + (f", closed another way: {other_closed}" if other_closed else "")
        + f") · Not affected: {counts['not_affected']}",
        *(["Next steps:", *next_steps] if next_steps else []),
        "Only registered devices are included. "
        "A software match does not prove the vulnerability can be exploited. "
        "Unchecked devices may still be affected.",
    ])
    return {**meta, "summary": summary, "rows": rows}


def customer_advisory_summary(
    customer: str, meta: dict[str, object], total: int, targets: list[dict[str, object]], *, sv: bool = False,
) -> str:
    """One customer's aggregate status only, with no hostnames, IDs or internal notes."""
    grade = str(meta["severity"] or "Unscored")
    if sv:
        grade = {"critical": "Kritisk", "high": "Hög", "medium": "Medel", "low": "Låg",
                 "informational": "Information", "none": "Ingen"}.get(grade.lower(), "Ej angiven")
    cves = cast(list[str], meta["cves"])
    identifier = ", ".join(cves[:20]) if cves else str(meta["advisory_id"])
    if len(cves) > 20:
        identifier += f" (+{len(cves) - 20} " + ("fler hos leverantören)" if sv else "more in source)")
    counts = cast(dict[str, int], meta["counts"])
    kev = cast(list[str], meta["kev_matches"])
    kev_label = _kev_text(cves, kev, str(meta["kev_label"]), sv=sv)
    distinct_id = str(meta["advisory_id"]) if cves and str(meta["advisory_id"]) not in cves else None
    source_label = distinct_id or ("Leverantörens säkerhetsmeddelande" if sv else "Vendor advisory")
    published = meta["published"] or ("Uppgift saknas" if sv else "Unavailable")
    device_label = (("registrerad enhet" if total == 1 else "registrerade enheter") if sv else
                    ("registered device" if total == 1 else "registered devices"))
    snapshot = "Lägesbild från" if sv else "Report as of"
    scope = f"{total} {device_label} · {snapshot}: {meta['as_of']}"
    lines = [
        f"{'Sårbarhetsinformation' if sv else 'Vulnerability information'} · {_display(customer)}",
        identifier,
        f"{_display(meta['title'])}",
        *[f"{entry['cve']}: {entry['description']}" if len(cves) > 1 else entry["description"]
          for entry in cast(list[dict[str, str]], meta.get("source_context", []))],
        grade + (f" {meta['cvss_base_score']:.1f}" if meta.get("cvss_base_score") is not None else ""),
        *([f"{source_label}: {meta['source_url']}"] if meta["source_url"] else
          [distinct_id] if distinct_id else []),
        *_cve_links(cves, str(meta["advisory_id"])),
        f"{'Publicerad' if sv else 'Published'}: {published}",
        scope,
        kev_label,
    ]
    affected = counts["affected_firmware"]
    uncertain = cast(int, meta["customer_uncertain_count"])
    if affected:
        lines.append(f"{affected} av {total} {device_label} kör en sårbar version." if sv else
                     f"{affected} of {total} {device_label} "
                     f"{'is' if affected == 1 else 'are'} running affected software.")
    else:
        lines.append("Inga registrerade enheter har bekräftats köra en sårbar version." if sv else
                     "No registered devices are confirmed to be running affected software.")
    if uncertain:
        lines.append(f"För {uncertain} enhet{'' if uncertain == 1 else 'er'} saknas en säker bedömning."
                     if sv else f"{uncertain} device{'' if uncertain == 1 else 's'} "
                     "could not be assessed with certainty.")
    if targets:
        lines += ["", "Rekommenderad åtgärd: Uppdatera berörda enheter där en lämplig fix finns." if sv else
                  "Recommended action: Update affected devices where a suitable fix is available."]
        for target in targets[:12]:
            fix = str(target["fix"])
            if fix == "Not confirmed":
                action = "Kontakta leverantören för råd" if sv else "Check with the vendor"
            elif fix == "No compatible fix confirmed":
                action = "Ingen kompatibel fix bekräftad" if sv else fix
            else:
                action = (fix.replace("; verify separately", "; kontrollera separat").replace(
                    "; model compatibility not verified", "; modellkompatibilitet ej verifierad")
                    if sv else fix)
            version = _display(target["installed_version"]) if target["installed_version"] else (
                "Okänd" if sv else "Unknown")
            lines.append(f"• {_display(target['product'])} {version}: {target['count']} – {action}.")
        if _has_fix(targets[:12]):
            lines.append("Välj en kompatibel version som stöds." if sv else
                         "Choose a compatible, supported version.")
        if any(target["fix"] in {"Not confirmed", "No compatible fix confirmed"} for target in targets):
            lines.append("Om en fix saknas, följ leverantörens råd." if sv else
                         "If no fix is confirmed, follow the vendor's guidance.")
        if len(targets) > 12:
            shown = sum(cast(int, target["count"]) for target in targets[:12])
            hidden = sum(cast(int, target["count"]) for target in targets[12:])
            lines.append(f"Visar {shown} av {affected} berörda enheter. "
                         f"{hidden} enheter i {len(targets) - 12} ytterligare versionsgrupper visas inte."
                         if sv else f"Showing {shown} of {affected} affected devices. "
                         f"{hidden} devices in {len(targets) - 12} more version groups are not shown.")
    if uncertain:
        lines += ["", "Kontrollera även enheter där bedömningen är osäker." if sv else
                  "Check devices where the assessment is uncertain."]

    if total:
        disclaimer = ("Bara registrerade enheter ingår. "
                      "En sårbar version innebär inte att enheten har utsatts för en attack." if sv else
                      "Only registered devices are included. "
                      "An affected version does not prove an attack occurred.")
    else:
        disclaimer = ("Inga registrerade enheter ingår. Det går därför inte att avgöra om ni är berörda."
                      if sv else "No registered devices are included. Your exposure cannot be determined.")
    lines += ["", disclaimer]
    return "\n".join(lines)
