"""Review and handled queues; a workflow decision is not a verified fix."""
from __future__ import annotations

from datetime import datetime
from typing import cast
from uuid import UUID

from sqlalchemy import Engine, func, literal, select

from fortiwatch.db import Asset, AssetObservation, EvaluationHistory, Finding, Site
from fortiwatch.findings import _assessment_fingerprint, _latest_revision_hash, _outside_current_product_scope
from fortiwatch.fix_versions import VERIFIED_RELEASE_FIX
from fortiwatch.inventory import TrustedPrincipal, authorize, effective_team, team_scope_conditions
from fortiwatch.matching import DOCUMENTED_FORTIOS_FIX, NO_FORTIOS_STATUS_REASON
from fortiwatch.msrc import evidence_context
from fortiwatch.workflow_status import COMPLETED_DECISIONS, current_workflow_state, latest_workflow_for_assets

VERIFIED_NEGATIVE = "explicit known_not_affected rules cover installed product and version"


def verification_reason(reason: str, stale: bool) -> tuple[str, str, bool]:
    """Return a short evidence label, next step and shared-source flag."""
    if stale:
        return "Assessment is out of date", "Wait for reassessment; check System status if pending", False
    if reason == NO_FORTIOS_STATUS_REASON or "source parse failure" in reason:
        return "Vendor source incomplete", "Check System status and the vendor advisory", True
    lower = reason.casefold()
    if "component" in lower or "snort" in lower or "fxos" in lower:
        return "Component evidence incomplete", "Confirm the component version and mode", False
    if "installed version" in lower or "version grammar" in lower:
        return "Installed version needs review", "Confirm the installed version or build", False
    if "model" in lower or "hardware" in lower:
        return "Hardware evidence incomplete", "Confirm the device model and software version", False
    if "platform" in lower or "edition" in lower:
        return "Platform evidence incomplete", "Confirm the platform and edition", False
    return "Applicability evidence inconclusive", "Review the recorded assessment and vendor advisory", False


def technician_work_items(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, queue: str,
    site_id: UUID | None = None, team: str | None = None, customer: str | None = None,
    *, search: str = "", vendor: str = "", limit: int = 50, offset: int = 0,
    asset_id: UUID | None = None, site_ids: tuple[UUID, ...] = (), servers: bool | None = None,
) -> dict[str, object]:
    if (len(site_ids) > 25 or queue not in {"verification", "handled"} or not 1 <= limit <= 100
        or not 0 <= offset <= 10_000
        or len(search) > 120 or len(vendor) > 40 or search != search.strip() or vendor != vendor.strip()
        or customer is not None and (not 1 <= len(customer) <= 120 or customer != customer.strip()
                                     or not customer.isprintable())):
        raise ValueError("invalid technician work filters")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        scope_filter = [Asset.tenant_id == scope.tenant_id, Asset.retired_at.is_(None),
                        *team_scope_conditions(team, scope.tenant_id)]
        if servers is not None:
            scope_filter.append((func.lower(Asset.vendor) == "microsoft") == servers)
        if site_ids:
            scope_filter.append(Asset.site_id.in_(site_ids))
        if site_id is not None:
            scope_filter.append(Asset.site_id == site_id)
        if asset_id is not None:
            scope_filter.append(Asset.id == asset_id)
        customer_options = list(connection.scalars(select(Asset.customer_name).where(
            *scope_filter, Asset.customer_name.is_not(None),
        ).distinct().order_by(Asset.customer_name).limit(101)))
        if customer is not None:
            scope_filter.append(Asset.customer_name == customer)
        # Verification may include stale former positive/negative assessments. Handled can
        # only contain current evidence, and a negative needs an observed transition.
        previous_affected = select(EvaluationHistory.evaluated_at).where(
            EvaluationHistory.tenant_id == Finding.tenant_id,
            EvaluationHistory.asset_id == Finding.asset_id,
            EvaluationHistory.vendor == Finding.vendor,
            EvaluationHistory.vendor_advisory_id == Finding.vendor_advisory_id,
            EvaluationHistory.revision_sha256 == Finding.latest_revision_sha256,
            EvaluationHistory.asset_fingerprint != Finding.latest_asset_fingerprint,
            EvaluationHistory.match_state == "AFFECTED",
            EvaluationHistory.evaluated_at < Finding.evaluated_at,
        ).order_by(EvaluationHistory.evaluated_at.desc()).limit(1).correlate(Finding).scalar_subquery()
        observed_fix = select(AssetObservation.id).where(
            AssetObservation.tenant_id == Finding.tenant_id,
            AssetObservation.asset_id == Finding.asset_id,
            AssetObservation.old_version != AssetObservation.new_version,
            AssetObservation.new_version == Asset.version,
            AssetObservation.observed_at > previous_affected,
            AssetObservation.observed_at <= Finding.evaluated_at,
        ).correlate(Finding, Asset).exists()
        verified = (
            (Finding.match_state == "NOT_AFFECTED") & observed_fix
            & ((Finding.reason == VERIFIED_RELEASE_FIX)
               | ((Finding.vendor == "fortinet")
                  & Finding.reason.in_((VERIFIED_NEGATIVE, DOCUMENTED_FORTIOS_FIX))))
        )
        query = select(
            Asset.id, Asset.hostname, Asset.site_id, Site.name.label("site_name"),
            Asset.customer_name, effective_team(scope.tenant_id).label("effective_team"),
            Asset.vendor, Asset.product, Asset.version,
            Asset.model, Asset.platform, Asset.edition, Asset.last_verified_at,
            Finding.vendor.label("finding_vendor"), Finding.vendor_advisory_id, Finding.match_state,
            Finding.reason, Finding.evaluated_at,
            Finding.latest_asset_fingerprint, Finding.latest_revision_sha256,
            _latest_revision_hash().label("current_revision"),
            (verified if queue == "handled" else literal(False)).label("verified_fix"),
        ).join(Finding, (Finding.tenant_id == Asset.tenant_id) & (Finding.asset_id == Asset.id)).join(
            Site, (Site.tenant_id == Asset.tenant_id) & (Site.id == Asset.site_id),
        ).where(*scope_filter, ~_outside_current_product_scope())
        if queue == "handled":
            query = query.where((Finding.match_state == "AFFECTED") | verified)
        if vendor:
            query = query.where(Finding.vendor == vendor)
        windows = evidence_context(connection, servers is not False and vendor in ("", "microsoft"))
        rows = list(connection.execute(query).mappings())
        workflow = latest_workflow_for_assets(
            connection, scope.tenant_id, {row.id for row in rows}, include_details=True,
        ) if queue == "handled" else {}
        entries: list[dict[str, object]] = []
        source_gaps: set[tuple[str, str]] = set()
        for row in rows:
            stale = (row.current_revision != row.latest_revision_sha256
                     or _assessment_fingerprint(
                         dict(row), row.vendor_advisory_id, row.latest_revision_sha256,
                         reason=row.reason, windows=windows,
                     ) != row.latest_asset_fingerprint
                     or row.finding_vendor == "microsoft" and (windows.source_stale(row.vendor_advisory_id)
                         or windows.observation_stale(row.last_verified_at)))
            if search and search.casefold() not in " ".join(
                str(value or "") for value in (row.hostname, row.site_name, row.customer_name,
                                                row.product, row.vendor_advisory_id)
            ).casefold():
                continue
            item = {"asset_id": row.id, "hostname": row.hostname, "site_name": row.site_name,
                    "site_id": row.site_id, "customer": row.customer_name, "team": row.effective_team,
                    "vendor": row.finding_vendor, "advisory_id": row.vendor_advisory_id,
                    "version": row.version, "product": row.product, "date": row.evaluated_at}
            if queue == "verification":
                if not stale and row.match_state != "UNKNOWN":
                    continue
                evidence, step, shared_gap = verification_reason(row.reason, stale)
                if shared_gap:
                    source_gaps.add((row.finding_vendor, row.vendor_advisory_id))
                    continue
                item.update({"evidence": evidence, "next_step": step, "outcome": "OPEN"})
            else:
                if stale:
                    continue
                event = workflow.get((row.id, row.finding_vendor, row.vendor_advisory_id))
                state = current_workflow_state(
                    event, row.latest_revision_sha256, row.latest_asset_fingerprint, False,
                )
                if row.verified_fix:
                    item.update({"outcome": "VERIFIED_FIXED",
                                 "evidence": "Updated inventory is vendor not affected"})
                elif row.match_state == "AFFECTED" and event is not None and state in COMPLETED_DECISIONS:
                    item.update({"outcome": state, "evidence": event.get("reason"),
                                 "date": event.get("created_at"), "expires_at": event.get("expires_at"),
                                 "ticket": event.get("ticket_reference")})
                else:
                    continue
            entries.append(item)
        entries.sort(key=lambda item: (
            (1 if queue == "verification" else -1) * cast(datetime, item["date"]).timestamp(),
            str(item["hostname"]), str(item["advisory_id"]), str(item["asset_id"]),
        ))
        return {"items": entries[offset:offset + limit], "total": len(entries),
                "source_gap_advisories": len(source_gaps), "customers": customer_options[:100],
                "customers_truncated": len(customer_options) > 100}
