"""Scoped changes for the technician queue, not delivery attempts."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import UUID

from sqlalchemy import Engine, func, select, tuple_

from beacon import direct_vendor_evidence as direct
from beacon.cisco_matching import cisco_finding_metadata, cisco_matched_cve_indices, cisco_matched_cvss
from beacon.csaf import normalize_csaf
from beacon.db import AdvisoryRevision, Asset, Finding, NotificationOutbox, Site, WorkflowEvent
from beacon.findings import _assessment_fingerprint, _fortinet_affected_indices, _latest_revision_hash
from beacon.inventory import TrustedPrincipal, authorize, effective_team, team_scope_conditions
from beacon.kev_db import matched_kev_entries
from beacon.severity import matched_cvss_scores
from beacon.software_identity import inventory_product
from beacon.workflow_status import COMPLETED_DECISIONS, current_workflow_state, latest_workflow_for_assets

LOOKBACK = timedelta(days=7)
CANDIDATE_LIMIT = 1_000
KINDS = frozenset({"NEW_AFFECTED", "REOPENED_AFFECTED", "SEVERITY_ESCALATED"})


@dataclass(frozen=True)
class NoticeSignal:
    at: datetime
    vendor: str
    advisory: str
    revision: str
    kind: str
    team: str | None
    customer: str | None
    asset: UUID
    hostname: str
    site: UUID
    site_name: str
    high_priority: bool = False
    cves: frozenset[str] = frozenset()


def group_notices(signals: list[NoticeSignal], kev: set[str]) -> list[dict[str, object]]:
    """One summary per source change and exact team/customer scope."""
    groups: dict[tuple[object, ...], dict[str, object]] = {}
    seen_assets: dict[tuple[object, ...], set[UUID]] = {}
    sites: dict[tuple[object, ...], set[UUID]] = {}
    ordered = sorted(
        signals, key=lambda row: (row.at, row.vendor, row.advisory, str(row.asset)), reverse=True,
    )
    for entry in ordered:
        known_exploited = bool(entry.cves & kev)
        if (entry.kind in {"NEW_AFFECTED", "REOPENED_AFFECTED"}
            and not (entry.high_priority or known_exploited)):
            continue
        key = (entry.team, entry.customer, entry.vendor, entry.advisory,
               entry.revision, entry.kind, entry.at.astimezone(UTC).date(),
               None if entry.team and entry.customer else entry.asset)
        row = groups.setdefault(key, {
            "created_at": entry.at, "vendor": entry.vendor, "advisory_id": entry.advisory, "type": entry.kind,
            "team": entry.team, "customer": entry.customer, "assets": [], "asset_count": 0, "site_count": 0,
            "kev": False,
        })
        asset_set = seen_assets.setdefault(key, set())
        site_set = sites.setdefault(key, set())
        if entry.asset not in asset_set:
            if len(asset_set) < 20:
                cast(list[dict[str, str]], row["assets"]).append(
                    {"hostname": entry.hostname, "site": entry.site_name},
                )
            asset_set.add(entry.asset)
            site_set.add(entry.site)
        row["asset_count"] = len(asset_set)
        row["site_count"] = len(site_set)
        row["kev"] = bool(row["kev"] or known_exploited)
    return list(groups.values())


def _asset_priority(vendor: str, advisory: str, raw: bytes, source: str, product: str,
                    platform: str | None, pointers: list[str],
                    digest: str | None = None) -> tuple[bool, frozenset[str]]:
    try:
        if direct.is_source(vendor, source):
            document = direct.read(vendor, raw, source, expected_digest=digest, expected_id=advisory)
            positive = direct.positive_map(vendor, document)
            scores = direct.scores_for(vendor, document, pointers)
            cves = frozenset(cve for pointer in pointers for cve in positive.get(pointer, ()))
        elif vendor == "fortinet":
            parsed = normalize_csaf(raw, source)
            entries = cast(list[dict[str, object]], parsed["entries"])
            scores = matched_cvss_scores(entries, product, platform, pointers)
            ids = _fortinet_affected_indices(pointers)
            cves = frozenset(cast(str, entries[i]["cve"]) for i in ids
                             if i < len(entries) and isinstance(entries[i].get("cve"), str))
        elif vendor == "cisco":
            metadata = cisco_finding_metadata(raw, advisory)
            scores = cisco_matched_cvss(metadata.entries, metadata.cves, pointers)
            cves = frozenset(metadata.cves[i] for i in cisco_matched_cve_indices(metadata, product, pointers)
                             if i in metadata.cves)
        else:
            return False, frozenset()
    except direct.SOURCE_ERRORS:
        return False, frozenset()
    return any(score["severity"] in {"CRITICAL", "HIGH"} for score in scores), cves


def action_notices(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    site_id: UUID | None = None, team: str | None = None, customer: str | None = None,
    *, now: datetime | None = None, servers: bool | None = None,
) -> dict[str, object]:
    current = now or datetime.now(UTC)
    earliest = current - LOOKBACK
    if customer is not None and (not 1 <= len(customer) <= 120 or customer != customer.strip()
                                 or not customer.isprintable()):
        raise ValueError("invalid customer filter")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        if scope.role == "viewer":
            raise PermissionError("action notices require analyst grant")
        scope_conditions = [Asset.tenant_id == scope.tenant_id, Asset.retired_at.is_(None),
                            *team_scope_conditions(team, scope.tenant_id)]
        if servers is not None:
            scope_conditions.append((func.lower(Asset.vendor) == "microsoft") == servers)
        if site_id is not None:
            scope_conditions.append(Asset.site_id == site_id)
        if customer is not None:
            scope_conditions.append(Asset.customer_name == customer)
        outbox = select(
            NotificationOutbox.created_at.label("event_at"), NotificationOutbox.event_type.label("kind"),
            NotificationOutbox.tenant_id, NotificationOutbox.asset_id, NotificationOutbox.vendor,
            NotificationOutbox.vendor_advisory_id, NotificationOutbox.revision_sha256,
            NotificationOutbox.asset_fingerprint,
        ).where(NotificationOutbox.tenant_id == scope.tenant_id, NotificationOutbox.created_at >= earliest,
                NotificationOutbox.event_type.in_(KINDS))
        expiration = select(
            WorkflowEvent.expires_at.label("event_at"), WorkflowEvent.tenant_id,
            WorkflowEvent.asset_id, WorkflowEvent.vendor, WorkflowEvent.vendor_advisory_id,
        ).where(WorkflowEvent.tenant_id == scope.tenant_id, WorkflowEvent.state == "ACCEPTED_RISK",
                WorkflowEvent.expires_at > earliest, WorkflowEvent.expires_at <= current)
        recent_assets_query = outbox.with_only_columns(
            NotificationOutbox.asset_id, NotificationOutbox.vendor, NotificationOutbox.vendor_advisory_id,
        ).join(Asset, (Asset.tenant_id == NotificationOutbox.tenant_id)
               & (Asset.id == NotificationOutbox.asset_id)).where(*scope_conditions)
        recent_assets = list(connection.execute(
            recent_assets_query.order_by(NotificationOutbox.created_at.desc()).limit(CANDIDATE_LIMIT + 1),
        ))
        recent_expirations = list(connection.execute(expiration.join(
            Asset, (Asset.tenant_id == WorkflowEvent.tenant_id) & (Asset.id == WorkflowEvent.asset_id),
        ).where(*scope_conditions).order_by(WorkflowEvent.expires_at.desc()).limit(CANDIDATE_LIMIT + 1)))
        expiry_keys = [(row.asset_id, row.vendor, row.vendor_advisory_id) for row in recent_expirations]
        notice_keys = [(row.asset_id, row.vendor, row.vendor_advisory_id) for row in recent_assets]
        candidates = list(dict.fromkeys([*expiry_keys, *notice_keys]))
        if not candidates:
            return {"items": [], "truncated": False}
        # Bound details and source parsing; report incomplete slices instead of unqualified totals.
        keys = candidates[:CANDIDATE_LIMIT]
        from beacon.msrc import evidence_context

        windows = evidence_context(connection, any(key[1] == "microsoft" for key in keys))
        rows = list(connection.execute(select(
            Asset.id, Asset.hostname, Asset.site_id, Site.name.label("site_name"),
            Asset.customer_name, effective_team(scope.tenant_id).label("effective_team"),
            Asset.vendor, Asset.product, Asset.version,
            Asset.platform, Asset.edition, Asset.model, Asset.last_verified_at,
            Finding.vendor.label("finding_vendor"),
            Finding.vendor_advisory_id, Finding.latest_revision_sha256, Finding.latest_asset_fingerprint,
            Finding.evidence_pointers, Finding.reason, _latest_revision_hash().label("current_revision"),
        ).join(Finding, (Finding.tenant_id == Asset.tenant_id) & (Finding.asset_id == Asset.id))
        .join(Site, (Site.tenant_id == Asset.tenant_id) & (Site.id == Asset.site_id))
        .where(*scope_conditions, Finding.match_state == "AFFECTED",
               tuple_(Finding.asset_id, Finding.vendor, Finding.vendor_advisory_id).in_(keys))).mappings())
        rows = [row for row in rows if row.current_revision == row.latest_revision_sha256
                and _assessment_fingerprint(
                    dict(row), row.vendor_advisory_id, row.latest_revision_sha256,
                    reason=row.reason, windows=windows,
                ) == row.latest_asset_fingerprint
                and (row.finding_vendor != "microsoft" or not (windows.source_stale(row.vendor_advisory_id)
                    or windows.observation_stale(row.last_verified_at)))]
        active = {(row.id, row.finding_vendor, row.vendor_advisory_id): row for row in rows}
        workflow = latest_workflow_for_assets(connection, scope.tenant_id, {row.id for row in rows})
        source_keys = {(key[1], key[2], row.latest_revision_sha256) for key, row in active.items()}
        source_rows = connection.execute(select(
            AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id, AdvisoryRevision.content_sha256,
            AdvisoryRevision.raw_evidence, AdvisoryRevision.source_url,
        ).where(tuple_(AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                       AdvisoryRevision.content_sha256).in_(source_keys))) if source_keys else ()
        sources = {
            (row.vendor, row.vendor_advisory_id, row.content_sha256): (row.raw_evidence, row.source_url)
            for row in source_rows
        }
        signals: list[NoticeSignal] = []

        def add(key: tuple[UUID, str, str], at: datetime, kind: str) -> None:
            row = active[key]
            raw, source = sources.get((key[1], key[2], row.latest_revision_sha256), (b"", ""))
            priority, cves = _asset_priority(
                key[1], key[2], raw, source, inventory_product(key[1], row.product), row.platform,
                row.evidence_pointers, row.latest_revision_sha256,
            )
            signals.append(NoticeSignal(
                at, key[1], key[2], row.latest_revision_sha256, kind, row.effective_team, row.customer_name,
                row.id, row.hostname, row.site_id, row.site_name, priority, cves,
            ))

        if active:
            hits = outbox.where(tuple_(NotificationOutbox.asset_id, NotificationOutbox.vendor,
                                       NotificationOutbox.vendor_advisory_id).in_(active))
            for event in connection.execute(hits):
                key = event.asset_id, event.vendor, event.vendor_advisory_id
                finding = active[key]
                if (event.revision_sha256 != finding.latest_revision_sha256
                    or event.asset_fingerprint != finding.latest_asset_fingerprint):
                    continue
                state = current_workflow_state(workflow.get(key), finding.latest_revision_sha256,
                                               finding.latest_asset_fingerprint, False, current)
                if state not in COMPLETED_DECISIONS:
                    add(key, event.event_at, event.kind)
            for key, finding in active.items():
                decision_event = workflow.get(key)
                if decision_event is None or decision_event["state"] != "ACCEPTED_RISK":
                    continue
                expiry = decision_event.get("expires_at")
                if isinstance(expiry, datetime) and earliest < expiry <= current and current_workflow_state(
                    decision_event, finding.latest_revision_sha256, finding.latest_asset_fingerprint, False,
                    expiry - timedelta(microseconds=1),
                ) == "ACCEPTED_RISK":
                    add(key, expiry, "RISK_EXPIRED")
        kev = set(matched_kev_entries(connection, set().union(*(entry.cves for entry in signals))))
        grouped = group_notices(signals, kev)
        truncated = max(len(candidates), len(recent_assets), len(recent_expirations)) > CANDIDATE_LIMIT
        return {"items": grouped[:50], "truncated": truncated or len(grouped) > 50}
