"""Append-only analyst decisions scoped to one tenant and exact finding evidence."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, insert, select

from fortiwatch.advisory_revisions import advisory_revision_order
from fortiwatch.db import AdvisoryRevision, Asset, Finding, WorkflowEvent
from fortiwatch.findings import _assessment_fingerprint
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.msrc import evidence_context
from fortiwatch.windows import WindowsEvidence

STATES = frozenset({
    "INVESTIGATING", "PLANNED", "RESOLVED", "ACCEPTED_RISK", "NOT_APPLICABLE", "AWAITING_VERIFICATION",
})


class WorkflowConflict(Exception):
    """The analyst submitted an obsolete workflow or evidence version."""


@dataclass(frozen=True)
class WorkflowChange:
    state: str
    reason: str
    expected_event_id: UUID | None
    expected_revision_sha256: str
    expected_asset_fingerprint: str
    ticket_reference: str | None = None
    expires_at: datetime | None = None


BATCH_CLOSURE_STATES = frozenset({"NOT_APPLICABLE", "RESOLVED"})
BATCH_STATES = BATCH_CLOSURE_STATES | {"INVESTIGATING", "PLANNED"}
MAX_WORKFLOW_BATCH_SIZE = 25


@dataclass(frozen=True)
class WorkflowTarget:
    asset_id: UUID
    expected_event_id: UUID | None
    expected_revision_sha256: str
    expected_asset_fingerprint: str


def _validate_change(change: WorkflowChange) -> None:
    if change.state not in STATES:
        raise ValueError("invalid workflow state")
    if not change.reason or change.reason != change.reason.strip() or len(change.reason) > 2000:
        raise ValueError("a reason of 1-2000 characters is required")
    if change.ticket_reference is not None and (
        not 1 <= len(change.ticket_reference) <= 200
        or change.ticket_reference != change.ticket_reference.strip()
    ):
        raise ValueError("invalid ticket reference")
    if len(change.expected_revision_sha256) != 64 or len(change.expected_asset_fingerprint) != 64:
        raise ValueError("invalid evidence identifiers")
    if change.expires_at is not None and (
        change.expires_at.tzinfo is None or change.expires_at <= datetime.now(UTC)
    ):
        raise ValueError("expiry must be a future UTC timestamp")
    if change.state == "ACCEPTED_RISK" and change.expires_at is None:
        raise ValueError("risk acceptance requires an expiry")
    if change.state != "ACCEPTED_RISK" and change.expires_at is not None:
        raise ValueError("expiry applies only to risk acceptance")


def _lock_assets(
    connection: Connection, tenant_id: UUID, asset_ids: Sequence[UUID],
) -> dict[UUID, dict[str, object]]:
    # Lock inventory first, in immutable asset ID order, like finding evaluation.
    # This serializes decisions with version edits, retirement and other decisions.
    rows = connection.execute(select(
        Asset.id, Asset.vendor, Asset.product, Asset.version, Asset.platform,
        Asset.edition, Asset.model, Asset.retired_at, Asset.last_verified_at,
    ).where(
        Asset.tenant_id == tenant_id, Asset.id.in_(asset_ids),
    ).order_by(Asset.id).with_for_update()).mappings()
    assets = {row["id"]: dict(row) for row in rows}
    if len(assets) != len(asset_ids):
        raise LookupError("finding not found in authorized tenant")
    return assets


def _latest_revision(connection: Connection, vendor: str, advisory_id: str) -> str | None:
    return connection.scalar(select(AdvisoryRevision.content_sha256).where(
        AdvisoryRevision.vendor == vendor,
        AdvisoryRevision.vendor_advisory_id == advisory_id,
    ).order_by(*advisory_revision_order()).limit(1))


def _append_workflow(
    connection: Connection, principal: TrustedPrincipal, tenant_id: UUID,
    asset_id: UUID, asset: Mapping[str, object], vendor: str, advisory_id: str,
    latest_revision: str | None, change: WorkflowChange, *, require_affected: bool = False,
    windows: WindowsEvidence | None = None,
) -> dict[str, object]:
    finding = connection.execute(select(
        Finding.latest_revision_sha256, Finding.latest_asset_fingerprint, Finding.match_state, Finding.reason,
    ).where(
        Finding.tenant_id == tenant_id, Finding.asset_id == asset_id,
        Finding.vendor == vendor, Finding.vendor_advisory_id == advisory_id,
    ).with_for_update()).one_or_none()
    if finding is None:
        raise LookupError("finding not found in authorized tenant")
    if require_affected and finding.match_state != "AFFECTED":
        raise WorkflowConflict("batch selection requires current affected findings")
    if (asset["retired_at"] is not None or latest_revision != finding.latest_revision_sha256
        or _assessment_fingerprint(
            dict(asset), advisory_id, finding.latest_revision_sha256, reason=finding.reason, windows=windows,
        ) != finding.latest_asset_fingerprint
        or vendor == "microsoft" and (windows is None or windows.source_stale(advisory_id)
            or windows.observation_stale(asset["last_verified_at"]))):
        raise WorkflowConflict("finding evidence needs reevaluation")
    latest = connection.scalar(select(WorkflowEvent.id).where(
        WorkflowEvent.tenant_id == tenant_id, WorkflowEvent.asset_id == asset_id,
        WorkflowEvent.vendor == vendor, WorkflowEvent.vendor_advisory_id == advisory_id,
    ).order_by(WorkflowEvent.created_at.desc(), WorkflowEvent.id.desc()).limit(1))
    if (latest != change.expected_event_id
        or finding.latest_revision_sha256 != change.expected_revision_sha256
        or finding.latest_asset_fingerprint != change.expected_asset_fingerprint):
        raise WorkflowConflict("workflow or finding evidence changed")
    event_id = uuid4()
    connection.execute(insert(WorkflowEvent).values(
        tenant_id=tenant_id, id=event_id, asset_id=asset_id,
        vendor=vendor, vendor_advisory_id=advisory_id, state=change.state,
        reason=change.reason, actor_id=principal.id,
        revision_sha256=finding.latest_revision_sha256,
        asset_fingerprint=finding.latest_asset_fingerprint,
        ticket_reference=change.ticket_reference, expires_at=change.expires_at,
    ))
    from fortiwatch.audit import record_audit

    record_audit(connection, tenant_id, principal.id, "WORKFLOW_CHANGED", event_id)
    return {"id": event_id, "state": change.state, "reason": change.reason,
            "revision_sha256": finding.latest_revision_sha256}


def change_workflow(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    asset_id: UUID, vendor: str, advisory_id: str, change: WorkflowChange,
) -> dict[str, object]:
    _validate_change(change)
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        asset = _lock_assets(connection, scope.tenant_id, [asset_id])[asset_id]
        windows = evidence_context(connection, vendor == "microsoft")
        revision = _latest_revision(connection, vendor, advisory_id)
        return _append_workflow(
            connection, principal, scope.tenant_id, asset_id, asset, vendor, advisory_id, revision, change,
            windows=windows,
        )


def change_workflow_batch(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    vendor: str, advisory_id: str, state: str, reason: str, targets: Sequence[WorkflowTarget],
    ticket_reference: str | None = None,
) -> list[dict[str, object]]:
    """Record the same analyst decision on explicitly named findings in one transaction."""
    if state not in BATCH_STATES:
        raise ValueError("invalid batch workflow state")
    asset_ids = [target.asset_id for target in targets]
    if not 1 <= len(asset_ids) <= MAX_WORKFLOW_BATCH_SIZE or len(set(asset_ids)) != len(asset_ids):
        raise ValueError(f"batch workflow requires 1-{MAX_WORKFLOW_BATCH_SIZE} unique assets")
    changes = {target.asset_id: WorkflowChange(
        state, reason, target.expected_event_id, target.expected_revision_sha256,
        target.expected_asset_fingerprint, ticket_reference,
    ) for target in targets}
    for change in changes.values():
        _validate_change(change)
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        assets = _lock_assets(connection, scope.tenant_id, asset_ids)
        windows = evidence_context(connection, vendor == "microsoft")
        revision = _latest_revision(connection, vendor, advisory_id)
        events = {asset_id: _append_workflow(
            connection, principal, scope.tenant_id, asset_id, assets[asset_id],
            vendor, advisory_id, revision, changes[asset_id],
            require_affected=state in BATCH_CLOSURE_STATES, windows=windows,
        ) for asset_id in sorted(asset_ids)}
        return [{"asset_id": asset_id, **events[asset_id]} for asset_id in asset_ids]


def list_workflow_events(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    asset_id: UUID, vendor: str, advisory_id: str, limit: int = 100,
) -> list[dict[str, object]]:
    if not 1 <= limit <= 100:
        raise ValueError("invalid pagination")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        rows = connection.execute(select(
            WorkflowEvent.id, WorkflowEvent.state, WorkflowEvent.reason,
            WorkflowEvent.actor_id, WorkflowEvent.revision_sha256,
            WorkflowEvent.asset_fingerprint, WorkflowEvent.ticket_reference,
            WorkflowEvent.expires_at, WorkflowEvent.created_at,
        ).where(
            WorkflowEvent.tenant_id == scope.tenant_id, WorkflowEvent.asset_id == asset_id,
            WorkflowEvent.vendor == vendor, WorkflowEvent.vendor_advisory_id == advisory_id,
        ).order_by(WorkflowEvent.created_at.desc(), WorkflowEvent.id.desc()).limit(limit))
        return [dict(row) for row in rows.mappings()]
