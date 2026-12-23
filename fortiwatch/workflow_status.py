"""Current analyst decision status, separate from vendor applicability."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import cast
from uuid import UUID

from sqlalchemy import Connection, select, tuple_

from fortiwatch.advisory_routine import routine_csaf_revision
from fortiwatch.db import AdvisoryRevision, Finding, WorkflowEvent

COMPLETED_DECISIONS = frozenset({"RESOLVED", "ACCEPTED_RISK", "NOT_APPLICABLE"})


def decision_bucket(match_state: str, evaluation_stale: bool, workflow_state: str) -> str | None:
    """Classify current positive findings without hiding unknown or pending rechecks."""
    if match_state != "AFFECTED" or evaluation_stale:
        return None
    return "COMPLETE" if workflow_state in COMPLETED_DECISIONS else "OPEN"


def latest_workflow_for_assets(
    connection: Connection, tenant_id: UUID, asset_ids: set[UUID], *, include_details: bool = False,
    revision_comparisons: dict[tuple[str, str, str, str], bool] | None = None,
) -> dict[tuple[UUID, str, str], dict[str, object]]:
    """Read latest events for authorized asset IDs with an explicit tenant predicate."""
    latest: dict[tuple[UUID, str, str], dict[str, object]] = {}
    ids = sorted(asset_ids)
    details = (WorkflowEvent.reason, WorkflowEvent.ticket_reference) if include_details else ()
    for start in range(0, len(ids), 250):
        rows = connection.execute(select(
            WorkflowEvent.asset_id, WorkflowEvent.vendor,
            WorkflowEvent.vendor_advisory_id, WorkflowEvent.state,
            WorkflowEvent.revision_sha256, WorkflowEvent.asset_fingerprint,
            WorkflowEvent.expires_at, WorkflowEvent.created_at, *details,
        ).where(
            WorkflowEvent.tenant_id == tenant_id,
            WorkflowEvent.asset_id.in_(ids[start:start + 250]),
        ).distinct(
            WorkflowEvent.asset_id, WorkflowEvent.vendor, WorkflowEvent.vendor_advisory_id,
        ).order_by(
            WorkflowEvent.asset_id, WorkflowEvent.vendor, WorkflowEvent.vendor_advisory_id,
            WorkflowEvent.created_at.desc(), WorkflowEvent.id.desc(),
        )).mappings()
        for row in rows:
            key = (cast(UUID, row["asset_id"]), cast(str, row["vendor"]),
                   cast(str, row["vendor_advisory_id"]))
            latest[key] = dict(row)
    if not latest:
        return latest
    # Compare only changed revisions on assessed assets. Cache per advisory pair, not per device.
    candidate_revisions: dict[tuple[UUID, str, str], str] = {}
    for start in range(0, len(ids), 250):
        current = connection.execute(select(
            Finding.asset_id, Finding.vendor, Finding.vendor_advisory_id,
            Finding.latest_revision_sha256, Finding.latest_asset_fingerprint,
        ).where(Finding.tenant_id == tenant_id, Finding.asset_id.in_(ids[start:start + 250]),
                Finding.match_state == "AFFECTED")).mappings()
        for row in current:
            key = row.asset_id, row.vendor, row.vendor_advisory_id
            previous = latest.get(key)
            if (previous and previous["revision_sha256"] != row.latest_revision_sha256
                and previous["asset_fingerprint"] == row.latest_asset_fingerprint):
                candidate_revisions[key] = row.latest_revision_sha256
    comparisons = revision_comparisons if revision_comparisons is not None else {}
    needed: set[tuple[str, str, str]] = set()
    for key, current_revision in candidate_revisions.items():
        _, vendor, advisory = key
        previous_digest = cast(str, latest[key]["revision_sha256"])
        if (vendor, advisory, previous_digest, current_revision) in comparisons:
            continue
        needed.add((vendor, advisory, current_revision))
        needed.add((vendor, advisory, previous_digest))
    revisions = sorted(needed)
    raw_by_key: dict[tuple[str, str, str], bytes] = {}
    for start in range(0, len(revisions), 100):
        raw = connection.execute(select(
            AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
            AdvisoryRevision.content_sha256, AdvisoryRevision.raw_evidence,
        ).where(tuple_(AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                       AdvisoryRevision.content_sha256).in_(revisions[start:start + 100])))
        raw_by_key.update({(vendor, advisory, digest): data for vendor, advisory, digest, data in raw})
    for key, digest in candidate_revisions.items():
        _, vendor, advisory = key
        old_digest = cast(str, latest[key]["revision_sha256"])
        pair = vendor, advisory, old_digest, digest
        if pair not in comparisons:
            old_raw = raw_by_key.get((vendor, advisory, old_digest))
            new_raw = raw_by_key.get((vendor, advisory, digest))
            comparisons[pair] = bool(
                old_raw and new_raw and routine_csaf_revision(old_raw, new_raw),
            )
        if comparisons[pair]:
            latest[key]["equivalent_revision_sha256"] = digest
    return latest


def current_workflow_state(
    event: Mapping[str, object] | None, revision_sha256: str, asset_fingerprint: str,
    evaluation_stale: bool, now: datetime | None = None,
) -> str:
    if evaluation_stale:
        return "RECHECK_PENDING"
    if event is None:
        return "NEW"
    expires_at = event.get("expires_at")
    matching_revision = revision_sha256 in (
        event.get("revision_sha256"), event.get("equivalent_revision_sha256"),
    )
    if (not matching_revision
        or event.get("asset_fingerprint") != asset_fingerprint
        or isinstance(expires_at, datetime) and expires_at <= (now or datetime.now(UTC))):
        return "NEEDS_REVIEW"
    return cast(str, event["state"])
