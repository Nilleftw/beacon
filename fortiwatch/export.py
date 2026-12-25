"""Tenant-scoped bounded finding export with spreadsheet formula protection."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from itertools import count
from typing import cast
from uuid import UUID, uuid4

from sqlalchemy import Engine, case, select

from fortiwatch.db import AdvisoryRevision, Asset, Finding
from fortiwatch.findings import _assessment_fingerprint, _latest_revision_hash, _outside_current_product_scope
from fortiwatch.inventory import TrustedPrincipal, authorize, team_scope_conditions
from fortiwatch.msrc import evidence_context
from fortiwatch.workflow_status import current_workflow_state, decision_bucket, latest_workflow_for_assets

MAX_EXPORT_ROWS = 1000
HEADERS = (
    "hostname", "product", "version", "match_state", "workflow_state", "exposure_state",
    "vendor", "advisory_id", "reason", "evidence_pointers", "revision_sha256",
    "source_url", "evaluated_at_utc", "evaluation_stale",
)


class ExportTooLarge(Exception):
    """An export would silently omit findings."""


def safe_cell(value: object) -> str:
    if isinstance(value, datetime):
        result = value.isoformat()
    elif isinstance(value, (list, dict)):
        result = json.dumps(value, separators=(",", ":"))
    elif value is None:
        result = ""
    else:
        result = str(value)
    if result.lstrip("\ufeff \t\r\n").startswith(("=", "+", "-", "@")) or result.startswith((
        "\t", "\r", "\n", "\ufeff",
    )):
        return "'" + result
    return result


def export_findings(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    match_state: str | None = None, site_id: UUID | None = None,
    vendor: str | None = None, product: str | None = None,
    decision: str | None = None, *, asset_id: UUID | None = None,
    team_scope: str | None = None, servers: bool | None = None,
) -> bytes:
    if match_state not in (None, "AFFECTED", "NOT_AFFECTED", "UNKNOWN"):
        raise ValueError("invalid match state")
    if decision not in (None, "OPEN", "COMPLETE"):
        raise ValueError("invalid decision filter")
    if (vendor is not None and (not 1 <= len(vendor) <= 40 or vendor != vendor.strip())
        or product is not None and (not 1 <= len(product) <= 80 or product != product.strip())):
        raise ValueError("invalid finding filter")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        windows = evidence_context(connection, servers is not False and vendor in (None, "microsoft"))
        query = select(
            Finding.asset_id, Asset.hostname, Asset.product, Asset.version, Asset.platform, Asset.edition,
            Asset.model, Asset.last_verified_at, Finding.latest_asset_fingerprint, Finding.match_state,
            Finding.exposure_state, Finding.vendor,
            Finding.vendor_advisory_id.label("advisory_id"), Finding.reason,
            Finding.evidence_pointers, Finding.latest_revision_sha256.label("revision_sha256"),
            AdvisoryRevision.source_url, Finding.evaluated_at.label("evaluated_at_utc"),
            _latest_revision_hash().label("current_revision_sha256"),
        ).join(Asset, (Finding.tenant_id == Asset.tenant_id) & (Finding.asset_id == Asset.id)).join(
            AdvisoryRevision,
            (Finding.vendor == AdvisoryRevision.vendor)
            & (Finding.vendor_advisory_id == AdvisoryRevision.vendor_advisory_id)
            & (Finding.latest_revision_sha256 == AdvisoryRevision.content_sha256),
        ).where(Finding.tenant_id == scope.tenant_id, ~_outside_current_product_scope(),
                *team_scope_conditions(team_scope, scope.tenant_id))
        if servers is not None:
            query = query.where((Finding.vendor == "microsoft") == servers)
        if match_state is not None:
            query = query.where(Finding.match_state == match_state)
        if decision is not None:
            query = query.where(Finding.match_state == "AFFECTED")
        if site_id is not None:
            query = query.where(Asset.site_id == site_id)
        if asset_id is not None:
            query = query.where(Finding.asset_id == asset_id)
        else:
            query = query.where(Asset.retired_at.is_(None))
        if vendor is not None:
            query = query.where(Finding.vendor == vendor)
        if product is not None:
            query = query.where(Asset.product == product)
        query = query.order_by(
            case((Finding.match_state == "AFFECTED", 0), else_=1),
            Asset.hostname, Finding.asset_id, Finding.vendor, Finding.vendor_advisory_id,
        )
        rows: list[dict[str, object]] = []
        for chunk_offset in count(0, 250):
            batch = [dict(row) for row in connection.execute(
                query.limit(250).offset(chunk_offset),
            ).mappings()]
            if not batch:
                break
            workflow = latest_workflow_for_assets(
                connection, scope.tenant_id, {cast(UUID, row["asset_id"]) for row in batch},
            )
            for values in batch:
                asset_stale = _assessment_fingerprint(
                    values, cast(str, values["advisory_id"]), cast(str, values["revision_sha256"]),
                    reason=values["reason"], windows=windows,
                ) != values["latest_asset_fingerprint"]
                source_stale = values.pop("current_revision_sha256") != values["revision_sha256"]
                values["evaluation_stale"] = (asset_stale or source_stale or values["vendor"] == "microsoft"
                    and (windows.source_stale(cast(str, values["advisory_id"]))
                        or windows.observation_stale(values["last_verified_at"])))
                key = (cast(UUID, values["asset_id"]), cast(str, values["vendor"]),
                       cast(str, values["advisory_id"]))
                values["workflow_state"] = current_workflow_state(
                    workflow.get(key), cast(str, values["revision_sha256"]),
                    cast(str, values["latest_asset_fingerprint"]),
                    cast(bool, values["evaluation_stale"]),
                )
                if decision is not None and decision_bucket(
                    cast(str, values["match_state"]), cast(bool, values["evaluation_stale"]),
                    cast(str, values["workflow_state"]),
                ) != decision:
                    continue
                rows.append(values)
                if len(rows) > MAX_EXPORT_ROWS:
                    raise ExportTooLarge("filtered export exceeds 1000 rows")
            if len(batch) < 250:
                break
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer, lineterminator="\r\n")
        writer.writerow(HEADERS)
        for row in rows:
            writer.writerow([safe_cell(row[column]) for column in HEADERS])
        from fortiwatch.audit import record_audit

        record_audit(connection, scope.tenant_id, principal.id, "FINDINGS_EXPORTED", uuid4())
        return buffer.getvalue().encode("utf-8-sig")
