"""Grant-scoped site directory and current asset impact summaries."""

from collections import Counter
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import cast
from uuid import UUID

from sqlalchemy import ColumnElement, Connection, Engine, case, func, or_, select

from beacon.db import Asset, Finding, MspGrant, PrincipalGrant, Site, Tenant
from beacon.findings import _assessment_fingerprint, _latest_revision_hash, _outside_current_product_scope
from beacon.inventory import (
    TrustedPrincipal,
    authorize,
    global_role,
    managed_account_access,
    managed_device_permissions,
    set_directory_scope,
)
from beacon.msrc import evidence_context
from beacon.product_scope import candidate_totals, candidates_for_asset
from beacon.workflow_status import COMPLETED_DECISIONS, current_workflow_state, latest_workflow_for_assets


def _site_impact(
    engine: Engine, principal: TrustedPrincipal, workspace: UUID, sites: list[UUID], servers: bool,
) -> dict[UUID, Counter[str]]:
    impact: dict[UUID, Counter[str]] = {site: Counter() for site in sites}
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as conn, conn.begin():
        authorize(conn, principal, workspace)
        assets = {row["id"]: dict(row) for row in conn.execute(select(
            Asset.id, Asset.site_id, Asset.vendor, Asset.product, Asset.version,
            Asset.platform, Asset.edition, Asset.model, Asset.last_verified_at,
        ).where(Asset.tenant_id == workspace, Asset.site_id.in_(sites),
                (func.lower(Asset.vendor) == "microsoft") == servers,
                Asset.retired_at.is_(None))).mappings()}
        if not assets:
            return impact
        windows = evidence_context(conn, servers)
        totals = candidate_totals(conn, {cast(str, asset["vendor"]) for asset in assets.values()})
        rows = conn.execute(select(
            Finding.asset_id, Finding.vendor, Finding.vendor_advisory_id, Finding.match_state,
            Finding.latest_asset_fingerprint, Finding.latest_revision_sha256, Finding.reason,
            _latest_revision_hash().label("current_revision"),
            _outside_current_product_scope().label("outside_scope"),
        ).join(Asset, (Asset.tenant_id == Finding.tenant_id) & (Asset.id == Finding.asset_id))
            .where(Finding.tenant_id == workspace, Asset.site_id.in_(sites),
                   (Finding.vendor == "microsoft") == servers, Asset.retired_at.is_(None))
        ).mappings().yield_per(500)
        affected_assets: set[UUID] = set()
        uncertain_assets: set[UUID] = set()
        assessed: Counter[UUID] = Counter()
        positives: list[tuple[UUID, str, str, str, str]] = []
        for row in rows:
            asset_id = row["asset_id"]
            if row["outside_scope"]:
                continue
            assessed[asset_id] += 1
            fingerprint = _assessment_fingerprint(
                assets[asset_id],
                row["vendor_advisory_id"],
                row["latest_revision_sha256"],
                reason=row["reason"], windows=windows,
            )
            stale = (row["latest_asset_fingerprint"] != fingerprint
                     or row["latest_revision_sha256"] != row["current_revision"]
                     or servers and (windows.source_stale(row["vendor_advisory_id"])
                         or windows.observation_stale(assets[asset_id]["last_verified_at"])))
            if stale or row["match_state"] == "UNKNOWN":
                uncertain_assets.add(asset_id)
            elif row["match_state"] == "AFFECTED":
                affected_assets.add(asset_id)
                positives.append((
                    asset_id, row["vendor"], row["vendor_advisory_id"],
                    row["latest_revision_sha256"], fingerprint,
                ))
        events = latest_workflow_for_assets(conn, workspace, affected_assets)
        now = datetime.now(UTC)
        for asset_id, vendor, advisory_id, revision, fingerprint in positives:
            state = current_workflow_state(
                events.get((asset_id, vendor, advisory_id)), revision, fingerprint, False, now,
            )
            if state not in COMPLETED_DECISIONS:
                impact[assets[asset_id]["site_id"]]["open_findings"] += 1
        for asset_id, asset in assets.items():
            site = impact[asset["site_id"]]
            site["assets"] += 1
            site["affected_assets"] += int(asset_id in affected_assets)
            required = candidates_for_asset(totals, cast(str, asset["vendor"]), cast(str, asset["product"]))
            site["uncertain_assets"] += int(
                asset_id in uncertain_assets or not assessed[asset_id] or assessed[asset_id] < required,
            )
    return impact


def msp_workspaces(
    engine: Engine, principal: TrustedPrincipal, limit: int, offset: int,
    *, connection: Connection | None = None,
) -> dict[str, object]:
    """List authorized active customer identities, without assessing their device inventory."""
    with (nullcontext(connection) if connection is not None else engine.begin()) as conn:
        set_directory_scope(conn, principal)
        msp_role = global_role(principal.id, principal.entra_session_hash)
        local_role = select(PrincipalGrant.role).where(
            PrincipalGrant.principal_id == principal.id, PrincipalGrant.tenant_id == Tenant.id,
        ).correlate(Tenant).scalar_subquery()
        role: ColumnElement[str] = func.coalesce(
            msp_role, local_role, case((Tenant.pilot_imported_by == principal.id, "analyst")),
        )
        if principal.entra_session_hash is not None:
            role = msp_role
        rows = conn.execute(select(
            Tenant.id, Tenant.name, Tenant.customer_code, Tenant.cmdb_id,
            (role == "admin").label("can_manage"),
            role.in_(("admin", "analyst")).label("can_record"),
        ).where(Tenant.deleted_at.is_(None), Tenant.retired_at.is_(None), role.is_not(None))
            .order_by(Tenant.name, Tenant.id).limit(limit + 1).offset(offset)).mappings().all()
        permissions = managed_device_permissions(conn, principal.id)
        global_technician = conn.scalar(select(msp_role)) == "analyst"
    items = [dict(row) for row in rows[:limit]]
    if global_technician:
        for item in items:
            item["can_batch_devices"] = True
    if permissions:
        for item in items:
            item["can_edit_devices"] = "edit_devices" in permissions
            item["can_decommission_devices"] = "decommission_devices" in permissions
    if principal.feature_permissions is not None:
        for item in items:
            item["can_record"] = "advisories_write" in principal.feature_permissions
            item["can_write_devices"] = "devices_write" in principal.feature_permissions
            item["can_edit_devices"] = bool(principal.feature_permissions & {"devices_write", "edit_devices"})
            item["can_decommission_devices"] = "decommission_devices" in principal.feature_permissions
            item["can_report"] = "reports_export" in principal.feature_permissions
            item["can_export"] = (not principal.restricted_features
                                  or "reports_export" in principal.feature_permissions)
    return {"items": items, "has_more": len(rows) > limit}


def msp_overview(
    engine: Engine, principal: TrustedPrincipal, limit: int, offset: int, search: str, retired: bool = False,
    *, include_directory: bool = False, include_finding_impact: bool = True, servers: bool = False,
) -> dict[str, object]:
    with engine.begin() as conn:
        set_directory_scope(conn, principal)
        directory = select(
            Tenant.id.label("workspace_id"), Tenant.name.label("workspace"), Site.id.label("site_id"),
            Site.name.label("site"), Site.retired_at,
        )
        if include_directory:
            msp_role = global_role(principal.id, principal.entra_session_hash)
            local_role = select(PrincipalGrant.role).where(
                PrincipalGrant.principal_id == principal.id, PrincipalGrant.tenant_id == Tenant.id,
            ).correlate(Tenant).scalar_subquery()
            role: ColumnElement[str] = func.coalesce(
                msp_role, local_role, case((Tenant.pilot_imported_by == principal.id, "analyst")),
            )
            if principal.entra_session_hash is not None:
                role = msp_role
            directory = directory.add_columns(
                (role == "admin").label("can_manage"), role.in_(("admin", "analyst")).label("can_create"),
                or_(role == "admin", func.coalesce(msp_role == "analyst", False))
                .label("can_assign_customer_team"),
                Tenant.customer_code, Tenant.cmdb_id, Tenant.responsible_team,
                Tenant.retired_at.label("customer_retired_at"), Site.site_code,
            ).outerjoin(Site, Site.tenant_id == Tenant.id)
        else:
            directory = directory.join(Site, Site.tenant_id == Tenant.id).where(
                Site.retired_at.is_not(None) if retired else Site.retired_at.is_(None)
            )
        # Keep the predicate explicit as well as enforced by RLS.
        directory = directory.where(Tenant.deleted_at.is_(None), or_(
            Tenant.pilot_imported_by == principal.id,
            managed_account_access(principal.id),
            global_role(principal.id, principal.entra_session_hash).is_not(None),
            select(MspGrant.principal_id).where(MspGrant.principal_id == principal.id).exists(),
            select(PrincipalGrant.tenant_id).where(
                PrincipalGrant.principal_id == principal.id, PrincipalGrant.tenant_id == Tenant.id,
            ).exists(),
        ))
        if principal.entra_session_hash is not None:
            directory = directory.where(global_role(principal.id, principal.entra_session_hash).is_not(None))
        if search:
            identity = ([Tenant.customer_code.icontains(search, autoescape=True),
                         Tenant.cmdb_id.icontains(search, autoescape=True),
                         Site.site_code.icontains(search, autoescape=True)] if include_directory else [])
            directory = directory.where(or_(Tenant.name.icontains(search, autoescape=True),
                                            Site.name.icontains(search, autoescape=True), *identity))
        rows = conn.execute(directory.order_by(Tenant.name, Tenant.id, Site.name, Site.id)
                            .limit(limit + 1).offset(offset)).mappings().all()
    workspaces: dict[UUID, list[UUID]] = {}
    for row in rows[:limit]:
        if row["site_id"] is not None:
            workspaces.setdefault(cast(UUID, row["workspace_id"]), []).append(cast(UUID, row["site_id"]))
    if include_finding_impact:
        fields: tuple[str, ...] = ("assets", "affected_assets", "open_findings", "uncertain_assets")
        metrics = {workspace: _site_impact(engine, principal, workspace, sites, servers)
                   for workspace, sites in workspaces.items()}
    else:
        fields = ("assets",)
        metrics = {}
        # Directory uses active inventory totals only. Skip findings and workflow
        # while retaining the same tenant grants and per-tenant RLS.
        with engine.begin() as conn:
            for workspace, sites in workspaces.items():
                authorize(conn, principal, workspace)
                counts = {
                    site_id: asset_count
                    for site_id, asset_count in conn.execute(
                        select(Asset.site_id, func.count()).where(
                            Asset.tenant_id == workspace, Asset.site_id.in_(sites),
                (func.lower(Asset.vendor) == "microsoft") == servers,
                            Asset.retired_at.is_(None),
                        ).group_by(Asset.site_id)
                    ).tuples()
                }
                metrics[workspace] = {site: Counter(assets=counts.get(site, 0)) for site in sites}
    return {
        "items": [
            {**{key: value for key, value in row.items()
                if key != "retired_at" or retired or include_directory},
             **({"can_create": True, "can_assign_customer_team": True}
                if include_directory and "customers_write" in (principal.feature_permissions or ()) else {}),
             **{field: (metrics[row["workspace_id"]][row["site_id"]][field]
                                  if row["site_id"] is not None else 0)
                            for field in fields}}
            for row in rows[:limit]
        ],
        "has_more": len(rows) > limit,
    }
