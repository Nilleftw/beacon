"""Read-only Carbon status projection. Only public source indices survive a request."""

from collections import OrderedDict, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from threading import Lock
from typing import Any, cast
from uuid import UUID

from sqlalchemy import Connection, Engine, Select, case, func, select, tuple_

from beacon import cvelist
from beacon import direct_vendor_evidence as direct
from beacon.advisory_revisions import advisory_revision_order
from beacon.cisco_matching import CiscoMetadata, cisco_evidence_indices, cisco_finding_metadata
from beacon.csaf import normalize_csaf
from beacon.cvrf import CVRF_URL_PREFIX, CvrfAdvisory, normalize_cvrf
from beacon.db import (
    AdvisoryProductScope,
    AdvisoryRevision,
    Asset,
    Finding,
    KevSnapshot,
    TeamRegistration,
    Tenant,
)
from beacon.findings import (
    _assessment_fingerprint,
    _fortinet_affected_indices,
    _latest_revision_hash,
    _outside_current_product_scope,
)
from beacon.fix_versions import VERIFIED_RELEASE_FIX
from beacon.inventory import TrustedPrincipal, global_role, team_scope_conditions, validate_team_scope
from beacon.kev_db import matched_kev_entries
from beacon.matching import DOCUMENTED_FORTIOS_FIX, NO_FORTIOS_STATUS_REASON, reviewed_fixed_release_floor
from beacon.msp_overview import msp_workspaces
from beacon.software_identity import (
    inventory_product,
    inventory_product_sql,
    inventory_vendor,
    inventory_vendor_sql,
)
from beacon.windows import WindowsEvidence, verified_covered_update
from beacon.workflow_status import COMPLETED_DECISIONS, current_workflow_state, latest_workflow_for_assets

Revision = tuple[str, str, str]
Evidence = tuple[str, tuple[str, ...]]
ModelIdentity = tuple[str, str, str]
MODEL_OPTIONS_LIMIT = 5000
MODEL_SELECTION_LIMIT = 50


def _model_conditions(models: tuple[ModelIdentity, ...]) -> tuple[Any, ...]:
    if not models:
        return ()
    vendor = inventory_vendor_sql(Asset.vendor)
    return (tuple_(vendor, inventory_product_sql(vendor, Asset.product), Asset.model).in_(models),)


@dataclass(frozen=True)
class CveIndex:
    entries: dict[int, str]
    statuses: dict[str, set[str]] | None = None
    legacy_ms: bool = False

    @classmethod
    def csaf(cls, entries: list[dict[str, object]]) -> "CveIndex":
        return cls({i: str(e["cve"]) for i, e in enumerate(entries) if isinstance(e.get("cve"), str)})

    @classmethod
    def cisco(cls, metadata: CiscoMetadata) -> "CveIndex":
        return cls(metadata.cves, legacy_ms=metadata.ms_scope == "legacy")

    @classmethod
    def cvrf(cls, document: CvrfAdvisory) -> "CveIndex":
        statuses: dict[str, set[str]] = defaultdict(set)
        for entry in document.vulnerabilities:
            for status in entry.statuses:
                statuses[status.pointer].update(entry.cves)
        return cls({}, statuses)

    @classmethod
    def cvelist(cls, record: cvelist.Record) -> "CveIndex":
        statuses: dict[str, set[str]] = {}
        for vendor in cvelist.VENDORS:
            for index, row, _, _ in cvelist.scoped_rows(record, vendor):
                for n, rule in enumerate(row.get("versions", [])):
                    if isinstance(rule, dict):
                        statuses[f"/containers/cna/affected/{index}/versions/{n}"] = {record.cve}
        return cls({}, statuses)

    def matches(self, vendor: str, evidence: set[Evidence]) -> set[str]:
        result: set[str] = set()
        for product, pointers in evidence:
            if self.statuses is not None:
                for pointer in pointers:
                    result.update(self.statuses.get(pointer, ()))
                continue
            indices = (
                cisco_evidence_indices(self.entries, self.legacy_ms, product, list(pointers))
                if vendor == "cisco"
                else _fortinet_affected_indices(list(pointers))
            )
            result.update(self.entries[i] for i in indices if i in self.entries)
        return result


class CatalogIndices:
    """Bounded per-app index of immutable vendor revisions. No tenant or session data."""

    def __init__(self) -> None:
        self.lock = Lock()
        self.data: OrderedDict[Revision, CveIndex] = OrderedDict()

    def put(self, key: Revision, index: CveIndex) -> None:
        with self.lock:
            self.data[key] = index
            self.data.move_to_end(key)
            if len(self.data) > 1024:
                self.data.popitem(last=False)

    def resolve(self, conn: Connection, evidence: dict[Revision, set[Evidence]]) -> dict[Revision, set[str]]:
        with self.lock:
            found = {key: self.data[key] for key in evidence if key in self.data}
        # Direct callers, another worker or a revision change between catalog and status.
        missing = sorted(evidence.keys() - found.keys())
        rev = AdvisoryRevision
        for start in range(0, len(missing), 50):
            for vendor, name, digest, url, raw in conn.execute(
                select(
                    rev.vendor,
                    rev.vendor_advisory_id,
                    rev.content_sha256,
                    rev.source_url,
                    rev.raw_evidence,
                ).where(
                    tuple_(rev.vendor, rev.vendor_advisory_id, rev.content_sha256).in_(
                        missing[start : start + 50],
                    )
                )
            ):
                try:
                    if cvelist.is_cvelist(url):
                        index = CveIndex.cvelist(cvelist.parse(raw, url))
                    elif direct.is_source(vendor, url):
                        index = CveIndex({}, direct.evidence_map(vendor, raw, url,
                                                                expected_digest=digest, expected_id=name))
                    elif vendor == "microsoft":
                        from beacon.windows import PRODUCTS

                        index = CveIndex({}, {f"/products/{pid}": {name} for pid in PRODUCTS})
                    elif vendor == "cisco":
                        index = CveIndex.cisco(cisco_finding_metadata(raw, name))
                    elif url.startswith(CVRF_URL_PREFIX):
                        index = CveIndex.cvrf(normalize_cvrf(raw, url))
                    else:
                        index = CveIndex.csaf(
                            cast(list[dict[str, object]], normalize_csaf(raw, url)["entries"])
                        )
                except direct.SOURCE_ERRORS:
                    index = CveIndex({})
                found[vendor, name, digest] = index
                self.put((vendor, name, digest), index)
        return {key: index.matches(key[0], evidence[key]) for key, index in found.items()}


def _scopes(conn: Connection, engine: Engine, principal: TrustedPrincipal) -> Iterator[UUID]:
    # The directory verifies grants, managed roles, pilot ownership and active tenants
    # in this same repeatable-read snapshot. Keep the existing single-tenant RLS policy.
    for offset in range(0, 10001, 100):
        page = msp_workspaces(engine, principal, 100, offset, connection=conn)
        for row in cast(list[dict[str, UUID]], page["items"]):
            tenant = row["id"]
            conn.execute(select(func.set_config("beacon.tenant_id", str(tenant), True)))
            yield tenant
        if not page["has_more"]:
            return
    raise ValueError("workspace limit exceeded")


def workspace_contains_team(conn: Connection, engine: Engine, principal: TrustedPrincipal, name: str) -> bool:
    """Check all visible active assignments without changing their spelling or authorization."""
    for tenant in _scopes(conn, engine, principal):
        seen = conn.scalar(select(
            select(Asset.id).where(
                Asset.tenant_id == tenant, Asset.retired_at.is_(None),
                func.lower(Asset.responsible_team) == func.lower(name),
            ).exists() | select(Tenant.id).where(
                Tenant.id == tenant, Tenant.retired_at.is_(None), Tenant.deleted_at.is_(None),
                func.lower(Tenant.responsible_team) == func.lower(name),
            ).exists()
        ))
        if seen:
            return True
    return False


def workspace_teams(engine: Engine, principal: TrustedPrincipal) -> dict[str, object]:
    teams: set[str] = set()
    with engine.execution_options(isolation_level="REPEATABLE READ").begin() as conn:
        has_workspace = False
        for tenant in _scopes(conn, engine, principal):
            has_workspace = True
            # Use the same authorized active-workspace scope for customer ownership and device teams.
            # A customer-owned team is selectable before a device is assigned to it.
            devices = (
                select(Asset.responsible_team.label("name"))
                .where(
                    Asset.tenant_id == tenant,
                    Asset.retired_at.is_(None),
                    Asset.responsible_team.is_not(None),
                )
                .distinct()
                .order_by(Asset.responsible_team)
                .limit(100)
                .subquery()
            )
            customer = select(Tenant.responsible_team).where(
                Tenant.id == tenant,
                Tenant.retired_at.is_(None),
                Tenant.deleted_at.is_(None),
                Tenant.responsible_team.is_not(None),
            )
            names = conn.scalars(select(devices.c.name).union(customer))
            teams.update(name for name in names if name is not None)
        # Registered names are installation-wide metadata, not inherited from a customer.
        # A caller without a directory grant or an authorized workspace sees neither kind.
        has_global_role = conn.scalar(
            select(global_role(principal.id, principal.entra_session_hash)),
        ) is not None
        if has_workspace or has_global_role:
            teams.update(conn.scalars(select(TeamRegistration.name)))
    return {"items": sorted(teams)}


def _windows_status_query(tenant: UUID, team: str | None, windows: WindowsEvidence,
                          models: tuple[ModelIdentity, ...] = ()) -> Select[Any]:
    # Compare observation time before grouping. Affected devices retain their
    # identity and pointers for workflow and KEV, even on identical builds.
    affected = Finding.match_state == "AFFECTED"
    current = Asset.last_verified_at.between(windows.now - windows.observation_max_age, windows.now)
    columns = (
        case((affected, Finding.asset_id)).label("asset_id"),
        Finding.vendor, Finding.vendor_advisory_id, Finding.match_state,
        Finding.latest_asset_fingerprint, Finding.latest_revision_sha256, Finding.reason,
        case((affected, Finding.evidence_pointers)).label("evidence_pointers"),
        Asset.vendor.label("asset_vendor"), Asset.product, Asset.version,
        Asset.model, Asset.platform, Asset.edition, current.is_(True).label("observed"),
    )
    grouped = (
        select(*columns, func.count().label("devices"))
        .join(Asset, (Asset.tenant_id == Finding.tenant_id) & (Asset.id == Finding.asset_id))
        .where(Finding.tenant_id == tenant, Finding.vendor == "microsoft",
               Asset.retired_at.is_(None), *team_scope_conditions(team, tenant), *_model_conditions(models))
        .group_by(*columns)
        .subquery()
    )
    revision = AdvisoryRevision
    latest = (
        select(revision.vendor_advisory_id, revision.content_sha256.label("latest"))
        .where(revision.vendor == "microsoft")
        .distinct(revision.vendor_advisory_id)
        .order_by(revision.vendor_advisory_id, *advisory_revision_order())
        .subquery()
    )
    scope = AdvisoryProductScope
    row = grouped.c
    # Only an explicit exclusion on the current revision removes an UNKNOWN.
    # A missing product index cannot establish a negative verdict.
    return (
        select(grouped, latest.c.latest)
        .outerjoin(latest, latest.c.vendor_advisory_id == row.vendor_advisory_id)
        .outerjoin(scope, (scope.vendor == row.vendor)
                   & (scope.vendor_advisory_id == row.vendor_advisory_id)
                   & (scope.revision_sha256 == latest.c.latest))
        .where((row.match_state != "UNKNOWN") | scope.products.is_(None)
               | scope.products.has_key(inventory_product_sql(row.vendor, row.product)))
    )


def advisory_status(
    engine: Engine, principal: TrustedPrincipal, team: str | None, indices: CatalogIndices,
    *, servers: bool = False, models: tuple[ModelIdentity, ...] = (),
) -> dict[str, object]:
    validate_team_scope(team)
    if len(models) > MODEL_SELECTION_LIMIT:
        raise ValueError("model selection limit exceeded")
    model_options: set[ModelIdentity] = set()
    model_options_truncated = False
    comparisons: dict[tuple[str, str, str, str], bool] = {}
    groups: dict[tuple[str, str], dict[str, int]] = {}
    evidence: dict[Revision, set[Evidence]] = defaultdict(set)
    with engine.execution_options(isolation_level="REPEATABLE READ").begin() as conn:
        now = conn.scalar(select(func.transaction_timestamp()))
        from beacon.msrc import evidence_context

        windows = evidence_context(conn, servers)
        snapshot = conn.scalar(select(func.max(KevSnapshot.released_at)))
        for tenant in _scopes(conn, engine, principal):
            query = _windows_status_query(tenant, team, windows, models) if servers else (
                select(
                    Finding.asset_id,
                    Finding.vendor,
                    Finding.vendor_advisory_id,
                    Finding.match_state,
                    Finding.latest_asset_fingerprint,
                    Finding.latest_revision_sha256,
                    Finding.reason,
                    Finding.evidence_pointers,
                    Asset.vendor.label("asset_vendor"),
                    Asset.product,
                    Asset.version,
                    Asset.model,
                    Asset.platform,
                    Asset.edition, Asset.last_verified_at,
                    _latest_revision_hash().label("latest"),
                )
                .join(Asset, (Asset.tenant_id == Finding.tenant_id) & (Asset.id == Finding.asset_id))
                .where(
                    Finding.tenant_id == tenant,
                    Finding.vendor != "microsoft",
                    Asset.retired_at.is_(None),
                    *team_scope_conditions(team, tenant),
                    *_model_conditions(models),
                    ~_outside_current_product_scope(),
                )
            )
            affected = []
            for row in conn.execute(query).mappings():
                vendor, name, digest = row.vendor, row.vendor_advisory_id, row.latest_revision_sha256
                # Only persisted assessments in this authorized area/team contribute
                # choices; model catalog compatibility is not assessment evidence.
                if not models and not model_options_truncated and row.model and row.model.strip():
                    identity = (inventory_vendor(row.asset_vendor),
                                inventory_product(row.asset_vendor, row.product), row.model)
                    if len(model_options) < MODEL_OPTIONS_LIMIT or identity in model_options:
                        model_options.add(identity)
                    else:
                        model_options.clear()
                        model_options_truncated = True
                counts = groups.setdefault(
                    (vendor, name),
                    dict.fromkeys(
                        (
                            "affected_assets",
                            "open_decisions",
                            "completed_decisions",
                            "verified_fixed_assets",
                            "workflow_review_assets",
                            "pending_recheck",
                            "unresolved_assets",
                            "no_product_status_assets",
                        ),
                        0,
                    ),
                )
                devices = row.devices if servers else 1
                fingerprint = _assessment_fingerprint(
                    {
                        "vendor": row.asset_vendor,
                        "product": row.product,
                        "version": row.version,
                        "model": row.model,
                        "platform": row.platform,
                        "edition": row.edition,
                    },
                    name,
                    digest,
                    reason=row.reason, windows=windows,
                )
                if (digest != row.latest or fingerprint != row.latest_asset_fingerprint
                        or servers and (windows.source_stale(name)
                            or not row.observed)):
                    counts["pending_recheck"] += devices
                elif row.match_state == "AFFECTED":
                    counts["affected_assets"] += 1
                    affected.append(row)
                elif row.match_state == "NOT_AFFECTED":
                    if (
                        row.reason in (DOCUMENTED_FORTIOS_FIX, VERIFIED_RELEASE_FIX)
                        or vendor == "microsoft" and verified_covered_update(row.reason)
                        or vendor == "fortinet"
                        and reviewed_fixed_release_floor(
                            name,
                            digest,
                            inventory_product(vendor, row.product),
                            row.version, row.model,
                        )
                        is not None
                    ):
                        counts["verified_fixed_assets"] += devices
                elif row.reason == NO_FORTIOS_STATUS_REASON:
                    counts["no_product_status_assets"] += devices
                else:
                    counts["unresolved_assets"] += devices
            workflow = latest_workflow_for_assets(
                conn, tenant, {r.asset_id for r in affected}, revision_comparisons=comparisons,
            )
            for row in affected:
                vendor, name, digest = row.vendor, row.vendor_advisory_id, row.latest_revision_sha256
                counts = groups[vendor, name]
                state = current_workflow_state(
                    workflow.get((row.asset_id, vendor, name)),
                    digest,
                    row.latest_asset_fingerprint,
                    False,
                    now=now,
                )
                if state in COMPLETED_DECISIONS:
                    counts["completed_decisions"] += 1
                    continue
                counts["open_decisions"] += 1
                if state in {"NEEDS_REVIEW", "AWAITING_VERIFICATION"}:
                    counts["workflow_review_assets"] += 1
                if snapshot and vendor in {
                    "fortinet", "cisco", "microsoft", *direct.VENDORS, *cvelist.VENDORS,
                }:
                    evidence[vendor, name, digest].add(
                        (
                            inventory_product(vendor, row.product),
                            tuple(row.evidence_pointers),
                        )
                    )
        if len(groups) > 10100:
            raise ValueError("advisory limit exceeded")
        cves = indices.resolve(conn, evidence)
        kev = matched_kev_entries(conn, {cve for values in cves.values() for cve in values})
        matches = {(v, a): sorted(values.intersection(kev))[:20] for (v, a, _), values in cves.items()}
        return {
            "kev_catalog_released_at": snapshot,
            "assessed_models": sorted(model_options),
            "assessed_models_truncated": model_options_truncated,
            "items": [
                {"vendor": v, "advisory_id": a, **counts, "open_kev_cves": matches.get((v, a), [])}
                for (v, a), counts in sorted(groups.items())
            ],
        }
