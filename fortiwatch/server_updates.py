"""Read-only Windows work groups over current, grant-scoped CVE findings."""

from collections.abc import Generator, Iterator
from contextlib import closing
from functools import lru_cache
from heapq import nsmallest
from itertools import count, islice
from typing import cast
from uuid import UUID

from sqlalchemy import Connection, Engine, func, or_, select

from fortiwatch.advisory_revisions import advisory_revision_order
from fortiwatch.db import AdvisoryProductScope, AdvisoryRevision, Asset, Finding, Site, Tenant
from fortiwatch.findings import _assessment_fingerprint
from fortiwatch.inventory import TrustedPrincipal, authorize, team_scope_conditions
from fortiwatch.msp_overview import msp_workspaces
from fortiwatch.msrc import evidence_context
from fortiwatch.software_identity import inventory_product_sql
from fortiwatch.windows import PRODUCTS, WindowsEvidence, build_number, verified_update, verified_winre_update
from fortiwatch.workflow_status import COMPLETED_DECISIONS, current_workflow_state, latest_workflow_for_assets


def _workspaces(engine: Engine, principal: TrustedPrincipal, fixed_workspace: UUID | None) -> Iterator[UUID]:
    if fixed_workspace is not None:
        yield fixed_workspace
        return
    for offset in count(0, 100):
        page = msp_workspaces(engine, principal, 100, offset)
        for item in cast(list[dict[str, object]], page["items"]):
            yield cast(UUID, item["id"])
        if not page["has_more"]:
            return


def _groups(conn: Connection, tenant: UUID, team: str | None,
            asset_id: UUID | None, selected: tuple[str, str] | None,
            limit: int, offset: int, windows: WindowsEvidence) -> Iterator[dict[str, object]]:
    workspace = conn.scalar(select(Tenant.name).where(
        Tenant.id == tenant, Tenant.retired_at.is_(None), Tenant.deleted_at.is_(None),
    ))
    if workspace is None:
        return

    assets = select(
        Asset.id, Asset.hostname, Asset.vendor, Asset.product, Asset.version, Asset.platform,
        Asset.edition, Asset.model, Asset.last_verified_at, Site.name.label("site"), Site.site_code,
    ).join(Site, (Site.tenant_id == tenant) & (Site.id == Asset.site_id)).where(
        Asset.tenant_id == tenant, func.lower(Asset.vendor) == "microsoft",
        Asset.retired_at.is_(None), Site.retired_at.is_(None),
        *team_scope_conditions(team, tenant),
    ).order_by(Asset.id)
    if asset_id is not None:
        assets = assets.where(Asset.id == asset_id)

    # Compute the latest revision once per CVE, not by correlated lookup per
    # device finding. Include only the columns needed for the current queue.
    current = select(
        AdvisoryRevision.vendor_advisory_id.label("cve"),
        AdvisoryRevision.content_sha256.label("revision"),
    ).where(AdvisoryRevision.vendor == "microsoft").distinct(
        AdvisoryRevision.vendor_advisory_id,
    ).order_by(
        AdvisoryRevision.vendor_advisory_id, *advisory_revision_order(),
    ).cte("current_windows_revision")
    people = conn.execute(assets).mappings()
    while batch := list(islice(people, 100)):
        by_id = {cast(UUID, row["id"]): dict(row) for row in batch}
        events = latest_workflow_for_assets(conn, tenant, set(by_id))
        rows = conn.execute(select(
            Finding.asset_id, Finding.vendor_advisory_id, Finding.latest_revision_sha256,
            Finding.latest_asset_fingerprint, Finding.match_state, Finding.reason, current.c.revision,
        ).join(current, current.c.cve == Finding.vendor_advisory_id).join(
            Asset, (Asset.tenant_id == tenant) & (Asset.id == Finding.asset_id)
        ).outerjoin(AdvisoryProductScope,
            (AdvisoryProductScope.vendor == Finding.vendor)
            & (AdvisoryProductScope.vendor_advisory_id == Finding.vendor_advisory_id)
            & (AdvisoryProductScope.revision_sha256 == current.c.revision)
        ).where(
            Finding.tenant_id == tenant, Finding.vendor == "microsoft", Finding.asset_id.in_(by_id),
            or_(Finding.match_state != "UNKNOWN", AdvisoryProductScope.revision_sha256.is_(None),
                AdvisoryProductScope.products.has_key(inventory_product_sql(Finding.vendor, Asset.product))),
        ).order_by(Finding.asset_id, Finding.vendor_advisory_id).execution_options(yield_per=500)).mappings()

        @lru_cache(maxsize=2048)
        def fingerprint(id_: UUID, reason: str) -> str:
            # Microsoft fingerprints depend on the inventory and evidence, not the
            # CVE/revision; the advisory revision is verified independently below.
            return _assessment_fingerprint(by_id[id_], "", "", reason=reason, windows=windows)

        active: UUID | None = None
        groups: dict[tuple[str, str], dict[str, object]] = {}
        for row in rows:
            id_, cve = cast(UUID, row.asset_id), cast(str, row.vendor_advisory_id)
            reason = cast(str, row.reason)
            if active != id_:
                yield from groups.values()
                active, groups = id_, {}
            asset = by_id[id_]
            stale = (row.revision != row.latest_revision_sha256 or windows.source_stale(cve)
                     or windows.observation_stale(asset["last_verified_at"])
                     or fingerprint(id_, reason) != row.latest_asset_fingerprint)
            if row.match_state == "NOT_AFFECTED" and not stale:
                continue
            workflow = current_workflow_state(
                events.get((id_, "microsoft", cve)), row.latest_revision_sha256, row.latest_asset_fingerprint,
                stale, now=windows.now,
            )
            if workflow in COMPLETED_DECISIONS:
                continue
            product = cast(str, asset["product"])
            installed = build_number(cast(str, asset["version"]), product) if product in PRODUCTS else None
            update = verified_update(reason) if not stale else None
            winre = verified_winre_update(reason, product) if not stale else None
            if winre:
                key = winre[1], winre[0]
            elif (update is None or installed is None or installed not in windows.releases
                or update[0] not in windows.releases or windows.releases[update[0]][1] != update[1]
                or installed.split(".")[0] != update[0].split(".")[0]):
                key = ("", "")
            else:
                key = update[1], update[0]
            if selected is not None and key != selected:
                continue
            group = groups.setdefault(key, {
                "asset_id": id_, "workspace": workspace, "workspace_id": tenant,
                "hostname": asset["hostname"],
                "site": asset["site"], "site_code": asset["site_code"],
                "product": PRODUCTS.get(product, product), "track": asset["platform"],
                "edition": asset["edition"], "installed_build": asset["version"], "kb": key[0] or None,
                "fix_kind": "winre" if winre else "os" if key[0] else None,
                "fixed_build": key[1] or None, "affected": 0, "needs_review": 0, "reassessment_pending": 0,
                "members": [],
            })
            status = ("reassessment_pending" if stale else "needs_review"
                      if row.match_state != "AFFECTED" or workflow == "NEEDS_REVIEW" else "affected")
            seen = sum(cast(int, group[key]) for key in ("affected", "needs_review", "reassessment_pending"))
            group[status] = cast(int, group[status]) + 1
            if selected is not None and offset <= seen < offset + limit:
                cast(list[dict[str, object]], group["members"]).append({
                    "cve": cve, "status": status, "workflow_state": workflow,
                    "reason": "Recheck the installed build and current vendor evidence." if stale else reason,
                })
        yield from groups.values()


def server_updates(engine: Engine, principal: TrustedPrincipal, limit: int, offset: int, *,
                   team: str | None, search: str = "", fixed_workspace: UUID | None = None,
                   asset_id: UUID | None = None, selected: tuple[str, str] | None = None,
                   ) -> dict[str, object]:
    if (asset_id is None) != (selected is None):
        raise ValueError("invalid server update selection")
    query = search.strip().casefold()
    total = 0

    def counted() -> Generator[dict[str, object], None, None]:
        nonlocal total
        with engine.connect().execution_options(isolation_level="REPEATABLE READ") as conn, conn.begin():
            windows: WindowsEvidence | None = None
            for tenant in _workspaces(engine, principal, fixed_workspace):
                authorize(conn, principal, tenant)
                if windows is None:
                    windows = evidence_context(conn)
                for group in _groups(conn, tenant, team, asset_id, selected, limit, offset, windows):
                    if query and not any(query in str(group[key] or "").casefold() for key in (
                        "hostname", "workspace", "site", "site_code", "product", "kb",
                        "fixed_build", "installed_build",
                    )):
                        continue
                    total += 1
                    yield group

    if selected is not None:
        with closing(counted()) as stream:
            row = next(stream, None)
        if row is None:
            raise LookupError("server update group not found")
        count_ = sum(cast(int, row[key]) for key in ("affected", "needs_review", "reassessment_pending"))
        return {"items": row["members"], "total": count_}
    groups = nsmallest(offset + limit, counted(), key=lambda row: (
        not bool(row["affected"]), row["kb"] is None, -cast(int, row["affected"]),
        str(row["hostname"]).casefold(), str(row["workspace_id"]), str(row["asset_id"]),
        str(row["kb"]), str(row["fixed_build"]),
    ))
    return {"items": groups[offset:], "total": total}
