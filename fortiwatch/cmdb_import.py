"""Explicit, tenant-scoped reconciliation of manually exported CMDB CSV rows."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, insert, or_, select, tuple_, update

from fortiwatch.csv_import import CSVImportError, CSVProblem, _parse_rows, assessment_warnings
from fortiwatch.db import Asset, Site
from fortiwatch.inventory import (
    AssetInput,
    TrustedPrincipal,
    _record_version_change,
    authorize,
)
from fortiwatch.jobs import INITIAL_CSV_JOBS, enqueue_asset_evaluations


class CSVStateConflict(ValueError):
    """An asset changed after the operator reviewed the CSV preview."""


@dataclass(frozen=True)
class VersionUpdate:
    asset_id: UUID
    site_id: UUID
    hostname: str
    old_version: str
    new_version: str


@dataclass(frozen=True)
class CMDBPreview:
    sha256: str
    state_sha256: str
    row_count: int
    creates: tuple[AssetInput, ...]
    updates: tuple[VersionUpdate, ...]
    unchanged_count: int
    problems: tuple[CSVProblem, ...]
    warnings: tuple[CSVProblem, ...]
    corrections: tuple[tuple[UUID, AssetInput], ...]
    links: tuple[tuple[UUID, AssetInput], ...]


def _preview(
    connection: Connection, tenant_id: UUID, raw: bytes, lock: bool = False,
    *, correct_columns: bool = False,
) -> CMDBPreview:
    parsed, problems, row_count = _parse_rows(connection, tenant_id, raw)
    site_ids = {item.site_id for _, item in parsed}
    known_sites = set(connection.scalars(select(Site.id).where(
        Site.tenant_id == tenant_id, Site.id.in_(site_ids), Site.retired_at.is_(None),
    ))) if site_ids else set()
    pairs = {(item.site_id, item.hostname) for _, item in parsed}
    ids = {item.external_id for _, item in parsed if item.external_id is not None}
    query = select(
        Asset.id, Asset.site_id, Asset.hostname, Asset.vendor, Asset.product, Asset.version,
        Asset.platform, Asset.edition, Asset.model, Asset.last_verified_at, Asset.retired_at,
        Asset.external_id,
    ).where(Asset.tenant_id == tenant_id, or_(
        tuple_(Asset.site_id, Asset.hostname).in_(pairs), Asset.external_id.in_(ids),
    ))
    query = query.order_by(Asset.site_id, Asset.hostname)
    if lock:
        query = query.with_for_update()
    rows = list(connection.execute(query).mappings())
    existing = {(row.site_id, row.hostname): row for row in rows}
    by_id = {row.external_id: row for row in rows if row.external_id is not None}
    state: list[tuple[str, ...]] = []
    creates: list[AssetInput] = []
    updates: list[VersionUpdate] = []
    corrections: list[tuple[UUID, AssetInput]] = []
    links: list[tuple[UUID, AssetInput]] = []
    unchanged = 0
    seen: set[tuple[UUID, str]] = set()
    seen_ids: set[str] = set()
    seen_assets: set[UUID] = set()
    for row_number, item in parsed:
        pair = (item.site_id, item.hostname)
        named_asset = existing.get(pair)
        id_asset = by_id.get(item.external_id) if item.external_id is not None else None
        old = id_asset if id_asset is not None else named_asset
        linking = bool(old and not old.external_id and item.external_id)
        state.append((str(item.site_id), item.hostname, item.external_id or "",
                      str(named_asset.id) if named_asset else "",
                      str(old.id) if old else "", old.version if old else "",
                      str(old.site_id) if old else "", old.hostname if old else "",
                      (old.external_id or "") if old else "",
                      old.vendor if old else "", old.product if old else "",
                      (old.platform or "") if old else "", (old.edition or "") if old else "",
                      (old.model or "") if old else "",
                      old.last_verified_at.isoformat() if old else ""))
        if item.site_id not in known_sites:
            problems.append(CSVProblem(row_number, "UNKNOWN_SITE"))
        elif item.external_id is not None and item.external_id in seen_ids:
            problems.append(CSVProblem(row_number, "DUPLICATE_EXTERNAL_ID"))
        elif pair in seen or old is not None and old.id in seen_assets:
            problems.append(CSVProblem(row_number, "DUPLICATE_IN_FILE"))
        elif (id_asset is not None and (id_asset.site_id != item.site_id
              or named_asset is not None and named_asset.id != id_asset.id)
              or item.external_id is not None and old is not None
              and old.external_id not in (None, item.external_id)):
            problems.append(CSVProblem(row_number, "EXTERNAL_ID_CONFLICT"))
        elif old is None:
            creates.append(item)
        elif old.retired_at is not None:
            problems.append(CSVProblem(row_number, "ASSET_RETIRED"))
        elif (old.vendor, old.product, old.platform, old.edition, old.model) != (
            item.vendor, item.product, item.platform, item.edition, item.model
        ):
            if (correct_columns and not linking and old.vendor == item.vendor and old.version == item.version
                and old.edition == item.edition and old.model is None and item.platform is None
                and old.platform == item.product and old.product == item.model
                and old.product != item.product):
                corrections.append((old.id, item))
            else:
                problems.append(CSVProblem(row_number, "IDENTITY_MISMATCH"))
        else:
            if linking:
                links.append((old.id, item))
            if old.version != item.version:
                updates.append(VersionUpdate(old.id, old.site_id, old.hostname, old.version, item.version))
            elif not linking:
                unchanged += 1
        seen.add(pair)
        if item.external_id is not None:
            seen_ids.add(item.external_id)
        if old is not None:
            seen_assets.add(old.id)
    state_bytes = json.dumps([correct_columns, state], separators=(",", ":")).encode()
    state_sha = hashlib.sha256(state_bytes).hexdigest()
    return CMDBPreview(hashlib.sha256(raw).hexdigest(), state_sha, row_count,
                       tuple(creates), tuple(updates), unchanged, tuple(problems),
                       assessment_warnings(parsed), tuple(corrections), tuple(links))


def preview_cmdb_csv(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, raw: bytes,
    *, correct_columns: bool = False,
) -> CMDBPreview:
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        return _preview(connection, scope.tenant_id, raw, correct_columns=correct_columns)


def commit_cmdb_csv(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, raw: bytes,
    expected_sha256: str, expected_state_sha256: str,
    *, correct_columns: bool = False,
) -> dict[str, int]:
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise CSVStateConflict("CSV bytes changed after preview")
    from fortiwatch.device_models import lock_catalogue, recorded_model

    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        lock_catalogue(connection)
        preview = _preview(connection, scope.tenant_id, raw, lock=True, correct_columns=correct_columns)
        if preview.problems:
            raise CSVImportError(preview.problems)
        if preview.state_sha256 != expected_state_sha256:
            raise CSVStateConflict("asset state changed after preview")
        from fortiwatch.audit import record_audit

        queued = 0
        for row in preview.creates:
            asset_id = uuid4()
            if row.model:
                recorded_model(connection, row.vendor, row.product, row.model)
            connection.execute(insert(Asset).values(
                tenant_id=scope.tenant_id, id=asset_id,
                last_verified_at=datetime.now(UTC), **asdict(row),
            ))
            queued += enqueue_asset_evaluations(
                connection, scope.tenant_id, asset_id, row.vendor, budget=INITIAL_CSV_JOBS - queued,
            )
            record_audit(connection, scope.tenant_id, principal.id, "ASSET_CREATED", asset_id)
        for asset_id, row in preview.links:
            connection.execute(update(Asset).where(
                Asset.tenant_id == scope.tenant_id, Asset.id == asset_id,
            ).values(external_id=row.external_id))
            record_audit(connection, scope.tenant_id, principal.id, "ASSET_IDENTITY_CHANGED", asset_id)
        for change in preview.updates:
            _record_version_change(connection, scope, principal, change.asset_id,
                                   change.old_version, change.new_version)
        for asset_id, row in preview.corrections:
            if row.model:
                recorded_model(connection, row.vendor, row.product, row.model)
            connection.execute(update(Asset).where(
                Asset.tenant_id == scope.tenant_id, Asset.id == asset_id,
            ).values(product=row.product, platform=None, model=row.model))
            queued += enqueue_asset_evaluations(
                connection, scope.tenant_id, asset_id, row.vendor,
                budget=INITIAL_CSV_JOBS - queued, reopen=True,
            )
            record_audit(connection, scope.tenant_id, principal.id, "ASSET_SOFTWARE_CORRECTED", asset_id)
        result = {"imported_count": len(preview.creates), "updated_count": len(preview.updates),
                  "unchanged_count": preview.unchanged_count}
        if preview.links:
            result["linked_count"] = len(preview.links)
        if correct_columns:
            result["corrected_count"] = len(preview.corrections)
        return result
