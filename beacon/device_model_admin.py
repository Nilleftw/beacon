"""Operator-only device-model administration, with atomic replacement."""
from collections import defaultdict
from hashlib import sha256
from typing import NotRequired, TypedDict
from uuid import UUID

from sqlalchemy import Connection, Engine, delete, func, select, update

from beacon.audit import record_audit
from beacon.cisco_lifecycle import Lifecycle, lifecycle_for_model
from beacon.db import Asset, DeviceModel, DeviceModelName, ManagedLocalAccount, Site, Tenant
from beacon.device_models import canonical_model_name, lock_catalogue, model_scope, normalize_model
from beacon.fortios_lifecycle import fortios_lifecycle
from beacon.inventory import (
    AssetConflict,
    TrustedPrincipal,
    authorize,
    global_role,
    set_directory_scope,
    team_projection,
)
from beacon.jobs import INITIAL_CSV_JOBS, enqueue_asset_evaluations
from beacon.vendor_catalog import public_network_model_evidence, public_panos_model_evidence


class ModelRow(TypedDict):
    id: UUID
    vendor: str
    family: str
    name: str
    devices: int
    active_devices: int
    correction_revision: str
    lifecycle: NotRequired[Lifecycle]


class ModelUse(TypedDict):
    tenant_id: UUID
    asset_id: UUID
    label: str
    active: bool
    vendor: str
    product: str


def _operator(
    conn: Connection, principal: TrustedPrincipal, tenant_id: UUID, *, write: bool = False,
) -> None:
    authorize(conn, principal, tenant_id)
    if write:
        conn.scalar(select(ManagedLocalAccount.principal_id).where(
            ManagedLocalAccount.principal_id == principal.id,
        ).with_for_update(read=True))
    if conn.scalar(select(global_role(principal.id, principal.entra_session_hash))) != "admin":
        from beacon.feature_permissions import account_features
        access = account_features(conn, principal.id) if principal.feature_permissions is not None else None
        # Destructive or linked-device correction remains Operator-only.
        if write or access is None or "models_read" not in access.permissions:
            raise PermissionError("model catalogue administration requires Operator")


def _membership_revision(uses: list[ModelUse]) -> str:
    digest = sha256()
    for use in uses:
        digest.update(use["tenant_id"].bytes + use["asset_id"].bytes)
        for field in (use["label"], use["vendor"], use["product"]):
            value = field.encode()
            digest.update(len(value).to_bytes(4) + value)
    return digest.hexdigest()


def _catalogue(
    conn: Connection, principal: TrustedPrincipal,
) -> tuple[list[ModelRow], dict[UUID, list[ModelUse]]]:
    models = conn.execute(
        select(
            DeviceModel.id,
            DeviceModel.vendor,
            DeviceModel.family,
            DeviceModel.name,
            DeviceModel.lifecycle_lookup_after,
        )
    )
    rows: list[ModelRow] = []
    pan_evidence = public_panos_model_evidence(conn)
    network_evidence = public_network_model_evidence(conn)
    for model_id, vendor, family, name, lookup_after in models:
        row: ModelRow = {"id": model_id, "vendor": vendor, "family": family,
                         "name": canonical_model_name((vendor, family), name), "devices": 0,
                         "active_devices": 0, "correction_revision": ""}
        row["lifecycle"] = ((pan_evidence.get(name.casefold()) if vendor == "palo_alto" else None)
                            or network_evidence.get((vendor, family, name.casefold()))
                            or lifecycle_for_model(vendor, family, name, lookup_after)
                            or fortios_lifecycle(vendor, family, name, lookup_after)
                            or {"state": "unverified"})
        rows.append(row)
    names = {(vendor, family, key): model_id for vendor, family, key, model_id in conn.execute(
        select(DeviceModelName.vendor, DeviceModelName.family, DeviceModelName.key, DeviceModelName.model_id)
    )}
    set_directory_scope(conn, principal)
    tenants = conn.scalars(select(Tenant.id).where(Tenant.deleted_at.is_(None)).order_by(Tenant.id)).all()
    uses: dict[UUID, list[ModelUse]] = defaultdict(list)
    for tenant in tenants:
        authorize(conn, principal, tenant)
        assets = conn.execute(select(Asset.id, Asset.vendor, Asset.product, Asset.model, Asset.retired_at)
            .where(Asset.tenant_id == tenant, Asset.model.is_not(None)).order_by(Asset.id))
        for asset, vendor, product, label, retired in assets:
            scope = model_scope(vendor, product)
            if not scope or not label:
                continue
            try:
                key = normalize_model(label).lower()
            except ValueError:
                continue
            matched = names.get((*scope, key))
            if matched is not None:
                uses[matched].append({"tenant_id": tenant, "asset_id": asset, "label": label,
                                      "active": retired is None, "vendor": vendor, "product": product})
    for row in rows:
        linked = uses.get(row["id"], [])
        row["devices"] = len(linked)
        row["active_devices"] = sum(use["active"] for use in linked)
        row["correction_revision"] = _membership_revision(linked)
    return sorted(rows, key=lambda row: (row["name"].lower(), row["vendor"], row["family"], row["id"])), uses


def model_count_for_operator(engine: Engine, principal: TrustedPrincipal, tenant_id: UUID) -> int:
    """Count catalogue entries without scanning each tenant's device observations."""
    with engine.begin() as conn:
        _operator(conn, principal, tenant_id)
        return conn.execute(select(func.count()).select_from(DeviceModel)).scalar_one()


def catalog_for_operator(engine: Engine, principal: TrustedPrincipal, tenant_id: UUID) -> list[ModelRow]:
    with engine.begin() as conn:
        _operator(conn, principal, tenant_id)
        rows, _ = _catalogue(conn, principal)
        return rows


def catalogue_device_page(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, model_id: UUID,
    *, limit: int, offset: int,
) -> dict[str, object]:
    with engine.begin() as conn:
        _operator(conn, principal, tenant_id)
        rows, uses = _catalogue(conn, principal)
        model = next((row for row in rows if row["id"] == model_id), None)
        if model is None:
            raise LookupError("model not found")
        matches = uses.get(model_id, [])
        groups: dict[UUID, list[UUID]] = defaultdict(list)
        for use in matches[offset:offset + limit]:
            groups[use["tenant_id"]].append(use["asset_id"])
        items: list[dict[str, object]] = []
        for tenant, ids in groups.items():
            authorize(conn, principal, tenant)
            items.extend(dict(row) for row in conn.execute(
                select(Asset.id, Asset.tenant_id, Asset.site_id, Asset.hostname, Asset.retired_at,
                       Tenant.name.label("customer"), Site.name.label("site"), Site.site_code,
                       Asset.responsible_team, *team_projection(tenant))
                .select_from(Asset).join(Tenant, Tenant.id == Asset.tenant_id)
                .join(Site, (Site.tenant_id == Asset.tenant_id) & (Site.id == Asset.site_id))
                .where(Asset.tenant_id == tenant, Asset.id.in_(ids))
                .order_by(Asset.id)
            ).mappings())
        return {"model": model, "items": items, "total": len(matches),
                "has_more": offset + limit < len(matches)}


def correct_linked_models(
    connection: Connection, principal: TrustedPrincipal, tenant_id: UUID,
    model_id: UUID, name: str, expected_devices: int, expected_membership: str,
) -> int:
    """Apply one confirmed hardware identity to the exact catalogue memberships."""
    _operator(connection, principal, tenant_id, write=True)
    _, uses = _catalogue(connection, principal)
    linked = uses.get(model_id, [])
    if expected_devices != len(linked) or expected_membership != _membership_revision(linked):
        raise AssetConflict("MODEL_CATALOGUE_CHANGED")
    updated = 0
    remaining = INITIAL_CSV_JOBS
    for use in linked:
        tenant, asset_id = use["tenant_id"], use["asset_id"]
        old_model = use["label"]
        if normalize_model(old_model).lower() == name.lower():
            continue
        authorize(connection, principal, tenant, write=True)
        changed = connection.execute(update(Asset).where(
            Asset.tenant_id == tenant, Asset.id == asset_id, Asset.model == old_model,
            Asset.vendor == use["vendor"], Asset.product == use["product"],
        ).values(
            model=name, observed_model=func.coalesce(Asset.observed_model, Asset.model),
        ).returning(Asset.retired_at)).one_or_none()
        if changed is None:
            raise AssetConflict("MODEL_CATALOGUE_CHANGED")
        if changed.retired_at is None:
            remaining -= enqueue_asset_evaluations(
                connection, tenant, asset_id, use["vendor"], budget=remaining, reopen=True,
            )
        record_audit(connection, tenant, principal.id, "ASSET_IDENTITY_CHANGED", asset_id)
        updated += 1
    authorize(connection, principal, tenant_id, write=True)
    return updated


def remove_catalog_model(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, model_id: UUID, *,
    expected_name: str, expected_devices: int, replacement_id: UUID | None = None,
) -> dict[str, int]:
    with engine.begin() as conn:
        _operator(conn, principal, tenant_id, write=True)
        lock_catalogue(conn)
        rows, uses = _catalogue(conn, principal)
        by_id = {row["id"]: row for row in rows}
        source = by_id.get(model_id)
        if source is None:
            raise LookupError("model not found")
        if (source["name"], source["devices"]) != (expected_name, expected_devices):
            raise AssetConflict("MODEL_CATALOGUE_CHANGED")
        if source["devices"] and replacement_id is None:
            raise AssetConflict("MODEL_IN_USE")
        scope = source["vendor"], source["family"]
        target = by_id.get(replacement_id) if replacement_id else None
        if replacement_id is not None and (
            target is None or replacement_id == model_id or (target["vendor"], target["family"]) != scope
        ):
            raise ValueError("invalid replacement model")
        predicate = (DeviceModelName.vendor == scope[0], DeviceModelName.family == scope[1],
                     DeviceModelName.model_id == model_id)
        if target:
            # Alias identities remain reserved for the correct model after reimport.
            conn.execute(update(DeviceModelName).where(*predicate).values(model_id=target["id"]))
            remaining = INITIAL_CSV_JOBS
            for use in uses.get(model_id, ()):
                tenant, asset_id = use["tenant_id"], use["asset_id"]
                authorize(conn, principal, tenant, write=True)
                replaced = conn.execute(update(Asset).where(
                    Asset.tenant_id == tenant, Asset.id == asset_id, Asset.model == use["label"],
                ).values(model=target["name"]).returning(Asset.retired_at)).one_or_none()
                if replaced is None:
                    raise AssetConflict("MODEL_CATALOGUE_CHANGED")
                if replaced.retired_at is None:
                    remaining -= enqueue_asset_evaluations(
                        conn, tenant, asset_id, scope[0], budget=remaining, reopen=True,
                    )
                record_audit(conn, tenant, principal.id, "ASSET_IDENTITY_CHANGED", asset_id)
        else:
            conn.execute(delete(DeviceModelName).where(*predicate))
        authorize(conn, principal, tenant_id, write=True)
        conn.execute(delete(DeviceModel).where(
            DeviceModel.vendor == scope[0], DeviceModel.family == scope[1], DeviceModel.id == model_id,
        ))
        action = "DEVICE_MODEL_REPLACED" if target else "DEVICE_MODEL_REMOVED"
        record_audit(conn, tenant_id, principal.id, action, target["id"] if target else model_id)
        return {"updated_devices": source["devices"]}
