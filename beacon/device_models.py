"""Shared model labels, scoped independently of device observations."""
import re
from typing import cast
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, Row, func, insert, select, tuple_, update

from beacon.cisco_lifecycle import lifecycle_for_model
from beacon.db import Asset, DeviceModel, DeviceModelName, ManagedLocalAccount
from beacon.fortinet import PRODUCTS
from beacon.fortios_lifecycle import fortios_lifecycle
from beacon.inventory import AssetConflict, TrustedPrincipal, authorize, global_role
from beacon.msp_overview import msp_workspaces
from beacon.software_identity import inventory_product, inventory_vendor
from beacon.vendor_catalog import public_network_model_evidence, public_panos_model_evidence

_FAMILIES = {
    "palo_alto": {"pan-os": "PAN-OS"},
    "hpe": {"aos-cx": "AOS-CX", "aos-s": "AOS-Switch (AOS-S)"},
    "mikrotik": {"routeros": "RouterOS"},
    "netgate": {"pfsense ce": "pfSense CE", "pfsense plus": "pfSense Plus"},
    "ubiquiti": {"unifi os": "UniFi OS", "unifi access points": "UniFi Access Points",
                 "unifi switches": "UniFi Switches", "unifi gateways": "UniFi Gateways",
                 "unifi protect cameras": "UniFi Protect Cameras", "edgerouter": "EdgeRouter"},
    "juniper": {"junos os": "Junos OS", "junos os evolved": "Junos OS Evolved"},
    "fortinet": {
        **{key: label for label, (key, platform) in PRODUCTS.items() if platform is None},
        "fortios": "FortiGate", "fortigate": "FortiGate",
        "fortigate 60f": "FortiGate", "fortigate 70g": "FortiGate",
        "forticlient": "FortiClient", "forticlient_ems": "FortiClient EMS",
    },
    "cisco": {
        "ise": "Cisco ISE", "aireos": "Cisco AireOS",
        "ios": "Cisco IOS", "ios_xe": "Cisco IOS XE", "asa": "Cisco ASA", "ftd": "Cisco FTD",
        "meraki_mx": "Meraki MX", "meraki_z": "Meraki Z", "meraki_ms": "Meraki MS", "meraki_mr": "Meraki MR",
    },
}


def model_scope(vendor: str, family: str) -> tuple[str, str] | None:
    vendor = inventory_vendor(vendor.strip())
    labels = _FAMILIES.get(vendor, {})
    family = " ".join(family.split())
    key = inventory_product(vendor, family)
    label = labels.get(key) or next((label for label in labels.values()
                                    if label.casefold() == family.casefold()), None)
    return (vendor, label) if label else None


def normalize_model(name: str) -> str:
    name = " ".join(name.split())
    if not 1 <= len(name) <= 80 or not name.isprintable():
        raise ValueError("invalid model name")
    return name


# Casing only: do not infer a SKU, merge different names, or rewrite descriptions.
_FORTIGATE_CODE = re.compile(r"^(\d+[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*|VM)(?= |$)", re.IGNORECASE | re.ASCII)


def canonical_model_name(scope: tuple[str, str], name: str) -> str:
    vendor, family = scope
    if vendor != "fortinet":
        return name
    prefix = re.match(re.escape(family) + r"(?=$|[ -])", name, re.IGNORECASE | re.ASCII)
    if prefix is None:
        return name
    tail = name[prefix.end():]
    if family == "FortiGate" and tail.startswith((" ", "-")):
        tail = tail[0] + _FORTIGATE_CODE.sub(lambda match: match[0].upper(), tail[1:])
    return family + tail


def _by_name(connection: Connection, scope: tuple[str, str], name: str) -> Row[tuple[UUID, str, bool]] | None:
    return connection.execute(
        select(DeviceModel.id, DeviceModel.name, DeviceModel.inventory_only)
        .join_from(DeviceModel, DeviceModelName)
        .where(DeviceModelName.vendor == scope[0], DeviceModelName.family == scope[1],
               DeviceModelName.key == func.lower(name))
    ).one_or_none()


def add_model_labels(
    connection: Connection, principal: TrustedPrincipal, rows: list[dict[str, object]],
) -> None:
    """Resolve one authorized page without changing model evidence or stale-write checks."""
    grouped: dict[tuple[str, str, str], list[dict[str, object]]] = {}
    for row in rows:
        raw = row.get("model")
        if not isinstance(raw, str) or not raw:
            continue
        scope = model_scope(str(row["vendor"]), str(row["product"]))
        if scope is None:
            continue
        try:
            label = normalize_model(raw)
        except ValueError:
            continue
        row["model_display"] = canonical_model_name(scope, label)
        grouped.setdefault((*scope, label.lower()), []).append(row)
    if not grouped:
        return
    pan_evidence = (public_panos_model_evidence(connection)
                    if any(k[0] == "palo_alto" for k in grouped) else {})
    network_evidence = (public_network_model_evidence(connection)
                        if any(k[0] in {"ubiquiti", "juniper", "mikrotik", "netgate"}
                               for k in grouped) else {})
    alias = DeviceModelName
    query = select(
        alias.vendor, alias.family, alias.key, DeviceModel.name, DeviceModel.lifecycle_lookup_after,
        alias.inventory_only, DeviceModel.inventory_only,
    ).join_from(alias, DeviceModel).where(tuple_(alias.vendor, alias.family, alias.key).in_(list(grouped)))
    global_access = connection.scalar(
        select(global_role(principal.id, principal.entra_session_hash)),
    ) is not None
    for vendor, family, key, name, lookup_after, private_alias, private_model in connection.execute(query):
        for row in grouped[vendor, family, key]:
            # Scoped viewers see lifecycle evidence based only on their own recorded model,
            # never another customer's private alias target or catalogue metadata.
            if global_access or not (private_alias or private_model):
                row["model_display"] = canonical_model_name((vendor, family), name)
            raw_model = row.get("model")
            version = row.get("version")
            if isinstance(raw_model, str) and (details := (
                (pan_evidence.get(raw_model.casefold()) if vendor == "palo_alto" else None)
                or network_evidence.get((vendor, family, raw_model.casefold()))
                or lifecycle_for_model(vendor, family, raw_model, lookup_after)
                or fortios_lifecycle(vendor, family, raw_model, lookup_after,
                                     installed=version if isinstance(version, str) else None)
            )):
                if not global_access and (private_alias or private_model):
                    details.pop("lookup_after", None)
                row["model_lifecycle"] = details


def lock_catalogue(connection: Connection) -> None:
    """Serialize identity writes across import batches, renames and replacements."""
    connection.execute(select(func.pg_advisory_xact_lock(0x46574D43, 0x43415431)))


def recorded_model(connection: Connection, vendor: str, family: str, name: str | None) -> str | None:
    if name is None:
        return None
    name = normalize_model(name)
    scope = model_scope(vendor, family)
    if scope is None:
        return name
    name = canonical_model_name(scope, name)
    lock_catalogue(connection)
    match = _by_name(connection, scope, name)
    if match is not None:
        # A scoped user supplying a label is not entitled to see a private alias target.
        return name if match.inventory_only else canonical_model_name(scope, match.name)
    model_id = uuid4()
    connection.execute(insert(DeviceModel).values(
        vendor=scope[0], family=scope[1], id=model_id, name=name, inventory_only=True,
    ))
    connection.execute(insert(DeviceModelName).values(
        vendor=scope[0], family=scope[1], model_id=model_id, name=name, inventory_only=True,
    ))
    return name


def list_models(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    scope: tuple[str, str] | None, search: str,
) -> dict[str, object]:
    with engine.begin() as connection:
        authorize(connection, principal, tenant_id)
        if scope is None:
            return {"family": None, "items": [], "can_edit": False}
        role = connection.scalar(select(global_role(principal.id, principal.entra_session_hash)))
        vendor, family = scope
        normalized_search = " ".join(search.split()).lower()
        match = select(DeviceModelName.model_id).where(
            DeviceModelName.vendor == vendor, DeviceModelName.family == family,
            DeviceModelName.key.icontains(normalized_search, autoescape=True),
        )
        statement = select(DeviceModel.id, DeviceModel.name).where(
            DeviceModel.vendor == vendor, DeviceModel.family == family, DeviceModel.id.in_(match),
        )
    workspaces = _visible_workspaces(engine, principal, tenant_id) if role is None else {tenant_id}
    with engine.begin() as connection:
        authorize(connection, principal, tenant_id)
        role = connection.scalar(select(global_role(principal.id, principal.entra_session_hash)))
        if role is None:
            statement = statement.where(
                DeviceModel.inventory_only.is_(False),
                DeviceModel.id.in_(match.where(DeviceModelName.inventory_only.is_(False))),
            )
        rows = connection.execute(
            statement.order_by(DeviceModel.name, DeviceModel.id).limit(50),
        ).mappings()
        items = [{"id": row["id"], "name": canonical_model_name(scope, row["name"])} for row in rows]
        if role is None and len(items) < 50:
            observed = _inventory_model_rows(connection, principal, workspaces, scope)
            allowed = {key for key in observed if normalized_search in key}
            aliases = connection.execute(
                select(DeviceModelName.key, DeviceModelName.model_id)
                .join_from(DeviceModelName, DeviceModel)
                .where(DeviceModelName.vendor == vendor, DeviceModelName.family == family,
                       DeviceModel.inventory_only.is_(True), DeviceModelName.key.in_(allowed))
                .order_by(DeviceModelName.key),
            )
            seen: set[UUID] = set()
            for key, model_id in aliases:
                if model_id in seen:
                    continue
                seen.add(model_id)
                label = normalize_model(observed[key][0][2])
                items.append({"id": model_id, "name": canonical_model_name(scope, label)})
                if len(items) == 50:
                    break
            items.sort(key=lambda item: (str(item["name"]).lower(), str(item["name"])))
        return {"family": family, "items": items, "can_edit": role in {"admin", "analyst"}
                or "models_write" in (principal.feature_permissions or ())}



def _visible_workspaces(engine: Engine, principal: TrustedPrincipal, tenant_id: UUID) -> set[UUID]:
    workspaces = {tenant_id}
    for offset in range(0, 10_001, 100):
        page = msp_workspaces(engine, principal, 100, offset)
        workspaces.update(cast(UUID, item["id"]) for item in cast(list[dict[str, object]], page["items"]))
        if not page["has_more"]:
            break
    return workspaces


def _inventory_model_rows(
    connection: Connection, principal: TrustedPrincipal, workspaces: set[UUID],
    scope: tuple[str, str], *, include_retired: bool = False,
) -> dict[str, list[tuple[UUID, UUID, str]]]:
    observed: dict[str, list[tuple[UUID, UUID, str]]] = {}
    vendor, _ = scope
    for workspace in sorted(workspaces):
        try:
            authorize(connection, principal, workspace)
        except PermissionError:
            continue
        filters = () if include_retired else (Asset.retired_at.is_(None),)
        rows = connection.execute(select(Asset.id, Asset.vendor, Asset.product, Asset.model).where(
            Asset.tenant_id == workspace, Asset.model.is_not(None),
            func.lower(Asset.vendor) == vendor, *filters,
        ))
        for asset_id, asset_vendor, product, model in rows:
            if not model or model_scope(asset_vendor, product) != scope:
                continue
            try:
                label = normalize_model(model)
            except ValueError:
                continue
            observed.setdefault(label.lower(), []).append((workspace, asset_id, model))
    return observed


def save_model(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, scope: tuple[str, str], name: str,
    *, model_id: UUID | None = None, expected: str | None = None,
    confirm_device_count: int | None = None, expected_membership: str | None = None,
) -> dict[str, object]:
    from beacon.audit import record_audit

    if (confirm_device_count is None) != (expected_membership is None):
        raise ValueError("model correction requires both count and membership")
    name = canonical_model_name(scope, normalize_model(name))
    vendor, family = scope
    with engine.begin() as connection:
        # Keep managed permission stable until catalogue and audit writes commit.
        connection.scalar(select(ManagedLocalAccount.principal_id).where(
            ManagedLocalAccount.principal_id == principal.id,
        ).with_for_update(read=True))
        authorize(connection, principal, tenant_id)
        role = connection.scalar(select(global_role(principal.id, principal.entra_session_hash)))
        from beacon.feature_permissions import account_features
        access = (account_features(connection, principal.id)
                  if principal.required_feature_permissions else None)
        delegated = bool(access and "models_write" in principal.required_feature_permissions
                         and set(principal.required_feature_permissions) <= access.permissions)
        if ((role not in {"admin", "analyst"} and not delegated)
                or (confirm_device_count is not None and role != "admin")):
            raise PermissionError("shared model catalogue requires a global write grant")
        lock_catalogue(connection)
        match = _by_name(connection, scope, name)
        private_alias = False
        updated_devices = None
        if model_id is None:
            if match:
                return {"id": match.id, "name": canonical_model_name(scope, match.name)}
            model_id = uuid4()
            connection.execute(insert(DeviceModel).values(
                vendor=vendor, family=family, id=model_id, name=name,
            ))
            action = "DEVICE_MODEL_ADDED"
        else:
            predicate = (
                DeviceModel.vendor == vendor, DeviceModel.family == family, DeviceModel.id == model_id,
            )
            existing = connection.execute(
                select(DeviceModel.name, DeviceModel.inventory_only).where(*predicate),
            ).one_or_none()
            if existing is None:
                raise LookupError("model not found")
            current = existing.name
            private_alias = existing.inventory_only
            if expected not in (current, canonical_model_name(scope, current)):
                raise AssetConflict("MODEL_CHANGED")
            if match and match.id != model_id:
                raise AssetConflict("MODEL_NAME_EXISTS")
            if confirm_device_count is not None and expected_membership is not None:
                from beacon.device_model_admin import correct_linked_models

                updated_devices = correct_linked_models(
                    connection, principal, tenant_id, model_id, name,
                    confirm_device_count, expected_membership,
                )
            if name == current and confirm_device_count is None:
                return {"id": model_id, "name": name}
            action = "DEVICE_MODEL_CORRECTED" if confirm_device_count is not None else "DEVICE_MODEL_RENAMED"
            if name != current:
                connection.execute(update(DeviceModel).where(*predicate).values(name=name))
        if match is None:
            connection.execute(insert(DeviceModelName).values(
                vendor=vendor, family=family, name=name, model_id=model_id,
                inventory_only=private_alias,
            ))
        result: dict[str, object] = {"id": model_id, "name": name}
        if updated_devices is not None:
            result["updated_devices"] = updated_devices
        record_audit(connection, tenant_id, principal.id, action, model_id)
        return result
