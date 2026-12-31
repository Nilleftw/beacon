"""Tenant-scoped, explicitly approved NetBox inventory reconciliation.

This domain performs no network operations. Callers must re-read every selected
source object immediately before commit/writeback; never trust submitted device
snapshots. NetBox identity, not hostname, is the durable link.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections import Counter
from dataclasses import asdict, dataclass, is_dataclass
from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, insert, select, text
from sqlalchemy.exc import IntegrityError

from beacon.audit import record_audit
from beacon.csv_import import assessment_warnings
from beacon.db import Asset, Site, Tenant
from beacon.device_models import normalize_model, recorded_model
from beacon.inventory import (
    AssetInput,
    TenantScope,
    TrustedPrincipal,
    _record_version_change,
    _validate_asset,
    authorize,
)
from beacon.jobs import enqueue_asset_evaluations
from beacon.vendor_products import PRODUCTS

MAX_DEVICES = 100


class NetBoxConflict(ValueError):
    """The preview, configured connection, source identity or local asset changed."""


def _json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=lambda obj: obj.isoformat() if isinstance(obj, datetime) else str(obj),
    )


def _hash(value: Any) -> str:
    return hashlib.sha256(_json(value).encode()).hexdigest()


def _id(value: Any, *, optional: bool = False) -> int | None:
    if value is None and optional:
        return None
    if type(value) is not int or not 1 <= value <= 2**63 - 1:
        raise ValueError("Invalid NetBox source identifier")
    return value


def _string(value: Any, limit: int, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= limit
        or value != value.strip()
        or not value.isprintable()
    ):
        raise ValueError("Invalid NetBox source field")
    return value


def _snapshot(device: Any) -> dict[str, Any]:
    # The actual protocol supplies a frozen NetBoxDevice, API passes asdict.
    raw = asdict(device) if is_dataclass(device) and not isinstance(device, type) else device
    if not isinstance(raw, dict):
        raise ValueError("Invalid NetBox source snapshot")
    result = {
        "id": _id(raw.get("id")),
        "name": _string(raw.get("name"), 253),
        "tenant_id": _id(raw.get("tenant_id"), optional=True),
        "tenant_name": _string(raw.get("tenant_name"), 120, optional=True),
        "site_id": _id(raw.get("site_id")),
        "site_name": _string(raw.get("site_name"), 120, optional=True),
        "device_type_id": _id(raw.get("device_type_id")),
        "manufacturer_id": _id(raw.get("manufacturer_id")),
        "manufacturer": _string(raw.get("manufacturer"), 120),
        "model": _string(raw.get("model"), 80),
        "platform_id": _id(raw.get("platform_id"), optional=True),
        "platform": _string(raw.get("platform"), 120, optional=True),
        "firmware": _string(raw.get("firmware"), 80, optional=True),
        "firmware_field": _string(raw.get("firmware_field"), 64),
        "status": _string(raw.get("status"), 40),
        "etag": _string(raw.get("etag"), 256, optional=True),
    }
    stamp = raw.get("last_updated")
    if isinstance(stamp, datetime):
        stamp = stamp.isoformat()
    stamp = _string(stamp, 64)
    parsed = datetime.fromisoformat(cast(str, stamp).replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("NetBox source timestamp requires an offset")
    result["last_updated"] = stamp
    return result


def _remote_identity(device: dict[str, Any]) -> dict[str, Any]:
    return {
        field: device[field]
        for field in (
            "id",
            "name",
            "tenant_id",
            "site_id",
            "device_type_id",
            "manufacturer_id",
            "manufacturer",
            "model",
            "platform_id",
            "platform",
            "firmware_field",
        )
    }


def _local_identity(asset: dict[str, Any]) -> dict[str, Any]:
    return {
        "site_id": str(asset["site_id"]),
        **{
            field: asset[field]
            for field in (
                "hostname",
                "vendor",
                "product",
                "model",
                "observed_model",
                "platform",
                "edition",
            )
        },
    }


def _config(
    conn: Connection, connection_id: UUID, origin: str, generation: int, *, writeback: bool = False
) -> dict[str, Any]:
    row = (
        conn.execute(
            text("""
        SELECT connection_id,origin,generation,firmware_field,enabled,tested,writeback_enabled
        FROM public.netbox_configuration WHERE singleton FOR SHARE
    """)
        )
        .mappings()
        .one_or_none()
    )
    if (
        row is None
        or row["connection_id"] != connection_id
        or row["origin"] != origin
        or type(generation) is not int
        or row["generation"] != generation
        or not row["enabled"]
        or not row["tested"]
        or writeback
        and not row["writeback_enabled"]
    ):
        raise NetBoxConflict("NetBox connection configuration is disabled or changed")
    return dict(row)


def _registry(conn: Connection, connection_id: UUID, origin: str, *, bind: bool = False) -> None:
    if bind:
        conn.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:origin, 91239))"), {"origin": origin}
        )
    rows = (
        conn.execute(
            text("""
        SELECT connection_id,origin FROM public.netbox_connection_identities
        WHERE connection_id=:connection OR origin=:origin
    """),
            {"connection": connection_id, "origin": origin},
        )
        .mappings()
        .all()
    )
    if any(row["connection_id"] != connection_id or row["origin"] != origin for row in rows):
        raise NetBoxConflict("NetBox connection identity is already bound to another configuration")
    if bind and not rows:
        conn.execute(
            text("""
            INSERT INTO public.netbox_connection_identities(connection_id,origin) VALUES(:connection,:origin)
        """),
            {"connection": connection_id, "origin": origin},
        )


def _target(
    conn: Connection,
    principal: TrustedPrincipal,
    tenant_id: UUID,
    site_id: UUID | None = None,
    *,
    lock: bool = False,
) -> tuple[TenantScope, dict[str, Any]]:
    scope = authorize(conn, principal, tenant_id, write=True)
    query = select(Tenant.id, Tenant.name, Tenant.retired_at, Tenant.deleted_at).where(Tenant.id == tenant_id)
    tenant = conn.execute(query.with_for_update(read=True) if lock else query).mappings().one_or_none()
    if not tenant or tenant["retired_at"] or tenant["deleted_at"]:
        raise NetBoxConflict("Destination customer is unavailable or retired")
    target: dict[str, Any] = {"tenant_id": str(tenant_id), "tenant_name": tenant["name"]}
    if site_id is not None:
        query_site = select(Site.id, Site.name, Site.retired_at).where(
            Site.tenant_id == tenant_id, Site.id == site_id
        )
        site = (
            conn.execute(query_site.with_for_update(read=True) if lock else query_site)
            .mappings()
            .one_or_none()
        )
        if not site or site["retired_at"]:
            raise NetBoxConflict("Destination site is unavailable or retired")
        target.update(site_id=str(site_id), site_name=site["name"])
    return scope, target


def _link(
    conn: Connection, connection_id: UUID, device_id: int, *, lock: bool = False
) -> dict[str, Any] | None:
    row = (
        conn.execute(
            text(
                """
        SELECT * FROM public.netbox_asset_links WHERE connection_id=:connection AND device_id=:device
    """
                + (" FOR UPDATE" if lock else "")
            ),
            {"connection": connection_id, "device": device_id},
        )
        .mappings()
        .one_or_none()
    )
    return dict(row) if row is not None else None


def _asset(conn: Connection, tenant_id: UUID, asset_id: UUID, *, lock: bool = False) -> dict[str, Any] | None:
    query = select(Asset.__table__).where(Asset.tenant_id == tenant_id, Asset.id == asset_id)
    row = conn.execute(query.with_for_update() if lock else query).mappings().one_or_none()
    return dict(row) if row is not None else None


def _mapping(site_id: UUID, device: dict[str, Any], selection: dict[str, str]) -> AssetInput:
    vendor, product = selection.get("vendor"), selection.get("product")
    if (
        set(selection) != {"vendor", "product"}
        or not isinstance(vendor, str)
        or not isinstance(product, str)
        or vendor == "microsoft"
        or product not in PRODUCTS.get(vendor, {})
    ):
        raise ValueError("Unsupported canonical network vendor/product mapping")
    if device["status"].casefold() != "active":
        raise ValueError("NetBox device is not active")
    if device["firmware"] is None or device["firmware"].casefold() == "unknown":
        raise ValueError("NetBox firmware value is missing")
    data = AssetInput(
        site_id, device["name"], vendor, product, device["firmware"], model=normalize_model(device["model"])
    )
    _validate_asset(data)
    if assessment_warnings([(1, data)]):
        raise ValueError("Unsupported model, product or firmware format")
    return data


@dataclass
class _Plan:
    result: dict[str, Any]
    scope: TenantScope
    actions: list[tuple[dict[str, Any], AssetInput | None, dict[str, Any] | None, dict[str, Any] | None]]


def _plan(
    conn: Connection,
    principal: TrustedPrincipal,
    connection_id: UUID,
    origin: str,
    generation: int,
    tenant_id: UUID,
    site_id: UUID,
    devices: list[Any],
    mappings: dict[int, dict[str, str]],
    *,
    lock: bool = False,
) -> _Plan:
    config = _config(conn, connection_id, origin, generation)
    scope, target = _target(conn, principal, tenant_id, site_id, lock=lock)
    _registry(conn, connection_id, origin, bind=lock)
    if not 1 <= len(mappings) <= MAX_DEVICES or len(devices) > MAX_DEVICES:
        raise ValueError("NetBox selection must contain 1–100 devices")
    if any(
        type(device_id) is not int or not isinstance(mapping, dict) for device_id, mapping in mappings.items()
    ):
        raise ValueError("Invalid NetBox device mapping")
    raw_devices: dict[int, dict[str, Any]] = {}
    malformed: set[int] = set()
    for device in devices:
        try:
            snapshot = _snapshot(device)
        except (ValueError, TypeError):
            raw = asdict(device) if is_dataclass(device) and not isinstance(device, type) else device
            if not isinstance(raw, dict) or type(raw.get("id")) is not int:
                raise ValueError("Invalid NetBox source snapshot") from None
            malformed.add(raw["id"])
            continue
        if snapshot["id"] in raw_devices:
            raise ValueError("Duplicate NetBox device identity")
        raw_devices[snapshot["id"]] = snapshot
    if (set(raw_devices) | malformed) - set(mappings):
        raise ValueError("Unexpected NetBox device in source snapshot")
    hosts = Counter(d["name"].lower() for d in raw_devices.values())
    locations = {(d["tenant_id"], d["site_id"]) for d in raw_devices.values()}
    rows: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    actions = []
    for device_id in sorted(mappings):
        _id(device_id)
        device = raw_devices.get(device_id)
        selection = mappings[device_id]
        row: dict[str, Any] = {
            "device_id": device_id,
            "name": device["name"] if device else "Unavailable",
            "manufacturer": device["manufacturer"] if device else None,
            "model": device["model"] if device else None,
            "platform": device["platform"] if device else None,
            "source_version": device["firmware"] if device else None,
            "current_version": None,
            "vendor": selection.get("vendor"),
            "product": selection.get("product"),
            "action": "conflict",
            "reason": "Source device unavailable or invalid",
            "asset_id": None,
        }
        local, link, data = None, None, None
        if device is not None and device_id not in malformed:
            try:
                data = _mapping(site_id, device, selection)
                if device["firmware_field"] != config["firmware_field"]:
                    raise ValueError("Configured NetBox firmware field changed")
                if len(locations) > 1:
                    raise ValueError("Selected devices must share the same NetBox tenant and site")
                if hosts[data.hostname.lower()] > 1:
                    raise ValueError("Duplicate hostname in selection")
                link = _link(conn, connection_id, device_id, lock=lock)
                if link is None:
                    if conn.scalar(
                        text("SELECT public.netbox_foreign_link(:connection,:device)"),
                        {"connection": connection_id, "device": device_id},
                    ):
                        raise ValueError("Device identity is already linked")
                    # No adoption by hostname: protect existing unrelated records.
                    if (
                        conn.scalar(
                            select(Asset.id).where(
                                Asset.tenant_id == tenant_id,
                                Asset.site_id == site_id,
                                Asset.hostname == data.hostname.lower(),
                            )
                        )
                        is not None
                    ):
                        raise ValueError("Hostname already exists at destination; not automatically adopted")
                    row.update(action="create", reason="Create a new linked inventory device")
                else:
                    if link["asset_id"] is None:
                        raise ValueError("Linked inventory was permanently removed; no automatic recreation")
                    local = _asset(conn, tenant_id, link["asset_id"], lock=lock)
                    if not local or local["retired_at"] is not None:
                        raise ValueError("Linked inventory is unavailable or retired")
                    row.update(asset_id=str(local["id"]), current_version=local["version"])
                    if (
                        link["source_identity"] != _remote_identity(device)
                        or link["asset_identity"] != _local_identity(local)
                        or local["site_id"] != site_id
                        or local["vendor"] != data.vendor
                        or local["product"] != data.product
                    ):
                        raise ValueError("Linked identity, destination or software mapping changed")
                    if local["version"] == data.version:
                        row.update(action="unchanged", reason="Current firmware already matches")
                    elif local["version"] != link["baseline_firmware"]:
                        raise ValueError(
                            "Beacon firmware changed since last imported source; review before overwrite"
                        )
                    else:
                        row.update(action="update", reason="Record the new NetBox firmware observation")
            except ValueError as exc:
                row.update(action="conflict", reason=str(exc))
        rows.append(row)
        # Approval covers exact source observation and current local state, not just displayed rows.
        evidence.append({"device": device, "mapping": selection, "link": link, "asset": local, "row": row})
        actions.append((row, data, link, local))
    approval = _hash(
        {
            "operation": "netbox-import-v1",
            "actor": str(principal.id),
            "connection": str(connection_id),
            "origin": origin,
            "generation": generation,
            "target": target,
            "rows": evidence,
        }
    )
    observed_counts = Counter(row["action"] for row in rows)
    counts = {action: observed_counts[action] for action in ("create", "update", "unchanged", "conflict")}
    return _Plan(
        {
            "rows": rows,
            "approval": approval,
            "approval_hash": approval,
            "can_commit": not counts.get("conflict"),
            "counts": counts,
        },
        scope,
        actions,
    )


def preview_import(
    engine: Engine,
    principal: TrustedPrincipal,
    *,
    connection_id: UUID,
    origin: str,
    generation: int,
    tenant_id: UUID,
    site_id: UUID,
    devices: list[Any],
    mappings: dict[int, dict[str, str]],
) -> dict[str, Any]:
    with engine.begin() as conn:
        return _plan(
            conn, principal, connection_id, origin, generation, tenant_id, site_id, devices, mappings
        ).result


def commit_import(
    engine: Engine,
    principal: TrustedPrincipal,
    *,
    connection_id: UUID,
    origin: str,
    generation: int,
    tenant_id: UUID,
    site_id: UUID,
    devices: list[Any],
    mappings: dict[int, dict[str, str]],
    approval_hash: str,
) -> dict[str, Any]:
    try:
        with engine.begin() as conn:
            plan = _plan(
                conn,
                principal,
                connection_id,
                origin,
                generation,
                tenant_id,
                site_id,
                devices,
                mappings,
                lock=True,
            )
            if (
                not isinstance(approval_hash, str)
                or not re.fullmatch(r"[0-9a-f]{64}", approval_hash)
                or not hmac.compare_digest(plan.result["approval_hash"], approval_hash)
            ):
                raise NetBoxConflict("NetBox source or local inventory changed since preview")
            if not plan.result["can_commit"]:
                raise NetBoxConflict("NetBox selection contains unresolved conflicts")
            snapshots = {_snapshot(device)["id"]: _snapshot(device) for device in devices}
            for row, data, link, local in plan.actions:
                assert data is not None
                action = row["action"]
                if action == "create":
                    asset_id = uuid4()
                    values = asdict(data)
                    values["hostname"] = data.hostname.lower()
                    values["model"] = recorded_model(conn, data.vendor, data.product, data.model)
                    conn.execute(
                        insert(Asset).values(
                            tenant_id=tenant_id, id=asset_id, last_verified_at=datetime.now(UTC), **values
                        )
                    )
                    created = _asset(conn, tenant_id, asset_id)
                    assert created is not None
                    conn.execute(
                        text("""
                        INSERT INTO public.netbox_asset_links(connection_id,device_id,tenant_id,asset_id,
                            original_asset_id,source_identity,asset_identity,baseline_firmware)
                        VALUES(:connection,:device,:tenant,:asset,:asset,CAST(:remote AS jsonb),
                            CAST(:local AS jsonb),:baseline)
                    """),
                        {
                            "connection": connection_id,
                            "device": row["device_id"],
                            "tenant": tenant_id,
                            "asset": asset_id,
                            "remote": _json(_remote_identity(snapshots[row["device_id"]])),
                            "local": _json(_local_identity(created)),
                            "baseline": data.version,
                        },
                    )
                    enqueue_asset_evaluations(conn, tenant_id, asset_id, data.vendor)
                    record_audit(conn, tenant_id, principal.id, "ASSET_CREATED", asset_id)
                    record_audit(conn, tenant_id, principal.id, "NETBOX_IMPORT_COMMITTED", asset_id)
                    row["asset_id"] = str(asset_id)
                else:
                    assert link is not None and local is not None
                    asset_id = local["id"]
                    if action == "update":
                        _record_version_change(
                            conn,
                            plan.scope,
                            principal,
                            asset_id,
                            local["version"],
                            data.version,
                            source="NETBOX",
                        )
                        enqueue_asset_evaluations(conn, tenant_id, asset_id, data.vendor)
                    if link["baseline_firmware"] != data.version:
                        conn.execute(
                            text("""
                            UPDATE public.netbox_asset_links SET baseline_firmware=:version
                            WHERE connection_id=:connection AND device_id=:device
                        """),
                            {
                                "version": data.version,
                                "connection": connection_id,
                                "device": row["device_id"],
                            },
                        )
                        record_audit(conn, tenant_id, principal.id, "NETBOX_IMPORT_COMMITTED", asset_id)
            return plan.result
    except IntegrityError:
        raise NetBoxConflict("Destination or NetBox identity changed during commit") from None


def _linked_local(
    conn: Connection,
    principal: TrustedPrincipal,
    connection_id: UUID,
    origin: str,
    tenant_id: UUID,
    asset_id: UUID,
    *,
    lock: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    _target(conn, principal, tenant_id, lock=lock)
    _registry(conn, connection_id, origin, bind=lock)
    link = (
        conn.execute(
            text(
                """
        SELECT * FROM public.netbox_asset_links WHERE connection_id=:connection AND asset_id=:asset
    """
                + (" FOR UPDATE" if lock else "")
            ),
            {"connection": connection_id, "asset": asset_id},
        )
        .mappings()
        .one_or_none()
    )
    asset = _asset(conn, tenant_id, asset_id, lock=lock)
    if not link or not asset or asset["retired_at"] is not None:
        raise LookupError("Active linked NetBox inventory not found")
    _target(conn, principal, tenant_id, asset["site_id"], lock=lock)
    return dict(link), asset


def linked_device_id(
    engine: Engine,
    principal: TrustedPrincipal,
    *,
    connection_id: UUID,
    origin: str,
    tenant_id: UUID,
    asset_id: UUID,
) -> int:
    with engine.begin() as conn:
        link, _ = _linked_local(conn, principal, connection_id, origin, tenant_id, asset_id)
        return cast(int, link["device_id"])


def list_links(
    engine: Engine, principal: TrustedPrincipal, *, connection_id: UUID, origin: str, tenant_id: UUID
) -> list[dict[str, Any]]:
    with engine.begin() as conn:
        _target(conn, principal, tenant_id)
        _registry(conn, connection_id, origin)
        rows = [
            dict(row)
            for row in conn.execute(
                text("""
            SELECT l.asset_id,l.device_id,coalesce(a.hostname,l.asset_identity->>'hostname') AS hostname,
                coalesce(a.site_id::text,l.asset_identity->>'site_id') AS site_id,
                coalesce(a.version,l.baseline_firmware) AS version,
                coalesce(a.vendor,l.asset_identity->>'vendor') AS vendor,
                coalesce(a.product,l.asset_identity->>'product') AS product,
                (l.asset_id IS NULL) AS tombstone,(a.retired_at IS NOT NULL) AS retired
            FROM public.netbox_asset_links l
            LEFT JOIN public.assets a ON a.tenant_id=l.tenant_id AND a.id=l.asset_id
            WHERE l.connection_id=:connection ORDER BY l.device_id LIMIT 5001
        """),
                {"connection": connection_id},
            ).mappings()
        ]
        if len(rows) > 5000:
            raise NetBoxConflict("Linked device list exceeds the supported result limit")
        return rows


def _writeback_guard(
    link: dict[str, Any], asset: dict[str, Any], device: dict[str, Any], firmware_field: str
) -> None:
    if (
        link["source_identity"] != _remote_identity(device)
        or link["asset_identity"] != _local_identity(asset)
        or device["firmware_field"] != firmware_field
        or device["status"].casefold() != "active"
    ):
        raise NetBoxConflict("Linked source or inventory identity changed")
    if not device["firmware"]:
        raise NetBoxConflict("NetBox firmware value is missing")
    data = AssetInput(
        asset["site_id"],
        asset["hostname"],
        asset["vendor"],
        asset["product"],
        asset["version"],
        platform=asset["platform"],
        edition=asset["edition"],
        model=asset["model"],
    )
    _validate_asset(data)
    if assessment_warnings([(1, data)]):
        raise NetBoxConflict("Beacon firmware is unsupported or unverified")


def writeback_plan(
    engine: Engine,
    principal: TrustedPrincipal,
    *,
    connection_id: UUID,
    origin: str,
    generation: int,
    tenant_id: UUID,
    asset_id: UUID,
    device: Any,
) -> dict[str, Any]:
    with engine.begin() as conn:
        config = _config(conn, connection_id, origin, generation, writeback=True)
        link, asset = _linked_local(conn, principal, connection_id, origin, tenant_id, asset_id)
        snapshot = _snapshot(device)
        _writeback_guard(link, asset, snapshot, config["firmware_field"])
        can_write = (
            snapshot["firmware"] == link["baseline_firmware"] and snapshot["firmware"] != asset["version"]
        )
        if snapshot["firmware"] == asset["version"]:
            reason = "Remote firmware already matches"
        elif snapshot["firmware"] != link["baseline_firmware"]:
            reason = "Remote firmware changed since last imported source; review before overwrite"
        else:
            reason = "Update only the configured NetBox firmware field"
        approval = _hash(
            {
                "operation": "netbox-writeback-v1",
                "actor": str(principal.id),
                "connection": str(connection_id),
                "origin": origin,
                "generation": generation,
                "tenant": str(tenant_id),
                "asset": asset,
                "link": link,
                "remote": snapshot,
            }
        )
        return {
            "device_id": link["device_id"],
            "old_firmware": snapshot["firmware"],
            "new_firmware": asset["version"],
            "firmware_field": config["firmware_field"],
            "last_updated": snapshot["last_updated"],
            "etag": snapshot["etag"],
            "observed_at": asset["last_verified_at"].isoformat(),
            "baseline_firmware": link["baseline_firmware"],
            "approval": approval,
            "approval_hash": approval,
            "can_write": can_write,
            "reason": reason,
        }


def confirm_writeback(
    engine: Engine,
    principal: TrustedPrincipal,
    *,
    connection_id: UUID,
    origin: str,
    generation: int,
    tenant_id: UUID,
    asset_id: UUID,
    device: Any,
    expected_version: str,
    expected_observed_at: str,
    expected_baseline: str,
) -> None:
    """Only a fresh exact remote confirmation can advance the baseline and record success."""
    with engine.begin() as conn:
        config = _config(conn, connection_id, origin, generation, writeback=True)
        link, asset = _linked_local(conn, principal, connection_id, origin, tenant_id, asset_id, lock=True)
        snapshot = _snapshot(device)
        _writeback_guard(link, asset, snapshot, config["firmware_field"])
        if (
            expected_baseline == expected_version
            or snapshot["firmware"] != expected_version
            or asset["version"] != expected_version
            or asset["last_verified_at"].isoformat() != expected_observed_at
            or link["baseline_firmware"] != expected_baseline
        ):
            raise NetBoxConflict("Writeback confirmation or local inventory changed; reconciliation required")
        conn.execute(
            text("""
            UPDATE public.netbox_asset_links SET baseline_firmware=:version
            WHERE connection_id=:connection AND device_id=:device
        """),
            {"version": expected_version, "connection": connection_id, "device": link["device_id"]},
        )
        record_audit(conn, tenant_id, principal.id, "NETBOX_WRITEBACK_SUCCEEDED", asset_id)
