"""Operator-only, explicit NetBox integration; no background requests or bearer route."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict
from typing import Any, TypedDict
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from beacon import netbox_inventory as inventory
from beacon import netbox_settings as store
from beacon.audit import record_audit
from beacon.directory_admin import directory_role
from beacon.inventory import TrustedPrincipal, authorize
from beacon.netbox_client import (
    NetBoxClient,
    NetBoxDevice,
    NetBoxError,
    validate_firmware_field,
    validate_token,
)

MAX_SELECTED = 25
BASE = "/api/settings/netbox"


class ImportArguments(TypedDict):
    connection_id: UUID
    origin: str
    generation: int
    tenant_id: UUID
    site_id: UUID
    devices: list[Any]
    mappings: dict[int, dict[str, str]]


class WritebackArguments(TypedDict):
    connection_id: UUID
    origin: str
    generation: int
    tenant_id: UUID
    asset_id: UUID


def fail(code: str, status: int = 422) -> HTTPException:
    return HTTPException(status, detail={"code": code})


def source_error(exc: NetBoxError) -> HTTPException:
    statuses = {
        "permission_denied": 403,
        "stale_device": 409,
        "identity_mismatch": 409,
        "write_unconfirmed": 502,
        "conditional_write_unavailable": 409,
        "pagination_limit": 422,
    }
    # The adapter's fixed enums are safe, not remote response text.
    code = exc.code if re.fullmatch(r"[a-z_]{1,64}", exc.code) else "source_error"
    return fail("NETBOX_" + code.upper(), statuses.get(code, 502))


async def body(request: Request, keys: set[str], required: set[str]) -> dict[str, Any]:
    try:
        data = await request.json()
        if not isinstance(data, dict) or set(data) - keys or not required <= set(data):
            raise ValueError
        return data
    except (ValueError, TypeError, RecursionError):
        raise fail("NETBOX_INVALID_REQUEST") from None


def identifier(value: Any) -> UUID:
    if not isinstance(value, str):
        raise fail("NETBOX_INVALID_REQUEST")
    try:
        return UUID(value)
    except ValueError:
        raise fail("NETBOX_INVALID_REQUEST") from None


def approval(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise fail("NETBOX_INVALID_APPROVAL")
    return value


def selection(value: Any) -> tuple[list[int], dict[int, dict[str, str]]]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_SELECTED:
        raise fail("NETBOX_INVALID_SELECTION")
    result: dict[int, dict[str, str]] = {}
    for item in value:
        if not isinstance(item, dict) or set(item) != {"device_id", "vendor", "product"}:
            raise fail("NETBOX_INVALID_SELECTION")
        device = item["device_id"]
        if type(device) is not int or not 1 <= device <= 2**63 - 1 or device in result:
            raise fail("NETBOX_INVALID_SELECTION")
        if any(
            not isinstance(item[k], str) or not 1 <= len(item[k]) <= 80 or not item[k].isprintable()
            for k in ("vendor", "product")
        ):
            raise fail("NETBOX_INVALID_SELECTION")
        result[device] = {"vendor": item["vendor"], "product": item["product"]}
    return list(result), result


def install_routes(
    app: FastAPI,
    engine: Engine,
    request_scope: Callable[..., tuple[TrustedPrincipal, UUID]],
    session_key: str | None,
) -> None:
    def authorized(
        conn: Connection, principal: TrustedPrincipal, tenant: UUID, *, write: bool = True
    ) -> None:
        authorize(conn, principal, tenant, write=write)
        if directory_role(conn, principal, lock=write) != "admin" or principal.api_token_id is not None:
            raise PermissionError("Operator required")

    def scope(request: Request, *, write: bool = True) -> tuple[TrustedPrincipal, UUID]:
        principal, tenant = request_scope(request, write=write)
        with engine.begin() as conn:
            authorized(conn, principal, tenant, write=write)
        return principal, tenant

    def status() -> dict[str, object]:
        with engine.connect() as conn:
            return store.public_status(store.deployment(), store.current(conn), session_key)

    @contextmanager
    def operation(request: Request) -> Iterator[tuple[store.Deployment, TrustedPrincipal, UUID, str]]:
        principal, tenant = scope(request)
        host = store.deployment()
        if host is None or session_key is None:
            raise fail("NETBOX_DEPLOYMENT_UNAVAILABLE", 409)
        try:
            with store.exclusive(host):
                # Revalidate after acquiring the cross-process mutex. All remote
                # actions and config edits use the same lock.
                principal, tenant = scope(request)
                yield host, principal, tenant, session_key
        except store.SettingsError as exc:
            raise fail(exc.code, 409) from None
        except NetBoxError as exc:
            raise source_error(exc) from None

    def active(
        host: store.Deployment, key: str, *, enabled: bool = True, writeback: bool = False
    ) -> tuple[store.Configuration, store.Credentials]:
        with engine.connect() as conn:
            config = store.current(conn)
        if config is None or config.origin != host.origin:
            raise fail("NETBOX_CONFIGURATION_REQUIRED", 409)
        credentials = store.read_credentials(host, config, key)
        if credentials is None:
            raise fail("NETBOX_CREDENTIALS_REQUIRED", 409)
        if enabled and not (config.tested and config.enabled):
            raise fail("NETBOX_DISABLED", 409)
        if writeback and (not config.writeback_enabled or not credentials.write):
            raise fail("NETBOX_WRITEBACK_DISABLED", 409)
        return config, credentials

    def client(host: store.Deployment, config: store.Configuration, credential: str) -> NetBoxClient:
        return NetBoxClient(host.origin, credential, config.firmware_field, ca_file=host.ca_file)

    @app.get(BASE)
    def get_settings(request: Request) -> dict[str, object]:
        scope(request, write=False)
        return status()

    def save(request: Request, data: dict[str, Any]) -> dict[str, object]:
        with operation(request) as (host, principal, tenant, key):
            try:
                field = validate_firmware_field(data["firmware_field"])
                with engine.begin() as conn:
                    authorized(conn, principal, tenant)
                    old = store.current(conn, lock=True)
                    previous = (
                        store.read_credentials(host, old, key) if old and old.origin == host.origin else None
                    )
                    read = (
                        validate_token(data["read_token"])
                        if "read_token" in data
                        else (previous.read if previous else None)
                    )
                    if not read:
                        raise fail("NETBOX_CREDENTIALS_REQUIRED")
                    if "write_token" in data:
                        write = None if data["write_token"] == "" else validate_token(data["write_token"])
                    else:
                        write = previous.write if previous else None
                    if read == write:
                        raise fail("NETBOX_DISTINCT_WRITE_TOKEN_REQUIRED")
                    credentials = store.Credentials(read, write)
                    if (
                        old
                        and old.origin == host.origin
                        and old.firmware_field == field
                        and previous == credentials
                    ):
                        return store.public_status(host, old, key)
                    connection_id = (
                        old.connection_id
                        if old and old.origin == host.origin
                        else conn.scalar(
                            text("""
                        SELECT connection_id FROM public.netbox_connection_identities WHERE origin=:origin
                    """),
                            {"origin": host.origin},
                        )
                        or uuid4()
                    )
                    config = store.Configuration(
                        connection_id,
                        host.origin,
                        old.generation + 1 if old else 1,
                        field,
                        False,
                        None,
                        False,
                        False,
                    )
                    store.write_credentials(host, config, credentials, key)
                    conn.execute(
                        text("""
                        INSERT INTO public.netbox_configuration
                        (singleton,connection_id,origin,generation,firmware_field,tested,netbox_version,
                         enabled,writeback_enabled)
                        VALUES(true,:connection_id,:origin,:generation,:firmware_field,false,NULL,false,false)
                        ON CONFLICT(singleton) DO UPDATE SET connection_id=excluded.connection_id,
                          origin=excluded.origin,generation=excluded.generation,firmware_field=excluded.firmware_field,
                          tested=false,netbox_version=NULL,enabled=false,writeback_enabled=false
                    """),
                        asdict(config),
                    )
                    record_audit(conn, tenant, principal.id, "NETBOX_CONFIG_CHANGED", config.connection_id)
                try:
                    store.discard_previous(host, config)
                except OSError:
                    pass  # Stray encrypted generations are never read or backed up.
                return status()
            except NetBoxError:
                raise fail("NETBOX_INVALID_CONFIGURATION") from None

    @app.put(BASE)
    async def save_settings(request: Request) -> dict[str, object]:
        data = await body(request, {"firmware_field", "read_token", "write_token"}, {"firmware_field"})
        return await run_in_threadpool(save, request, data)

    def test_connection(request: Request) -> dict[str, object]:
        with operation(request) as (host, principal, tenant, key):
            config, credentials = active(host, key, enabled=False)
            deadline = time.monotonic() + 40
            try:
                source = client(host, config, credentials.read)
                version = source.get_status(deadline=deadline)
                source.get_custom_field(deadline=deadline)
                if credentials.write:
                    writer = client(host, config, credentials.write)
                    if writer.get_status(deadline=deadline) != version:
                        raise NetBoxError("identity_mismatch")
                    writer.get_custom_field(deadline=deadline)
            except NetBoxError:
                with engine.begin() as conn:
                    authorized(conn, principal, tenant)
                    conn.execute(
                        text("""UPDATE public.netbox_configuration
                        SET tested=false,enabled=false,writeback_enabled=false,netbox_version=NULL
                        WHERE singleton AND generation=:g"""),
                        {"g": config.generation},
                    )
                raise
            scope(request)
            with engine.begin() as conn:
                authorized(conn, principal, tenant)
                match = re.fullmatch(r"4\.7\.([0-9]{1,3})", version)
                conn.execute(
                    text("""UPDATE public.netbox_configuration SET tested=true,netbox_version=:v,
                        writeback_enabled=writeback_enabled AND :supported
                    WHERE singleton AND generation=:g"""),
                    {
                        "v": version,
                        "g": config.generation,
                        "supported": bool(match and int(match.group(1)) >= 8),
                    },
                )
                record_audit(conn, tenant, principal.id, "NETBOX_CONFIG_TESTED", config.connection_id)
            return status()

    @app.post(BASE + "/test")
    async def test_saved_settings(request: Request) -> dict[str, object]:
        return await run_in_threadpool(test_connection, request)

    def enable(request: Request, data: dict[str, Any]) -> dict[str, object]:
        if any(type(data.get(k)) is not bool for k in ("enabled", "writeback_enabled")):
            raise fail("NETBOX_INVALID_REQUEST")
        with operation(request) as (host, principal, tenant, key):
            with engine.begin() as conn:
                authorized(conn, principal, tenant)
                config = store.current(conn, lock=True)
                if config is None or config.origin != host.origin:
                    raise fail("NETBOX_CONFIGURATION_REQUIRED", 409)
                credentials = store.read_credentials(host, config, key)
                enabled, write = data["enabled"], data["writeback_enabled"]
                if enabled and not (credentials and config.tested):
                    raise fail("NETBOX_TEST_REQUIRED", 409)
                version = re.fullmatch(r"4\.7\.([0-9]{1,3})", config.netbox_version or "")
                if write and (
                    not enabled
                    or not credentials
                    or not credentials.write
                    or not version
                    or int(version.group(1)) < 8
                ):
                    raise fail("NETBOX_CONDITIONAL_WRITE_UNAVAILABLE", 409)
                if (enabled, write) != (config.enabled, config.writeback_enabled):
                    conn.execute(
                        text("""UPDATE public.netbox_configuration
                        SET enabled=:enabled,writeback_enabled=:write
                        WHERE singleton AND generation=:generation"""),
                        {"enabled": enabled, "write": write, "generation": config.generation},
                    )
                    record_audit(conn, tenant, principal.id, "NETBOX_CONFIG_CHANGED", config.connection_id)
            return status()

    @app.put(BASE + "/enabled")
    async def enable_settings(request: Request) -> dict[str, object]:
        data = await body(request, {"enabled", "writeback_enabled"}, {"enabled", "writeback_enabled"})
        return await run_in_threadpool(enable, request, data)

    def load_devices(request: Request) -> dict[str, object]:
        with operation(request) as (host, principal, tenant, key):
            config, credentials = active(host, key)
            records = client(host, config, credentials.read).list_devices(deadline=time.monotonic() + 120)
            scope(request)
            return {"items": [asdict(device) for device in records]}

    @app.post(BASE + "/devices")
    async def devices(request: Request) -> dict[str, object]:
        await body(request, set(), set())
        return await run_in_threadpool(load_devices, request)

    def import_devices(request: Request, data: dict[str, Any], commit: bool) -> dict[str, object]:
        site_id = identifier(data["site_id"])
        ids, mappings = selection(data["devices"])
        expected = approval(data["approval_hash"]) if commit else None
        with operation(request) as (host, principal, tenant, key):
            config, credentials = active(host, key)
            source = client(host, config, credentials.read)
            deadline = time.monotonic() + 45
            details = [asdict(source.get_device(item, deadline=deadline)) for item in ids]
            scope(request)
            kwargs: ImportArguments = dict(
                connection_id=config.connection_id,
                origin=config.origin,
                generation=config.generation,
                tenant_id=tenant,
                site_id=site_id,
                devices=details,
                mappings=mappings,
            )
            try:
                if expected is not None:
                    return inventory.commit_import(engine, principal, **kwargs, approval_hash=expected)
                return inventory.preview_import(engine, principal, **kwargs)
            except ValueError:
                raise fail("NETBOX_IMPORT_CONFLICT", 409) from None

    @app.post(BASE + "/import/preview")
    async def import_preview(request: Request) -> dict[str, object]:
        data = await body(request, {"site_id", "devices"}, {"site_id", "devices"})
        return await run_in_threadpool(import_devices, request, data, False)

    @app.post(BASE + "/import/commit")
    async def import_commit(request: Request) -> dict[str, object]:
        data = await body(
            request, {"site_id", "devices", "approval_hash"}, {"site_id", "devices", "approval_hash"}
        )
        return await run_in_threadpool(import_devices, request, data, True)

    @app.get(BASE + "/links")
    def links(request: Request) -> dict[str, object]:
        principal, tenant = scope(request, write=False)
        with engine.connect() as conn:
            config = store.current(conn)
        if config is None:
            return {"items": []}
        try:
            return {
                "items": inventory.list_links(
                    engine,
                    principal,
                    connection_id=config.connection_id,
                    origin=config.origin,
                    tenant_id=tenant,
                )
            }
        except ValueError:
            raise fail("NETBOX_LINK_CONFLICT", 409) from None

    def writeback(request: Request, data: dict[str, Any], commit: bool) -> dict[str, object]:
        asset_id = identifier(data["asset_id"])
        expected = approval(data["approval_hash"]) if commit else None
        with operation(request) as (host, principal, tenant, key):
            config, credentials = active(host, key, writeback=True)
            assert credentials.write
            source = client(host, config, credentials.write)
            try:
                device_id = inventory.linked_device_id(
                    engine,
                    principal,
                    connection_id=config.connection_id,
                    origin=config.origin,
                    tenant_id=tenant,
                    asset_id=asset_id,
                )
            except (ValueError, LookupError):
                raise fail("NETBOX_LINK_NOT_FOUND", 404) from None
            deadline = time.monotonic() + 45
            remote = source.get_device(device_id, deadline=deadline)
            scope(request)
            params: WritebackArguments = dict(
                connection_id=config.connection_id,
                origin=config.origin,
                generation=config.generation,
                tenant_id=tenant,
                asset_id=asset_id,
            )
            try:
                plan = inventory.writeback_plan(engine, principal, **params, device=asdict(remote))
            except ValueError:
                raise fail("NETBOX_WRITEBACK_CONFLICT", 409) from None
            if expected is None:
                return plan
            if not plan["can_write"] or expected != plan["approval_hash"]:
                raise fail("NETBOX_WRITEBACK_CONFLICT", 409)
            with engine.begin() as conn:
                authorized(conn, principal, tenant)
                record_audit(conn, tenant, principal.id, "NETBOX_WRITEBACK_REQUESTED", asset_id)
            sent = False
            patched = False
            try:
                # Freeze this one local inventory row while its reviewed value
                # is sent to NetBox. The external If-Match protects the other
                # side. Lock waits and network lifetime are bounded. The DB
                # transaction never contains an externally supplied identifier
                # or arbitrarily broad inventory lock.
                with engine.begin() as conn:
                    authorized(conn, principal, tenant)
                    conn.execute(text("SET LOCAL lock_timeout='3s'"))
                    local = conn.scalar(
                        text("""SELECT id FROM public.assets WHERE tenant_id=:tenant
                        AND id=:asset AND retired_at IS NULL FOR UPDATE"""),
                        {"tenant": tenant, "asset": asset_id},
                    )
                    if local is None:
                        raise ValueError
                    latest = inventory.writeback_plan(engine, principal, **params, device=asdict(remote))
                    if not latest["can_write"] or latest["approval_hash"] != expected:
                        raise ValueError
                    scope(request)
                    sent = True
                    updated: NetBoxDevice = source.patch_firmware(
                        device_id, expected=remote, firmware=plan["new_firmware"], deadline=deadline
                    )
                    patched = True
                    confirmed = source.get_device(device_id, deadline=deadline)
                    if confirmed != updated:
                        raise NetBoxError("write_unconfirmed")
                inventory.confirm_writeback(
                    engine,
                    principal,
                    **params,
                    device=asdict(confirmed),
                    expected_version=plan["new_firmware"],
                    expected_observed_at=plan["observed_at"],
                    expected_baseline=plan["baseline_firmware"],
                )
                return {"status": "verified", "device_id": device_id, "firmware": confirmed.firmware}
            except (NetBoxError, ValueError, PermissionError, SQLAlchemyError) as exc:
                # Intent was committed before the external write. A timeout or
                # local conflict after PATCH is uncertain; never retry implicitly.
                # If access was withdrawn meanwhile, leave the durable intent
                # unmatched instead of bypassing normal audit authorization.
                try:
                    with engine.begin() as conn:
                        authorize(conn, principal, tenant, write=True)
                        record_audit(conn, tenant, principal.id, "NETBOX_WRITEBACK_FAILED", asset_id)
                except (PermissionError, SQLAlchemyError):
                    pass
                if not sent:
                    raise fail("NETBOX_WRITEBACK_CONFLICT", 409) from None
                if (
                    not patched
                    and isinstance(exc, NetBoxError)
                    and exc.code in ("stale_device", "permission_denied")
                ):
                    raise source_error(exc) from None
                raise fail("NETBOX_WRITEBACK_UNVERIFIED", 502) from None

    @app.post(BASE + "/writeback/preview")
    async def writeback_preview(request: Request) -> dict[str, object]:
        data = await body(request, {"asset_id"}, {"asset_id"})
        return await run_in_threadpool(writeback, request, data, False)

    @app.post(BASE + "/writeback/commit")
    async def writeback_commit(request: Request) -> dict[str, object]:
        data = await body(request, {"asset_id", "approval_hash"}, {"asset_id", "approval_hash"})
        return await run_in_threadpool(writeback, request, data, True)
