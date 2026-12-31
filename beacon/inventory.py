"""Internal tenant-scoped inventory operations; no public auth endpoint yet."""

from __future__ import annotations

import re
from contextlib import nullcontext
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast
from uuid import UUID, uuid4

from sqlalchemy import (
    ColumnElement,
    Connection,
    Engine,
    Table,
    case,
    func,
    insert,
    or_,
    select,
    tuple_,
    update,
)

from beacon.db import (
    Asset,
    AssetObservation,
    AuthSession,
    EvaluationJob,
    Finding,
    ManagedLocalAccount,
    ManagedLocalRole,
    MspGrant,
    NotificationOutbox,
    PrincipalGrant,
    Site,
    TeamRegistration,
    Tenant,
)
from beacon.inventory_lifecycle import InventoryState, inventory_action_error
from beacon.product_scope import candidate_totals, candidates_for_asset


@dataclass(frozen=True)
class TrustedPrincipal:
    """Identity verified by a future auth layer; tests use synthetic IDs only."""

    id: UUID
    device_permission: str | None = None
    entra_session_hash: str | None = None
    feature_permissions: frozenset[str] | None = None
    restricted_features: bool = False
    required_feature_permissions: tuple[str, ...] = ()
    api_token_id: UUID | None = None
    api_token_scope: str | None = None


@dataclass(frozen=True)
class TenantScope:
    tenant_id: UUID
    principal_id: UUID
    role: str


@dataclass(frozen=True)
class AssetInput:
    site_id: UUID
    hostname: str
    vendor: str
    product: str
    version: str
    platform: str | None = None
    edition: str | None = None
    model: str | None = None
    external_id: str | None = None


class AssetConflict(ValueError):
    """A manual version edit used stale inventory evidence."""


def managed_account_access(principal_id: UUID) -> ColumnElement[bool]:
    return select(ManagedLocalAccount.principal_id).where(
        ManagedLocalAccount.principal_id == principal_id,
        ManagedLocalAccount.blocked_at.is_(None), ManagedLocalAccount.temporary_until.is_(None),
    ).exists()


def global_role(principal_id: UUID, entra_session_hash: str | None = None) -> ColumnElement[str]:
    if entra_session_hash is not None:
        # Never fall back to a manually provisioned grant for a managed Entra session.
        return select(AuthSession.entra_app_role).where(
            AuthSession.id_hash == entra_session_hash, AuthSession.principal_id == principal_id,
            AuthSession.entra_app_role.in_(("admin", "analyst", "viewer")),
            func.least(AuthSession.expires_at, AuthSession.absolute_expires_at) > func.clock_timestamp(),
        ).scalar_subquery()
    configured = select(MspGrant.role).where(MspGrant.principal_id == principal_id).scalar_subquery()
    active = select(case(
        (ManagedLocalAccount.roles.contains(["operator"]), "admin"),
        (ManagedLocalAccount.roles.contains(["technician"]), "analyst"),
        else_="viewer",
    )).where(
        ManagedLocalAccount.principal_id == principal_id,
        ManagedLocalAccount.blocked_at.is_(None), ManagedLocalAccount.temporary_until.is_(None),
    ).scalar_subquery()
    return func.coalesce(configured, active)


def _verify_api_grant(connection: Connection, principal: TrustedPrincipal) -> None:
    if principal.api_token_id is not None and principal.api_token_scope is not None:
        from beacon.api_tokens import TokenAccess, revalidate

        revalidate(connection, TokenAccess(principal.id, principal.api_token_id, principal.api_token_scope))


def set_directory_scope(connection: Connection, principal: TrustedPrincipal) -> None:
    _verify_api_grant(connection, principal)
    connection.execute(select(func.set_config("beacon.directory_principal_id", str(principal.id), True)))
    connection.execute(select(func.set_config(
        "beacon.directory_entra_session", principal.entra_session_hash or "", True,
    )))


def managed_device_permissions(connection: Connection, principal_id: UUID) -> set[str]:
    roles = select(func.unnest(ManagedLocalAccount.roles)).where(
        ManagedLocalAccount.principal_id == principal_id,
        ManagedLocalAccount.blocked_at.is_(None), ManagedLocalAccount.temporary_until.is_(None),
    )
    return {permission for permissions in connection.scalars(
        select(ManagedLocalRole.permissions).where(ManagedLocalRole.id.in_(roles))
    ) for permission in permissions}


def authorize(
    connection: Connection, principal: TrustedPrincipal, tenant_id: UUID, write: bool = False
) -> TenantScope:
    """Set transaction-local RLS scope, then verify the principal's tenant grant."""
    connection.execute(select(func.set_config("beacon.tenant_id", str(tenant_id), True)))
    _verify_api_grant(connection, principal)
    if write:
        # Keep the managed grant stable for the whole inventory mutation.
        connection.scalar(select(ManagedLocalAccount.principal_id).where(
            ManagedLocalAccount.principal_id == principal.id,
        ).with_for_update(read=True))
    role = connection.scalar(select(global_role(principal.id, principal.entra_session_hash)))
    if role is None and principal.entra_session_hash is None:
        role = connection.scalar(
            select(PrincipalGrant.role).where(
                PrincipalGrant.tenant_id == tenant_id,
                PrincipalGrant.principal_id == principal.id,
            )
        )
    if role is None and principal.entra_session_hash is None and connection.scalar(select(Tenant.id).where(
        Tenant.id == tenant_id, Tenant.pilot_imported_by == principal.id,
    )) is not None:
        role = "analyst"
    if principal.required_feature_permissions:
        from beacon.feature_permissions import account_features
        access = account_features(connection, principal.id)
        if access is None or not set(principal.required_feature_permissions) <= access.permissions:
            raise PermissionError("feature grant changed")
        if write and role == "viewer":
            role = "analyst"
    if (write and role == "viewer" and principal.device_permission is not None
            and principal.device_permission in managed_device_permissions(connection, principal.id)):
        role = "analyst"
    if role not in {"admin", "analyst", "viewer"} or (write and role == "viewer"):
        raise PermissionError("principal has no required tenant grant")
    if connection.scalar(select(Tenant.deleted_at).where(Tenant.id == tenant_id)) is not None:
        raise PermissionError("customer was permanently removed")
    return TenantScope(tenant_id, principal.id, role)


def _site_code(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    if not re.fullmatch(r"[A-Za-z0-9]{1,64}", value):
        raise ValueError("invalid site ID")
    return value.upper()


def create_site(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, name: str,
    site_code: str | None = None,
) -> UUID:
    if not 1 <= len(name) <= 120 or name != name.strip():
        raise ValueError("invalid site name")
    code = _site_code(site_code)
    site_id = uuid4()
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        connection.execute(insert(Site).values(
            tenant_id=scope.tenant_id, id=site_id, name=name, site_code=code,
        ))
        from beacon.audit import record_audit

        record_audit(connection, scope.tenant_id, principal.id, "SITE_CREATED", site_id)
    return site_id


def change_site(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, site_id: UUID,
    action: Literal["edit", "retire", "restore"], expected_name: str, expected_retired: bool,
    name: str | None = None, *, site_code_change: tuple[str | None, str | None] | None = None,
) -> None:
    from beacon.audit import record_audit

    if site_code_change is not None and action != "edit":
        raise ValueError("site ID changes require edit action")
    expected_code, code = map(_site_code, site_code_change) if site_code_change is not None else (None, None)
    if action == "edit" and (name is None or not 1 <= len(name) <= 120 or name.strip() != name
                             or any(ord(char) < 32 or ord(char) == 127 for char in name)):
        raise ValueError("invalid site name")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        predicate = (Site.tenant_id == scope.tenant_id, Site.id == site_id)
        row = connection.execute(select(Site.name, Site.retired_at, Site.site_code).where(*predicate)
                                 .with_for_update()).one_or_none()
        if row is None:
            raise LookupError("site not found")
        retired = row.retired_at is not None
        if (row.name != expected_name or retired != expected_retired
                or (site_code_change is not None and row.site_code != expected_code)):
            raise AssetConflict("SITE_CHANGED")
        has_active = action == "retire" and bool(connection.scalar(select(select(Asset.id).where(
            Asset.tenant_id == scope.tenant_id, Asset.site_id == site_id, Asset.retired_at.is_(None),
        ).exists())))
        conflict = inventory_action_error(action, InventoryState(retired, has_active), role=scope.role)
        if conflict:
            raise AssetConflict(conflict)
        if action == "edit":
            renamed = name != row.name
            recoded = site_code_change is not None and code != row.site_code
            if not renamed and not recoded:
                return
            change = update(Site)
            if renamed:
                change = change.values(name=name)
            if recoded:
                change = change.values(site_code=code)
            if renamed and recoded:
                record_audit(connection, scope.tenant_id, principal.id, "SITE_ID_CHANGED", site_id)
            audit_action = "SITE_RENAMED" if renamed else "SITE_ID_CHANGED"
        elif action == "retire":
            change = update(Site).values(retired_at=datetime.now(UTC))
            audit_action = "SITE_RETIRED"
        else:
            change = update(Site).values(retired_at=None)
            audit_action = "SITE_RESTORED"
        connection.execute(change.where(*predicate))
        record_audit(connection, scope.tenant_id, principal.id, audit_action, site_id)


def list_sites(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, selected_site_id: UUID | None = None,
    *, search: str = "",
) -> list[dict[str, object]]:
    if len(search) > 120 or any(ord(char) < 32 or ord(char) == 127 for char in search):
        raise ValueError("invalid site search")
    search = search.strip()
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        query = select(Site.id, Site.name, Site.site_code).where(
            Site.tenant_id == scope.tenant_id, Site.retired_at.is_(None),
        )
        if search:
            query = query.where(or_(Site.name.icontains(search, autoescape=True),
                                    Site.site_code.icontains(search, autoescape=True)))
        elif selected_site_id is not None:
            query = query.order_by((Site.id == selected_site_id).desc())
        rows = connection.execute(query.order_by(Site.name, Site.id).limit(100)).mappings()
        return [{key: value for key, value in row.items() if key != "site_code" or value is not None}
                for row in rows]

def _validate_hostname(hostname: str) -> None:
    # Inventory identifiers may include CMDB underscores; these are not DNS lookups.
    if not 1 <= len(hostname) <= 253 or not all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?", label)
        for label in hostname.split(".")
    ):
        raise ValueError("invalid hostname")


def _validate_external_id(value: str | None) -> None:
    if value is not None and (not 1 <= len(value) <= 120 or value != value.strip()
                              or not value.isprintable()):
        raise ValueError("invalid external asset ID")


def _validate_asset(data: AssetInput) -> None:
    _validate_hostname(data.hostname)
    _validate_external_id(data.external_id)
    for value, maximum in ((data.vendor, 40), (data.product, 80), (data.version, 80)):
        if not 1 <= len(value) <= maximum or value != value.strip():
            raise ValueError("invalid asset field")
    for optional_value, maximum in ((data.platform, 40), (data.edition, 80)):
        if optional_value is not None and (
            not 1 <= len(optional_value) <= maximum or optional_value != optional_value.strip()
        ):
            raise ValueError("invalid asset field")


def create_asset(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, data: AssetInput
) -> UUID:
    from beacon.device_models import recorded_model

    _validate_asset(data)
    asset_id = uuid4()
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        values = asdict(data)
        values["hostname"] = data.hostname.lower()
        values["model"] = recorded_model(connection, data.vendor, data.product, data.model)
        connection.execute(insert(Asset).values(
            tenant_id=scope.tenant_id,
            id=asset_id,
            last_verified_at=datetime.now(UTC),
            **values,
        ))
        from beacon.jobs import enqueue_asset_evaluations

        enqueue_asset_evaluations(connection, scope.tenant_id, asset_id, data.vendor)
        from beacon.audit import record_audit

        record_audit(connection, scope.tenant_id, principal.id, "ASSET_CREATED", asset_id)
    return asset_id


def edit_asset_identity(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, asset_id: UUID,
    expected_hostname: str, expected_site_id: UUID, hostname: str, site_id: UUID,
    *, customer: tuple[str | None, str | None] | None = None,
    team: tuple[str | None, str | None] | None = None,
    software_version: tuple[str, str] | None = None,
    external_id: tuple[str | None, str | None] | None = None,
    model: tuple[str | None, str | None] | None = None,
    _connection: Connection | None = None,
) -> None:
    from beacon.audit import record_audit
    from beacon.device_models import lock_catalogue, recorded_model
    from beacon.team_assignment_lock import lock_team_assignment

    _validate_hostname(hostname)
    if external_id is not None:
        for value in external_id:
            _validate_external_id(value)
    for edit in (customer, team):
        if edit is not None and any(
            value is not None and (
                not 1 <= len(value) <= 120 or value != value.strip()
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
            ) for value in edit
        ):
            raise ValueError("invalid inventory label")
    if software_version is not None:
        new_version = software_version[1]
        if not 1 <= len(new_version) <= 80 or new_version != new_version.strip():
            raise ValueError("invalid asset version")
    with (nullcontext(_connection) if _connection is not None else engine.begin()) as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        if model is not None:
            lock_catalogue(connection)
        if team is not None and team[0] != team[1]:
            lock_team_assignment(connection, team[1])
        predicate = (Asset.tenant_id == scope.tenant_id, Asset.id == asset_id)
        row = connection.execute(select(
            Asset.hostname, Asset.site_id, Asset.retired_at, Asset.customer_name,
            Asset.responsible_team, Asset.version, Asset.external_id, Asset.model,
            Asset.vendor, Asset.product,
        ).where(*predicate).with_for_update()).one_or_none()
        if row is None:
            raise LookupError("asset not found")
        if row.hostname != expected_hostname or row.site_id != expected_site_id:
            raise AssetConflict("ASSET_CHANGED")
        if row.retired_at is not None:
            raise AssetConflict("OBJECT_RETIRED")
        if external_id is not None and row.external_id != external_id[0]:
            raise AssetConflict("ASSET_CHANGED")
        new_id = row.external_id if external_id is None else external_id[1]
        identity_changed = (row.hostname, row.site_id, row.external_id) != (hostname.lower(), site_id, new_id)
        if customer is not None and row.customer_name != customer[0]:
            raise AssetConflict("ASSET_CHANGED")
        if team is not None and row.responsible_team != team[0]:
            raise AssetConflict("ASSET_CHANGED")
        if software_version is not None and row.version != software_version[0]:
            raise AssetConflict("ASSET_CHANGED")
        if model is not None and row.model != model[0]:
            raise AssetConflict("ASSET_CHANGED")
        # The database checks tenant ownership and locks the active destination Site.
        if identity_changed:
            connection.execute(update(Asset).where(*predicate).values(
                hostname=hostname.lower(), site_id=site_id, external_id=new_id,
            ))
            record_audit(connection, scope.tenant_id, principal.id, "ASSET_IDENTITY_CHANGED", asset_id)
        if customer is not None and customer[0] != customer[1]:
            connection.execute(update(Asset).where(*predicate).values(customer_name=customer[1]))
            record_audit(connection, scope.tenant_id, principal.id, "ASSET_CUSTOMER_CHANGED", asset_id)

        if team is not None and team[0] != team[1]:
            connection.execute(update(Asset).where(*predicate).values(responsible_team=team[1]))
            record_audit(connection, scope.tenant_id, principal.id, "ASSET_TEAM_CHANGED", asset_id)
        new_model = (row.model if model is None or model[0] == model[1]
                     else recorded_model(connection, row.vendor, row.product, model[1]))
        if row.model != new_model:
            connection.execute(update(Asset).where(*predicate).values(model=new_model))
            from beacon.jobs import enqueue_asset_evaluations

            enqueue_asset_evaluations(connection, scope.tenant_id, asset_id, row.vendor, reopen=True)
            record_audit(connection, scope.tenant_id, principal.id, "ASSET_IDENTITY_CHANGED", asset_id)
        if software_version is not None and software_version[0] != software_version[1]:
            _record_version_change(connection, scope, principal, asset_id, *software_version)


def change_asset_retirement(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, asset_id: UUID,
    action: Literal["retire", "restore"], *, _connection: Connection | None = None,
) -> None:
    from beacon.audit import record_audit
    from beacon.jobs import enqueue_asset_evaluations

    with (nullcontext(_connection) if _connection is not None else engine.begin()) as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        predicate = (Asset.tenant_id == scope.tenant_id, Asset.id == asset_id)
        row = connection.execute(select(Asset.vendor, Asset.retired_at).where(*predicate)
                                 .with_for_update()).one_or_none()
        if row is None:
            raise LookupError("asset not found")
        conflict = inventory_action_error(action, InventoryState(row.retired_at is not None),
                                          role=scope.role)
        if conflict:
            raise AssetConflict(conflict)
        if action == "retire" and connection.scalar(select(select(NotificationOutbox.id).where(
            NotificationOutbox.tenant_id == scope.tenant_id, NotificationOutbox.asset_id == asset_id,
            NotificationOutbox.status == "RUNNING",
        ).exists())):
            raise AssetConflict("NOTIFICATION_IN_PROGRESS")
        retired_at = datetime.now(UTC) if action == "retire" else None
        connection.execute(update(Asset).where(*predicate).values(retired_at=retired_at))
        if action == "restore":
            enqueue_asset_evaluations(connection, scope.tenant_id, asset_id, row.vendor, reopen=True)
        record_audit(connection, scope.tenant_id, principal.id,
                     "ASSET_RETIRED" if action == "retire" else "ASSET_RESTORED", asset_id)


@dataclass(frozen=True)
class AssetBatchTarget:
    asset_id: UUID
    hostname: str
    site_id: UUID
    version: str
    model: str | None


def change_asset_batch(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, targets: list[AssetBatchTarget],
    action: Literal["move", "edit", "retire"], *, destination: UUID | None = None,
    version: str | None = None, model: str | None = None,
) -> None:
    """Apply one customer's reviewed changes atomically, through the existing validators."""
    ids = {target.asset_id for target in targets}
    if not 1 <= len(targets) <= 25 or len(ids) != len(targets):
        raise ValueError("invalid batch size or duplicate devices")
    if (action == "move") != (destination is not None) or (
        (action == "edit") != (version is not None or model is not None)
    ):
        raise ValueError("invalid batch fields")
    from beacon.device_models import lock_catalogue

    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        role = connection.scalar(select(global_role(principal.id, principal.entra_session_hash)))
        if scope.role != "admin" and role != "analyst":
            raise PermissionError("inventory batch operations require an Operator or global Technician")
        if model is not None:
            lock_catalogue(connection)
        rows = {row.id: row for row in connection.execute(select(
            Asset.id, Asset.hostname, Asset.site_id, Asset.version, Asset.model,
            Asset.vendor, Asset.product, Asset.retired_at,
        ).where(Asset.tenant_id == tenant_id, Asset.id.in_(ids)).order_by(Asset.id).with_for_update())}
        if len(rows) != len(targets):
            raise LookupError("device not found in this customer")
        if action == "edit" and len({(row.vendor, row.product) for row in rows.values()}) != 1:
            raise ValueError("select devices of the same vendor and product")
        for item in sorted(targets, key=lambda target: target.asset_id):
            row = rows[item.asset_id]
            if row.retired_at is not None or (row.hostname, row.site_id, row.version, row.model) != (
                item.hostname, item.site_id, item.version, item.model,
            ):
                raise AssetConflict("ASSET_CHANGED")
            if action == "retire":
                change_asset_retirement(
                    engine, principal, tenant_id, item.asset_id, "retire", _connection=connection,
                )
            else:
                edit_asset_identity(
                    engine, principal, tenant_id, item.asset_id, item.hostname, item.site_id,
                    item.hostname, destination or item.site_id,
                    software_version=(item.version, version) if version is not None else None,
                    model=(item.model, model) if model is not None else None,
                    _connection=connection,
                )


def update_asset_version(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, asset_id: UUID,
    expected_version: str, new_version: str,
) -> dict[str, object]:
    if not 1 <= len(new_version) <= 80 or new_version != new_version.strip():
        raise ValueError("invalid asset version")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        current = connection.scalar(select(Asset.version).where(
            Asset.tenant_id == scope.tenant_id, Asset.id == asset_id, Asset.retired_at.is_(None),
        ).with_for_update())
        if current is None:
            raise LookupError("asset not found in authorized tenant")
        if current != expected_version:
            raise AssetConflict("asset version changed")
        if current == new_version:
            return {"changed": False, "version": current}
        observation_id = _record_version_change(
            connection, scope, principal, asset_id, current, new_version,
        )
        return {"changed": True, "version": new_version, "observation_id": observation_id}


def _record_version_change(
    connection: Connection, scope: TenantScope, principal: TrustedPrincipal,
    asset_id: UUID, old_version: str, new_version: str,
    *, source: Literal["MANUAL", "NETBOX"] = "MANUAL",
) -> UUID:
    """Apply an already validated, row-locked version change in one transaction."""
    now = datetime.now(UTC)
    connection.execute(update(Asset).where(
        Asset.tenant_id == scope.tenant_id, Asset.id == asset_id,
    ).values(version=new_version, last_verified_at=now))
    observation_id = uuid4()
    connection.execute(insert(AssetObservation).values(
        tenant_id=scope.tenant_id, id=observation_id, asset_id=asset_id,
        actor_id=principal.id, source=source, old_version=old_version, new_version=new_version,
    ))
    connection.execute(update(EvaluationJob).where(
        EvaluationJob.tenant_id == scope.tenant_id, EvaluationJob.asset_id == asset_id,
        EvaluationJob.status.in_(("DONE", "FAILED")),
    ).values(status="PENDING", attempts=0, lease_until=None,
             next_attempt_at=now, last_error_type=None))
    from beacon.audit import record_audit

    record_audit(connection, scope.tenant_id, principal.id,
                 "ASSET_VERSION_CHANGED", observation_id)
    return observation_id


def remove_retired_inventory(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, kind: Literal["site", "asset"],
    object_id: UUID, expected_retired_at: datetime, confirmed_name: str,
) -> None:
    from beacon.audit import record_audit

    if expected_retired_at.utcoffset() is None:
        raise ValueError("retirement timestamp must include an offset")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        if scope.role != "admin":
            raise PermissionError("permanent removal requires an admin grant")
        table = cast(Table, Site.__table__ if kind == "site" else Asset.__table__)
        identity = table.c.name if kind == "site" else table.c.hostname
        predicate = (table.c.tenant_id == scope.tenant_id, table.c.id == object_id)
        row = connection.execute(select(identity.label("name"), table.c.retired_at)
                                 .where(*predicate).with_for_update()).one_or_none()
        if row is None:
            raise LookupError("inventory object not found")
        if row.retired_at is None:
            raise AssetConflict("OBJECT_ACTIVE")
        if row.retired_at != expected_retired_at or row.name != confirmed_name:
            raise AssetConflict("OBJECT_CHANGED")
        if kind == "site":
            references = select(Asset.id).where(
                Asset.tenant_id == scope.tenant_id, Asset.site_id == object_id,
            )
            has_references = bool(connection.scalar(select(references.exists())))
        else:
            # Finding references protect all evaluation, workflow and delivery history.
            # Jobs and version observations also retain their records. No cascades.
            models = (Finding.__table__, AssetObservation.__table__, EvaluationJob.__table__)
            has_references = any(bool(connection.scalar(select(select(model.c.asset_id).where(
                model.c.tenant_id == scope.tenant_id, model.c.asset_id == object_id,
            ).exists()))) for model in models)
        conflict = inventory_action_error("delete", InventoryState(True, has_references=has_references),
                                          role=scope.role)
        if conflict:
            raise AssetConflict(conflict)
        statement = table.delete().where(*predicate, table.c.retired_at == expected_retired_at)
        removed = connection.execute(statement.returning(table.c.id)).scalar_one_or_none()
        if removed is None:
            raise AssetConflict("OBJECT_CHANGED")
        record_audit(connection, scope.tenant_id, principal.id,
                     "SITE_REMOVED" if kind == "site" else "ASSET_REMOVED", object_id)


def list_assets(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    limit: int = 100, offset: int = 0, site_id: UUID | None = None,
) -> list[dict[str, object]]:
    return cast(list[dict[str, object]], list_asset_page(
        engine, principal, tenant_id, limit, offset, site_id,
    )["items"])


def _customer_team(tenant_id: UUID) -> ColumnElement[str | None]:
    # The caller must already hold the same authorized single-customer RLS scope.
    # This uncorrelated scalar lookup runs once per owning customer per SQL statement.
    return select(Tenant.responsible_team).where(
        Tenant.id == tenant_id, Tenant.deleted_at.is_(None),
    ).correlate(None).scalar_subquery()


def effective_team(tenant_id: UUID) -> ColumnElement[str | None]:
    return func.coalesce(Asset.responsible_team, _customer_team(tenant_id))


def team_projection(tenant_id: UUID) -> tuple[ColumnElement[Any], ...]:
    customer = _customer_team(tenant_id)
    return (
        customer.label("customer_team"),
        func.coalesce(Asset.responsible_team, customer).label("effective_team"),
        (Asset.responsible_team.is_(None) & customer.is_not(None)).label("team_inherited"),
    )


def validate_team_scope(team_scope: str | None) -> None:
    if team_scope is not None and (
        len(team_scope) > 120 or team_scope != team_scope.strip()
        or any(ord(char) < 32 or ord(char) == 127 for char in team_scope)
    ):
        raise ValueError("invalid team scope")


def team_scope_conditions(team_scope: str | None, tenant_id: UUID) -> tuple[ColumnElement[bool], ...]:
    """None is all teams; empty string explicitly selects devices without either assignment."""
    validate_team_scope(team_scope)
    if team_scope is None:
        return ()
    team = effective_team(tenant_id)
    return (team == team_scope,) if team_scope else (team.is_(None),)


def list_team_scopes(engine: Engine, principal: TrustedPrincipal, tenant_id: UUID) -> dict[str, object]:
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        team = effective_team(scope.tenant_id)
        rows = connection.scalars(
            select(team).where(
                Asset.tenant_id == scope.tenant_id, Asset.retired_at.is_(None), team.is_not(None),
            ).distinct().order_by(team).limit(101)
        ).all()
    return {"items": rows[:100], "truncated": len(rows) > 100}


def list_asset_assignment_options(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    field: Literal["customer", "team"], *, search: str = "",
) -> dict[str, object]:
    """Search active inventory across the authorized workspace, not a loaded asset page."""
    if len(search) > 120 or any(ord(char) < 32 or ord(char) == 127 for char in search):
        raise ValueError("invalid assignment search")
    search = search.strip()
    column = Asset.customer_name if field == "customer" else Asset.responsible_team
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        query = select(column.label("name")).where(
            Asset.tenant_id == scope.tenant_id, Asset.retired_at.is_(None), column.is_not(None),
        )
        if search:
            query = query.where(column.icontains(search, autoescape=True))
        if field == "team":
            # Editor choices are stored overrides and standalone registry labels, not inferred staff.
            registry = select(TeamRegistration.name)
            if search:
                registry = registry.where(TeamRegistration.name.icontains(search, autoescape=True))
            option = query.union(registry).subquery().c.name
            items = connection.scalars(select(option).order_by(option).limit(101)).all()
        else:
            items = connection.scalars(query.distinct().order_by(column).limit(101)).all()
    return {"items": items[:100], "truncated": len(items) > 100}


def list_asset_page(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    limit: int = 100, offset: int = 0, site_id: UUID | None = None,
    search: str = "", vendor: str = "", product: str = "",
    sort: str = "hostname", direction: str = "asc", team: str = "", *, retired: bool = False,
    include_retired: bool = False, team_scope: str | None = None, external_id: str | None = None,
    site_ids: tuple[UUID, ...] = (), vendors: tuple[str, ...] = (),
    software: tuple[tuple[str, str], ...] = (),
    include_assessment: bool = True, servers: bool = False,
) -> dict[str, object]:
    if include_retired and retired:
        raise ValueError("conflicting inventory lifecycle filters")
    _validate_external_id(external_id)
    if max(len(site_ids), len(vendors), len(software)) > 25:
        raise ValueError("too many inventory filter values")
    software_fields = tuple((value, maximum) for pair in software
                            for value, maximum in zip(pair, (40, 80), strict=True))
    for value, maximum in (*((vendor, 40) for vendor in vendors), *software_fields):
        if not 1 <= len(value) <= maximum or value != value.strip() or not value.isprintable():
            raise ValueError("invalid inventory filter value")
    if not 1 <= limit <= 100 or not 0 <= offset <= 10_000:
        raise ValueError("invalid pagination")
    if sort not in {"hostname", "site", "software", "team"} or direction not in {"asc", "desc"}:
        raise ValueError("invalid inventory sort")
    for value, maximum in ((search, 253), (vendor, 40), (product, 80), (team, 120)):
        if len(value) > maximum or value != value.strip() or any(ord(char) < 32 for char in value):
            raise ValueError("invalid inventory filter")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        state_filter = () if include_retired else (
            Asset.retired_at.is_not(None) if retired else Asset.retired_at.is_(None),
        )
        team_conditions = (*team_scope_conditions(team_scope, scope.tenant_id),
                           (func.lower(Asset.vendor) == "microsoft") == servers)
        query = (
            select(
                Asset.id, Asset.tenant_id, Asset.site_id, Asset.hostname, Asset.vendor,
                Asset.product, Asset.version, Asset.platform, Asset.edition, Asset.model,
                Asset.last_verified_at, Asset.responsible_team, Asset.customer_name, Asset.retired_at,
                Asset.external_id, *team_projection(scope.tenant_id),
            ).where(Asset.tenant_id == scope.tenant_id, *state_filter, *team_conditions)
        )
        if site_id is not None:
            query = query.where(Asset.site_id == site_id)
        options_query = select(Asset.vendor, Asset.product).where(
            Asset.tenant_id == scope.tenant_id, *state_filter, *team_conditions,
        )
        if site_id is not None:
            options_query = options_query.where(Asset.site_id == site_id)
        options = [dict(row) for row in connection.execute(
            options_query.distinct().order_by(Asset.vendor, Asset.product).limit(501)
        ).mappings()]
        team_value = effective_team(scope.tenant_id)
        if search:
            query = query.where(Asset.hostname.icontains(search, autoescape=True)
                                | team_value.icontains(search, autoescape=True)
                                | Asset.external_id.icontains(search, autoescape=True))
        if external_id is not None:
            query = query.where(Asset.external_id == external_id)
        if team:
            query = query.where(team_value.icontains(team, autoescape=True))
        if site_ids:
            query = query.where(Asset.site_id.in_(site_ids))
        if vendors:
            query = query.where(Asset.vendor.in_(vendors))
        if software:
            query = query.where(tuple_(Asset.vendor, Asset.product).in_(software))
        if vendor:
            query = query.where(Asset.vendor == vendor)
        if product:
            query = query.where(Asset.product == product)
        total = connection.scalar(select(func.count()).select_from(query.subquery())) or 0
        order: list[ColumnElement[Any]]
        if sort == "site":
            query = query.join(Site, (Site.tenant_id == Asset.tenant_id) & (Site.id == Asset.site_id))
            order = [Site.name.expression, Asset.hostname.expression]
        elif sort == "software":
            order = [Asset.vendor.expression, Asset.product.expression, Asset.hostname.expression]
        elif sort == "team":
            order = [func.lower(team_value), Asset.hostname.expression]
        else:
            order = [Asset.hostname.expression]
        query = query.order_by(
            *(column.desc() if direction == "desc" else column.asc() for column in order),
            Asset.id,
        ).limit(limit).offset(offset)
        from beacon.device_models import add_model_labels

        assets = [dict(row) for row in connection.execute(query).mappings().all()]
        add_model_labels(connection, principal, assets)
        page: dict[str, object] = {
            "items": assets, "total": total, "options": options[:500],
            "options_truncated": len(options) > 500,
        }
        if not assets or retired or not include_assessment:
            return page
        from beacon.findings import (
            _assessment_fingerprint,
            _latest_revision_hash,
            _outside_current_product_scope,
        )
        from beacon.matching import NO_FORTIOS_STATUS_REASON
        from beacon.msrc import evidence_context
        from beacon.workflow_status import (
            COMPLETED_DECISIONS,
            current_workflow_state,
            latest_workflow_for_assets,
        )

        windows = evidence_context(connection, any(
            str(asset["vendor"]).lower() == "microsoft" for asset in assets
        ))
        by_id = {asset["id"]: asset for asset in assets}
        for asset in assets:
            asset["assessment"] = {"affected": 0, "unknown": 0, "pending_recheck": 0}
            asset["handling"] = {"open": 0, "complete": 0}
        assessment_rows = select(
            Finding.asset_id, Finding.match_state, Finding.reason,
            Finding.vendor_advisory_id, Finding.latest_revision_sha256,
            Finding.latest_asset_fingerprint,
            (Finding.latest_revision_sha256 != _latest_revision_hash()).label("source_stale"),
            _outside_current_product_scope().label("outside_scope"),
        ).join(Asset, (Asset.tenant_id == Finding.tenant_id) & (Asset.id == Finding.asset_id)).where(
            Finding.tenant_id == scope.tenant_id,
            Finding.asset_id.in_(by_id),
        ).subquery()
        counts = connection.execute(select(
            assessment_rows.c.asset_id, assessment_rows.c.match_state, assessment_rows.c.reason,
            assessment_rows.c.vendor_advisory_id, assessment_rows.c.latest_revision_sha256,
            assessment_rows.c.latest_asset_fingerprint, assessment_rows.c.source_stale,
            assessment_rows.c.outside_scope,
            func.count().label("count"),
        ).group_by(
            assessment_rows.c.asset_id, assessment_rows.c.match_state, assessment_rows.c.reason,
            assessment_rows.c.vendor_advisory_id, assessment_rows.c.latest_revision_sha256,
            assessment_rows.c.latest_asset_fingerprint, assessment_rows.c.source_stale,
            assessment_rows.c.outside_scope,
        )).mappings()
        for row in counts:
            if row["outside_scope"]:
                continue
            asset = by_id[row["asset_id"]]
            assessment = asset["assessment"]
            fingerprint = _assessment_fingerprint(
                asset, row["vendor_advisory_id"], row["latest_revision_sha256"],
                reason=row["reason"], windows=windows,
            )
            if (row["source_stale"] or row["latest_asset_fingerprint"] != fingerprint
                or str(asset["vendor"]).lower() == "microsoft"
                   and (windows.source_stale(row["vendor_advisory_id"])
                    or windows.observation_stale(asset["last_verified_at"]))):
                assessment["pending_recheck"] += row["count"]
            elif row["match_state"] == "AFFECTED":
                assessment["affected"] += row["count"]
            elif row["match_state"] == "NOT_AFFECTED":
                assessment["not_affected"] = assessment.get("not_affected", 0) + row["count"]
            elif row["reason"] == NO_FORTIOS_STATUS_REASON:
                assessment["no_product_status"] = assessment.get("no_product_status", 0) + row["count"]
            else:
                assessment["unknown"] += row["count"]
        totals = candidate_totals(connection, {cast(str, asset["vendor"]) for asset in assets})
        for asset in assets:
            assessment = cast(dict[str, int], asset["assessment"])
            total = candidates_for_asset(totals, cast(str, asset["vendor"]), cast(str, asset["product"]))
            unassessed = total - sum(assessment.values())
            if unassessed > 0:
                assessment["unassessed"] = unassessed
        affected_rows = list(connection.execute(select(
            Finding.asset_id, Finding.vendor, Finding.vendor_advisory_id,
            Finding.latest_revision_sha256, Finding.latest_asset_fingerprint, Finding.reason,
            (Finding.latest_revision_sha256 != _latest_revision_hash()).label("source_stale"),
        ).where(
            Finding.tenant_id == scope.tenant_id,
            Finding.asset_id.in_(by_id), Finding.match_state == "AFFECTED",
        )).mappings())
        workflow = latest_workflow_for_assets(
            connection, scope.tenant_id, {cast(UUID, row["asset_id"]) for row in affected_rows},
        )
        for row in affected_rows:
            asset = by_id[row["asset_id"]]
            fingerprint = _assessment_fingerprint(
                asset, row["vendor_advisory_id"], row["latest_revision_sha256"],
                reason=row["reason"], windows=windows,
            )
            if (row["source_stale"] or row["latest_asset_fingerprint"] != fingerprint
                or row["vendor"] == "microsoft" and (windows.source_stale(row["vendor_advisory_id"])
                    or windows.observation_stale(asset["last_verified_at"]))):
                continue
            key = (cast(UUID, row["asset_id"]), cast(str, row["vendor"]),
                   cast(str, row["vendor_advisory_id"]))
            state = current_workflow_state(
                workflow.get(key), cast(str, row["latest_revision_sha256"]),
                cast(str, row["latest_asset_fingerprint"]), False,
            )
            handling = cast(dict[str, int], asset["handling"])
            handling["complete" if state in COMPLETED_DECISIONS else "open"] += 1
        return page


def get_asset(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, asset_id: UUID
) -> dict[str, object] | None:
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        row = connection.execute(select(
            Asset.id, Asset.tenant_id, Asset.site_id, Asset.hostname, Asset.vendor,
            Asset.product, Asset.version, Asset.platform, Asset.edition, Asset.model,
            Asset.last_verified_at, Asset.external_id,
        ).where(Asset.tenant_id == scope.tenant_id, Asset.id == asset_id)).mappings().one_or_none()
        return dict(row) if row is not None else None


def update_asset_team(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, asset_id: UUID,
    expected_team: str | None, responsible_team: str | None,
) -> None:
    """Assign an operational label without changing permissions or software evidence."""
    from beacon.team_assignment_lock import lock_team_assignment
    for value in (expected_team, responsible_team):
        if value is not None and (
            not 1 <= len(value) <= 120 or value != value.strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            raise ValueError("invalid responsible team")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id, write=True)
        predicate = (Asset.tenant_id == scope.tenant_id, Asset.id == asset_id)
        if expected_team != responsible_team:
            lock_team_assignment(connection, responsible_team)
        current = connection.execute(
            select(Asset.responsible_team).where(*predicate, Asset.retired_at.is_(None)).with_for_update(),
        ).one_or_none()
        if current is None:
            raise LookupError("asset not found")
        if current.responsible_team != expected_team:
            raise AssetConflict("team assignment changed")
        if current.responsible_team == responsible_team:
            return
        connection.execute(update(Asset).where(*predicate).values(responsible_team=responsible_team))
        from beacon.audit import record_audit

        record_audit(connection, scope.tenant_id, principal.id, "ASSET_TEAM_CHANGED", asset_id)


def get_asset_detail(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, asset_id: UUID,
) -> dict[str, object] | None:
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        row = connection.execute(select(
            Asset.id, Asset.tenant_id, Asset.site_id, Asset.hostname, Asset.vendor,
            Asset.product, Asset.version, Asset.platform, Asset.edition, Asset.model,
            Asset.last_verified_at, Asset.responsible_team, Asset.customer_name, Asset.external_id,
            Asset.observed_model, *team_projection(scope.tenant_id),
        ).where(Asset.tenant_id == scope.tenant_id, Asset.id == asset_id)).mappings().one_or_none()
        if row is None:
            return None
        observations = connection.execute(select(
            AssetObservation.id, AssetObservation.actor_id, AssetObservation.source,
            AssetObservation.old_version, AssetObservation.new_version,
            AssetObservation.observed_at,
        ).where(
            AssetObservation.tenant_id == scope.tenant_id,
            AssetObservation.asset_id == asset_id,
        ).order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc())
            .limit(101)).mappings().all()
        from beacon.device_models import add_model_labels

        detail = dict(row)
        if detail["observed_model"] is None:
            del detail["observed_model"]
        add_model_labels(connection, principal, [detail])
        return {**detail, "observations": [dict(item) for item in observations[:100]],
                "observations_truncated": len(observations) > 100}
