"""Grant-checked, tenant-scoped directory mutations."""
import re
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, func, insert, select, text, update

from fortiwatch.audit import record_audit
from fortiwatch.db import ManagedLocalAccount, Site, Tenant
from fortiwatch.inventory import TrustedPrincipal, authorize, global_role
from fortiwatch.team_assignment_lock import lock_team_assignment


class DirectoryConflict(ValueError):
    """Directory state no longer permits the requested operation."""


def validate_name(name: str) -> None:
    if not 1 <= len(name) <= 120 or name.strip() != name or not name.isprintable():
        raise ValueError("INVALID_NAME")


def customer_code_value(value: str | None) -> str | None:
    if value in ("", None):
        return None
    if value is None or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", value):
        raise ValueError("INVALID_CUSTOMER_CODE")
    return value.upper()


def cmdb_id_value(value: str | None) -> str | None:
    if value in ("", None):
        return None
    if value is None or value.strip() != value or not value.isprintable() or value[0] in "=+-@":
        raise ValueError("INVALID_CMDB_ID")
    if len(value) > 120:
        raise ValueError("INVALID_CMDB_ID")
    return value


def rename_customer(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID, expected_name: str, name: str,
    *, customer_code: str | None = None, cmdb_id: str | None = None, change_identity: bool = False,
    responsible_team: str | None = None, change_team: bool = False,
) -> None:
    validate_name(name)
    refs = {"customer_code": customer_code_value(customer_code), "cmdb_id": cmdb_id_value(cmdb_id)}
    if responsible_team is not None:
        validate_name(responsible_team)
    with engine.begin() as conn:
        authorize(conn, principal, tenant_id, write=True)
        if change_team:
            lock_team_assignment(conn, responsible_team)
        where = Tenant.id == tenant_id
        existing = conn.execute(select(
            Tenant.name, Tenant.customer_code, Tenant.cmdb_id, Tenant.responsible_team, Tenant.retired_at,
        )
                                .where(where).with_for_update()).one_or_none()
        if existing is None:
            raise LookupError("customer not found")
        if existing.name != expected_name or existing.retired_at is not None:
            raise DirectoryConflict("DIRECTORY_CHANGED")
        if (existing.name != name or (change_identity and (existing.customer_code, existing.cmdb_id) !=
                                      (refs["customer_code"], refs["cmdb_id"]))
            or (change_team and existing.responsible_team != responsible_team)):
            changes = {"name": name, **(refs if change_identity else {})}
            if change_team:
                changes["responsible_team"] = responsible_team
            conn.execute(update(Tenant).where(where).values(**changes))
            record_audit(conn, tenant_id, principal.id, "CUSTOMER_RENAMED", tenant_id)


def change_customer_teams(
    engine: Engine, principal: TrustedPrincipal,
    customers: list[tuple[UUID, str | None]], team: str | None,
) -> None:
    if team is not None:
        validate_name(team)
    if not 1 <= len(customers) <= 25 or len(set(customer[0] for customer in customers)) != len(customers):
        raise ValueError("INVALID_CUSTOMER_SELECTION")
    with engine.begin() as conn:
        role = directory_role(conn, principal, lock=True)
        lock_team_assignment(conn, team)
        for tenant_id, expected in sorted(customers, key=lambda customer: customer[0]):
            scope = authorize(conn, principal, tenant_id, write=True)
            if scope.role != "admin" and role != "analyst":
                raise PermissionError("customer team assignment requires an admin or global technician grant")
            where = Tenant.id == tenant_id
            row = conn.execute(select(Tenant.retired_at, Tenant.responsible_team)
                               .where(where).with_for_update()).one_or_none()
            if row is None:
                raise LookupError("customer not found")
            if row.retired_at is not None or row.responsible_team != expected:
                raise DirectoryConflict("DIRECTORY_CHANGED")
            if row.responsible_team != team:
                conn.execute(update(Tenant).where(where).values(responsible_team=team))
                record_audit(conn, tenant_id, principal.id, "CUSTOMER_RENAMED", tenant_id)


def directory_role(connection: Connection, principal: TrustedPrincipal, *, lock: bool = False) -> str | None:
    if lock:
        # Keep a managed account's role stable until the directory mutation commits.
        connection.scalar(select(ManagedLocalAccount.principal_id).where(
            ManagedLocalAccount.principal_id == principal.id,
        ).with_for_update(read=True))
    role = connection.scalar(select(global_role(principal.id, principal.entra_session_hash)))
    if role == "viewer" and "customers_write" in principal.required_feature_permissions:
        from fortiwatch.feature_permissions import account_features
        access = account_features(connection, principal.id)
        if access is not None and set(principal.required_feature_permissions) <= access.permissions:
            return "analyst"
    return role


def _can_create_customer(connection: Connection, principal: TrustedPrincipal, *, lock: bool = False) -> bool:
    # Customer-scoped grants and custom device permissions cannot provision customers.
    role = directory_role(connection, principal, lock=lock)
    return role in {"admin", "analyst"} and bool(connection.scalar(text(
        "SELECT has_column_privilege(current_user, 'public.tenants', 'id', 'INSERT') "
        "AND has_column_privilege(current_user, 'public.tenants', 'name', 'INSERT')"
    )))


def can_create_customer(engine: Engine, principal: TrustedPrincipal) -> bool:
    with engine.begin() as connection:
        return _can_create_customer(connection, principal)


def insert_customer(
    conn: Connection, principal: TrustedPrincipal, name: str, customer_code: str | None = None,
    cmdb_id: str | None = None, *, pilot_import: bool = False,
) -> UUID:
    validate_name(name)
    if not pilot_import and not _can_create_customer(conn, principal, lock=True):
        raise PermissionError("customer provisioning requires a global Operator or Technician grant")
    customer_id = uuid4()
    conn.execute(select(func.set_config("fortiwatch.tenant_id", str(customer_id), True)))
    values: dict[str, object] = {"id": customer_id, "name": name}
    if customer_code is not None or cmdb_id is not None:
        values.update(customer_code=customer_code_value(customer_code), cmdb_id=cmdb_id_value(cmdb_id))
    if pilot_import:
        values["pilot_imported_by"] = principal.id
    conn.execute(insert(Tenant).values(**values))
    record_audit(conn, customer_id, principal.id, "CUSTOMER_CREATED", customer_id)
    return customer_id


def create_customer(
    engine: Engine, principal: TrustedPrincipal, name: str, customer_code: str | None = None,
    cmdb_id: str | None = None,
) -> UUID:
    with engine.begin() as conn:
        return insert_customer(conn, principal, name, customer_code, cmdb_id)


def change_customer_lifecycle(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    action: Literal["retire", "restore", "delete"], expected_name: str,
    expected_retired_at: datetime | None,
) -> None:
    with engine.begin() as conn:
        scope = authorize(conn, principal, tenant_id, write=True)
        if action == "delete" and scope.role != "admin":
            raise PermissionError("permanent removal requires an admin grant")
        where = Tenant.id == tenant_id
        existing = conn.execute(select(Tenant.name, Tenant.retired_at, Tenant.deleted_at)
                                .where(where).with_for_update()).one_or_none()
        if existing is None or existing.deleted_at is not None:
            raise LookupError("customer not found")
        if existing.name != expected_name or existing.retired_at != expected_retired_at:
            raise DirectoryConflict("DIRECTORY_CHANGED")
        if action in ("delete", "restore") and existing.retired_at is None:
            raise DirectoryConflict("OBJECT_ACTIVE")
        if action == "retire" and existing.retired_at is not None:
            raise DirectoryConflict("OBJECT_RETIRED")
        sites = select(Site.id).where(Site.tenant_id == tenant_id)
        if action == "retire" and conn.scalar(select(sites.where(Site.retired_at.is_(None)).exists())):
            raise DirectoryConflict("ACTIVE_DEPENDENCIES")
        if action == "delete" and conn.scalar(select(sites.exists())):
            raise DirectoryConflict("HISTORY_OR_DEPENDENCIES")
        if action == "delete":
            # Remove identifying directory data but preserve the UUID for existing immutable audit.
            change = update(Tenant).values(
                deleted_at=datetime.now(UTC), name="Deleted customer", customer_code=None,
                cmdb_id=None, responsible_team=None,
            )
        else:
            change = update(Tenant).values(retired_at=datetime.now(UTC) if action == "retire" else None)
        conn.execute(change.where(where))
        audit = {"retire": "CUSTOMER_RETIRED", "restore": "CUSTOMER_RESTORED", "delete": "CUSTOMER_REMOVED"}
        record_audit(conn, tenant_id, principal.id, audit[action], tenant_id)
