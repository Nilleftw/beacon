"""System Operator-managed teams; names do not participate in authorization."""

from sqlalchemy import Connection, Engine, delete, func, select, update
from sqlalchemy.dialects.postgresql import insert

from fortiwatch.advisory_status import workspace_contains_team
from fortiwatch.audit import record_audit
from fortiwatch.db import Asset, TeamRegistration, Tenant, UserTeamMembership
from fortiwatch.directory_admin import DirectoryConflict, directory_role, validate_name
from fortiwatch.inventory import TrustedPrincipal, set_directory_scope
from fortiwatch.team_assignment_lock import lock_team_assignment


def list_registered_teams(engine: Engine, principal: TrustedPrincipal) -> dict[str, object]:
    with engine.execution_options(isolation_level="REPEATABLE READ").begin() as conn:
        if directory_role(conn, principal) != "admin":
            raise PermissionError("standalone team registry requires an Operator")
        registered = conn.execute(select(TeamRegistration.name, func.lower(TeamRegistration.name))
                                  .order_by(TeamRegistration.name)).all()
        counts = {key: {"customers": 0, "devices": 0, "retained_customers": 0, "retained_devices": 0}
                  for _, key in registered}
        if counts:
            # Like deletion, include decommissioned records without broadening Asset RLS.
            # Group once per customer for all teams rather than scanning per registered name.
            set_directory_scope(conn, principal)
            tenants = conn.execute(select(
                Tenant.id, func.lower(Tenant.responsible_team), Tenant.retired_at, Tenant.deleted_at,
            )).all()
            explicit = func.lower(Asset.responsible_team)
            for tenant_id, customer_team, retired_at, deleted_at in tenants:
                active = retired_at is None and deleted_at is None
                if customer_team in counts:
                    counts[customer_team]["customers" if active else "retained_customers"] += 1
                conn.execute(select(func.set_config("fortiwatch.tenant_id", str(tenant_id), True)))
                assets = conn.execute(select(
                    explicit,
                    func.count().filter(Asset.retired_at.is_(None)),
                    func.count().filter(Asset.retired_at.is_not(None)),
                ).where(Asset.tenant_id == tenant_id).group_by(explicit))
                for team, active_devices, retired_devices in assets:
                    effective = team if team is not None else customer_team
                    if active and effective in counts:
                        counts[effective]["devices"] += active_devices
                    # Only explicit retained device assignments independently block
                    # deletion; inherited retired devices already follow their customer.
                    if team in counts:
                        retained = retired_devices if active else active_devices + retired_devices
                        counts[team]["retained_devices"] += retained
        return {
            "items": [name for name, _ in registered],
            "counts": {name: counts[key] for name, key in registered},
        }


def create_registered_team(engine: Engine, principal: TrustedPrincipal, name: str) -> str:
    with engine.begin() as conn:
        if directory_role(conn, principal, lock=True) != "admin":
            raise PermissionError("standalone team creation requires an Operator")
        validate_name(name)
        lock_team_assignment(conn, name)
        if workspace_contains_team(conn, engine, principal, name):
            raise DirectoryConflict("TEAM_ALREADY_EXISTS")
        created = conn.scalar(
            insert(TeamRegistration)
            .values(name=name, created_by=principal.id)
            .on_conflict_do_nothing(index_elements=[func.lower(TeamRegistration.name)])
            .returning(TeamRegistration.name)
        )
        if created is None:
            raise DirectoryConflict("TEAM_ALREADY_EXISTS")
        return created


def _team_has_assignments(conn: Connection, principal: TrustedPrincipal, name: str) -> bool:
    if conn.scalar(select(select(UserTeamMembership.principal_id).where(
        func.lower(UserTeamMembership.team_name) == func.lower(name),
    ).exists())):
        return True
    # Operators can enumerate the customer directory, but assets still require
    # a single-tenant RLS scope. Include decommissioned records so a restore
    # never silently loses the registered team.
    set_directory_scope(conn, principal)
    if conn.scalar(select(select(Tenant.id).where(
        func.lower(Tenant.responsible_team) == func.lower(name),
    ).exists())):
        return True
    for tenant_id in conn.scalars(select(Tenant.id)):
        conn.execute(select(func.set_config("fortiwatch.tenant_id", str(tenant_id), True)))
        if conn.scalar(select(select(Asset.id).where(
            Asset.tenant_id == tenant_id, func.lower(Asset.responsible_team) == func.lower(name),
        ).exists())):
            return True
    return False


def delete_registered_team(engine: Engine, principal: TrustedPrincipal, name: str, confirmation: str) -> None:
    with engine.begin() as conn:
        if directory_role(conn, principal, lock=True) != "admin":
            raise PermissionError("standalone team deletion requires an Operator")
        validate_name(name)
        if confirmation != name:
            raise ValueError("TEAM_CONFIRMATION_MISMATCH")
        lock_team_assignment(conn, name)
        row = conn.scalar(select(TeamRegistration.name).where(TeamRegistration.name == name))
        if row is None:
            raise LookupError("team is not registered")
        if _team_has_assignments(conn, principal, name):
            raise DirectoryConflict("TEAM_IN_USE")
        conn.execute(delete(TeamRegistration).where(TeamRegistration.name == name))


def rename_registered_team(engine: Engine, principal: TrustedPrincipal, name: str, new_name: str) -> str:
    """Rename a registered responsibility label and all of its retained assignments atomically."""
    with engine.begin() as conn:
        if directory_role(conn, principal, lock=True) != "admin":
            raise PermissionError("standalone team rename requires an Operator")
        validate_name(name)
        validate_name(new_name)
        old_key, new_key = conn.execute(select(func.lower(name), func.lower(new_name))).one()
        # The same locks serialize registration, deletion, and assignment to either name.
        for key in sorted({old_key, new_key}):
            lock_team_assignment(conn, key)
        registration = conn.execute(select(
            TeamRegistration.created_by, TeamRegistration.created_at,
        ).where(TeamRegistration.name == name)).one_or_none()
        if registration is None:
            raise LookupError("team is not registered")
        if name == new_name:
            return name
        if old_key != new_key and (conn.scalar(select(select(TeamRegistration.name).where(
            func.lower(TeamRegistration.name) == new_key,
        ).exists())) or _team_has_assignments(conn, principal, new_name)):
            raise DirectoryConflict("TEAM_ALREADY_EXISTS")

        set_directory_scope(conn, principal)
        # Retired customers/devices retain assignments for restoration. Null device
        # overrides remain null, so inherited ownership still follows the customer.
        for tenant_id in conn.scalars(select(Tenant.id).order_by(Tenant.id)).all():
            conn.execute(select(func.set_config("fortiwatch.tenant_id", str(tenant_id), True)))
            changed_customer = conn.scalar(update(Tenant).where(
                Tenant.id == tenant_id, func.lower(Tenant.responsible_team) == old_key,
            ).values(responsible_team=new_name).returning(Tenant.id))
            if changed_customer is not None:
                record_audit(conn, tenant_id, principal.id, "CUSTOMER_RENAMED", tenant_id)
            changed_assets = conn.scalars(update(Asset).where(
                Asset.tenant_id == tenant_id, func.lower(Asset.responsible_team) == old_key,
            ).values(responsible_team=new_name).returning(Asset.id)).all()
            for asset_id in changed_assets:
                record_audit(conn, tenant_id, principal.id, "ASSET_TEAM_CHANGED", asset_id)

        # The foreign key cascades the rename to user memberships in the same transaction.
        conn.execute(update(TeamRegistration).where(TeamRegistration.name == name).values(name=new_name))
        return new_name
