"""Minimal display identity retained from a successful Entra sign-in."""

from uuid import UUID

from sqlalchemy import Connection, func, select
from sqlalchemy.dialects.postgresql import insert

from fortiwatch.auth_claims import EntraIdentity
from fortiwatch.db import EntraAssignmentProfile


def profile_scope(connection: Connection, tenant: UUID) -> None:
    connection.execute(select(func.set_config("fortiwatch.entra_profile_tenant_id", str(tenant), True)))


def record_verified_profile(connection: Connection, identity: EntraIdentity, *,
                            effective_role: str | None = None) -> None:
    # Called only after login passed verified identity and workspace checks.
    # Display metadata only: the optional role is supplied by the successfully authorized
    # sign-in, never read from this profile for granting access.
    profile_scope(connection, identity.tenant_id)
    statement = insert(EntraAssignmentProfile).values(
        entra_tenant_id=identity.tenant_id, principal_id=identity.principal_id,
        display_name=identity.full_name, account_handle=identity.username,
        last_verified_role=effective_role,
    )
    connection.execute(statement.on_conflict_do_update(
        index_elements=[EntraAssignmentProfile.entra_tenant_id, EntraAssignmentProfile.principal_id],
        set_={"display_name": statement.excluded.display_name,
              "account_handle": statement.excluded.account_handle,
              "last_verified_role": statement.excluded.last_verified_role},
    ))


def verified_profile_labels(connection: Connection, tenant: UUID, principals: set[UUID]) -> dict[UUID, str]:
    """Resolve only previously verified identities in the pinned Entra directory."""
    if not principals:
        return {}
    profile_scope(connection, tenant)
    rows = connection.execute(select(
        EntraAssignmentProfile.principal_id, EntraAssignmentProfile.display_name,
        EntraAssignmentProfile.account_handle,
    ).where(EntraAssignmentProfile.entra_tenant_id == tenant,
            EntraAssignmentProfile.principal_id.in_(principals)))
    labels = {}
    for principal, display_name, handle in rows:
        if label := display_name or handle:
            labels[principal] = label
    return labels
