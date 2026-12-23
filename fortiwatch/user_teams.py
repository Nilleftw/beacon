"""User responsibility metadata. Never used to authorize access."""
from uuid import UUID

from sqlalchemy import Connection, delete, select, update
from sqlalchemy.dialects.postgresql import insert

from fortiwatch.audit import record_audit
from fortiwatch.db import EntraAssignmentProfile, ManagedLocalAccount, TeamRegistration, UserTeamMembership
from fortiwatch.entra_assignment_profiles import profile_scope
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.local_auth import LocalAuthSettings
from fortiwatch.team_assignment_lock import lock_team_assignment

LOCAL = UUID(int=0)


def list_user_teams(conn: Connection, auth: LocalAuthSettings, directory: UUID | None) -> dict[str, object]:
    memberships = {(row.directory_id, row.principal_id): row.team_name for row in
                   conn.execute(select(UserTeamMembership.directory_id, UserTeamMembership.principal_id,
                                       UserTeamMembership.team_name))}
    users = [{"id": principal, "provider": "local", "name": name,
              "team": memberships.get((LOCAL, principal))}
             for principal, name in auth.configured_identities()]
    users.extend({"id": row.principal_id, "provider": "local", "name": row.username,
                  "team": memberships.get((LOCAL, row.principal_id))}
                 for row in conn.execute(select(ManagedLocalAccount.principal_id,
                                                ManagedLocalAccount.username)
                                         .where(ManagedLocalAccount.removed_at.is_(None))))
    if directory is not None and directory != LOCAL:
        profile_scope(conn, directory)
        users.extend({"id": row.principal_id, "provider": "entra",
                      "name": row.display_name or row.account_handle or str(row.principal_id),
                      "display_name": row.display_name,
                      "handle": row.account_handle, "team": memberships.get((directory, row.principal_id)),
                      "last_verified_role": row.last_verified_role, "comment": row.comment}
                     for row in conn.execute(select(EntraAssignmentProfile.principal_id,
                                                     EntraAssignmentProfile.display_name,
                                                     EntraAssignmentProfile.account_handle,
                                                     EntraAssignmentProfile.last_verified_role,
                                                     EntraAssignmentProfile.comment)
                                             .where(EntraAssignmentProfile.entra_tenant_id == directory)))
    users.sort(key=lambda user: (str(user["provider"]), str(user["name"]).casefold()))
    return {"items": users, "teams": list(conn.scalars(select(TeamRegistration.name)
                                                        .order_by(TeamRegistration.name)))}


def set_user_team(conn: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal,
                  directory: UUID | None, provider: str, principal: UUID,
                  expected_team: str | None, team: str | None) -> None:
    # Called only by the protected Operator endpoint under the account change lock.
    if provider == "local":
        identity_directory = LOCAL
        if auth.username_for(principal) is None and conn.scalar(
            select(ManagedLocalAccount.principal_id).where(
                ManagedLocalAccount.principal_id == principal, ManagedLocalAccount.removed_at.is_(None),
            ).with_for_update()
        ) is None:
            raise LookupError("ACCOUNT_ACTION_NOT_FOUND")
    elif provider == "entra" and directory is not None and directory != LOCAL:
        identity_directory = directory
        profile_scope(conn, directory)
        if conn.scalar(select(EntraAssignmentProfile.principal_id).where(
            EntraAssignmentProfile.entra_tenant_id == directory,
            EntraAssignmentProfile.principal_id == principal,
        )) is None:
            raise LookupError("ACCOUNT_ACTION_NOT_FOUND")
    else:
        raise LookupError("ACCOUNT_ACTION_NOT_FOUND")

    identity = (UserTeamMembership.directory_id == identity_directory,
                UserTeamMembership.principal_id == principal)
    current = conn.scalar(select(UserTeamMembership.team_name).where(*identity))
    for name in sorted({value for value in (current, team) if value is not None}, key=str.casefold):
        lock_team_assignment(conn, name)
    current = conn.scalar(select(UserTeamMembership.team_name).where(*identity))
    if current != expected_team:
        raise RuntimeError("ACCOUNT_TEAM_CHANGED")
    if team == current:
        return
    if team is None:
        conn.execute(delete(UserTeamMembership).where(*identity))
    else:
        if conn.scalar(select(TeamRegistration.name).where(TeamRegistration.name == team)) is None:
            raise ValueError("TEAM_NOT_REGISTERED")
        conn.execute(insert(UserTeamMembership).values(
            directory_id=identity_directory, principal_id=principal, team_name=team,
        ).on_conflict_do_update(
            index_elements=[UserTeamMembership.directory_id, UserTeamMembership.principal_id],
            set_={"team_name": team},
        ))
    authorize(conn, actor, auth.customer_tenant_id)
    record_audit(conn, auth.customer_tenant_id, actor.id, "ACCOUNT_TEAM_CHANGED", principal)


def set_entra_account_comment(conn: Connection, auth: LocalAuthSettings, actor: TrustedPrincipal,
                              directory: UUID | None, principal: UUID,
                              expected_comment: str | None, comment: str | None) -> None:
    """Edit only the local note; identity and permissions stay Microsoft-managed."""
    if directory is None or directory == LOCAL:
        raise LookupError("ACCOUNT_ACTION_NOT_FOUND")
    profile_scope(conn, directory)
    profile = (EntraAssignmentProfile.entra_tenant_id == directory,
               EntraAssignmentProfile.principal_id == principal)
    row = conn.execute(select(EntraAssignmentProfile.comment).where(*profile)
                       .with_for_update()).one_or_none()
    if row is None:
        raise LookupError("ACCOUNT_ACTION_NOT_FOUND")
    if row.comment != expected_comment:
        raise RuntimeError("ACCOUNT_PROFILE_CHANGED")
    note = (comment or "").strip() or None
    if note is not None and (len(note) > 80 or not note.isprintable()):
        raise ValueError("ACCOUNT_COMMENT_INVALID")
    if note != row.comment:
        conn.execute(update(EntraAssignmentProfile).where(*profile).values(comment=note))
        authorize(conn, actor, auth.customer_tenant_id)
        record_audit(conn, auth.customer_tenant_id, actor.id, "ACCOUNT_EDITED", principal)
