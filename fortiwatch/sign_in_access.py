"""Recheck both identities against the grants provisioned by Compose."""

from uuid import UUID

from sqlalchemy import Connection, Engine, select

from fortiwatch.auth_config import OidcSettings
from fortiwatch.db import ManagedLocalAccount, MspGrant, PrincipalGrant
from fortiwatch.inventory import TrustedPrincipal, authorize
from fortiwatch.local_auth import LocalAuthSettings
from fortiwatch.sessions import session_scope


def require_bootstrap(connection: Connection, local: LocalAuthSettings, principal: UUID,
                      workspace: UUID) -> None:
    if principal != local.principal_id or workspace != local.customer_tenant_id:
        raise PermissionError
    require_grants(connection, principal, workspace, "admin")


def require_grants(connection: Connection, principal: UUID, workspace: UUID, role: str) -> None:
    authorize(connection, TrustedPrincipal(principal), workspace)
    grant = connection.scalar(select(PrincipalGrant.role).where(
        PrincipalGrant.principal_id == principal, PrincipalGrant.tenant_id == workspace,
    ))
    global_grant = connection.scalar(select(MspGrant.role).where(MspGrant.principal_id == principal))
    managed = connection.scalar(select(ManagedLocalAccount.principal_id).where(
        ManagedLocalAccount.principal_id == principal,
    ))
    if grant != role or global_grant != ("admin" if role == "admin" else None) or managed:
        raise PermissionError


def require_identity(connection: Connection, oidc: OidcSettings, tenant: UUID,
                     principal: UUID, workspace: UUID) -> None:
    if tenant.int == 0 and oidc.emergency:
        require_bootstrap(connection, oidc.emergency, principal, workspace)
    elif tenant != oidc.tenant_id or not tenant.int:
        raise PermissionError
    elif oidc.viewer_id is not None:
        if principal != oidc.viewer_id or workspace != oidc.default_workspace_id:
            raise PermissionError
        require_grants(connection, principal, workspace, "viewer")


def active_identity(engine: Engine, oidc: OidcSettings, cookie: str) -> bool:
    scope = session_scope(engine, oidc.session_key, cookie)
    if scope is None:
        return False
    try:
        with engine.begin() as connection:
            require_identity(connection, oidc, scope[0].tenant_id, scope[0].principal_id, scope[1])
    except PermissionError:
        return False
    return True
