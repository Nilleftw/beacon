"""Validated configuration boundary for a future Entra confidential client."""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID

from fortiwatch.local_auth import LocalAuthSettings


@dataclass(frozen=True)
class OidcSettings:
    tenant_id: UUID
    client_id: UUID
    public_origin: str
    client_secret: str
    session_key: str
    default_workspace_id: UUID | None = None
    emergency: LocalAuthSettings | None = None
    viewer_id: UUID | None = None

    @property
    def issuer(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"

    @property
    def metadata_url(self) -> str:
        return f"{self.issuer}/.well-known/openid-configuration"

    @property
    def redirect_uri(self) -> str:
        return f"{self.public_origin}/auth/callback"

    @classmethod
    def from_env(cls) -> OidcSettings:
        if os.environ.get("FORTIWATCH_ENV") != "production":
            raise RuntimeError("OIDC settings require explicit production mode")
        if os.environ.get("FORTIWATCH_DEV_AUTH") == "1":
            raise RuntimeError("development auth is forbidden in production")
        try:
            tenant_id = UUID(os.environ["FORTIWATCH_ENTRA_TENANT_ID"])
            client_id = UUID(os.environ["FORTIWATCH_ENTRA_CLIENT_ID"])
            origin = os.environ["FORTIWATCH_PUBLIC_ORIGIN"]
            client_secret = os.environ["FORTIWATCH_ENTRA_CLIENT_SECRET"]
            session_key = os.environ["FORTIWATCH_SESSION_KEY"]
            workspace = os.environ.get("FORTIWATCH_ENTRA_DEFAULT_WORKSPACE_ID")
            default_workspace_id = UUID(workspace) if workspace else None
            viewer = os.environ.get("FORTIWATCH_ENTRA_VIEWER_ID")
            viewer_id = UUID(viewer) if viewer is not None else None
            if not tenant_id.int or (default_workspace_id is not None and not default_workspace_id.int):
                raise ValueError("Invalid default workspace")
        except (KeyError, ValueError) as exc:
            raise RuntimeError("required OIDC configuration is missing or invalid") from exc
        parsed = urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.hostname in {"localhost", "127.0.0.1"}
            or parsed.username or parsed.password or parsed.path not in {"", "/"}
            or parsed.query or parsed.fragment or origin.endswith("/")):
            raise RuntimeError("public origin must be a bare external HTTPS origin")
        if not 32 <= len(client_secret) <= 4096 or not 32 <= len(session_key) <= 4096:
            raise RuntimeError("OIDC and session secrets must be configured securely")
        emergency = None
        if viewer_id is not None:
            emergency = LocalAuthSettings.from_env(emergency=True)
            if (default_workspace_id != emergency.customer_tenant_id
                or viewer_id in {UUID(int=0), emergency.principal_id, default_workspace_id}):
                raise RuntimeError("invalid emergency Operator or Entra Viewer configuration")
        return cls(tenant_id, client_id, origin, client_secret, session_key, default_workspace_id,
                   emergency, viewer_id)
