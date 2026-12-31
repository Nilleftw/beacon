"""Explicit HTTP resource/action policy for database-managed custom local roles.

Presets and legacy grants retain their existing policy. A custom-only role does
not implicitly inherit Viewer. API access is an independent account capability;
programmatic credentials are additionally bounded by the explicit bearer route policy.
"""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import Connection, select

from beacon.db import ManagedLocalAccount, ManagedLocalRole

READ_AREAS = ("overview", "advisories", "customers", "devices", "firmware", "models", "settings", "audit")
WRITE_AREAS = ("advisories", "customers", "devices", "models")
GRANTABLE_PERMISSIONS = (
    {f"{name}_read" for name in READ_AREAS}
    | {f"{name}_write" for name in WRITE_AREAS}
    | {"reports_export", "decommission_devices"}
)
LEGACY_PERMISSIONS = {"edit_devices", "decommission_devices", "legacy_viewer_read"}
ALL_PERMISSIONS = GRANTABLE_PERMISSIONS | LEGACY_PERMISSIONS


def normalized_permissions(values: set[str]) -> set[str]:
    """Writes include their corresponding read and genuine data dependencies."""
    result = set(values)
    for area in WRITE_AREAS:
        if f"{area}_write" in values:
            result.add(f"{area}_read")
    if {"firmware_read", "models_read", "models_write"} & result:
        # Installed counts and model uses are calculated from the device catalogue.
        result.add("devices_read")
    if "audit_read" in result:
        result.add("settings_read")
    if "reports_export" in result:
        result.add("advisories_read")
    if {"edit_devices", "decommission_devices"} & result:
        result.add("devices_read")
    return result


@dataclass(frozen=True)
class FeatureAccess:
    roles: frozenset[str]
    permissions: frozenset[str]

    @property
    def legacy_read(self) -> bool:
        return bool(
            self.roles & {"operator", "technician", "viewer"}
            or bool(self.permissions & {"legacy_viewer_read", "edit_devices"})
        )

    @property
    def unrestricted_write(self) -> bool:
        return bool(self.roles & {"operator", "technician"})


def account_features(connection: Connection, principal: UUID) -> FeatureAccess | None:
    roles = connection.scalar(
        select(ManagedLocalAccount.roles).where(
            ManagedLocalAccount.principal_id == principal,
            ManagedLocalAccount.blocked_at.is_(None),
            ManagedLocalAccount.temporary_until.is_(None),
            ManagedLocalAccount.removed_at.is_(None),
        )
    )
    if roles is None:
        return None
    permissions = {
        permission
        for values in connection.scalars(
            select(ManagedLocalRole.permissions).where(ManagedLocalRole.id.in_(roles))
        )
        for permission in values
    }
    return FeatureAccess(frozenset(roles), frozenset(normalized_permissions(permissions)))


# All alternatives must match exactly. Adding a new endpoint without updating
# this table automatically denies it for restricted custom-only roles.
READ_ALTERNATIVES: dict[str, tuple[str, ...]] = {}


def _read(paths: tuple[str, ...], *areas: str) -> None:
    for path in paths:
        READ_ALTERNATIVES[path] = areas


_read(
    ("/api/advisories", "/api/msp/advisory-status", "/api/findings/overview"),
    "overview_read",
    "advisories_read",
)
_read(
    (
        "/api/findings",
        "/api/findings/action-notices",
        "/api/findings/technician-items",
        "/api/findings/{asset_id}/{vendor}/{advisory_id}/assignment",
        "/api/findings/{asset_id}/{vendor}/{advisory_id}/workflow",
        "/api/advisories/{vendor}/{advisory_id}/revisions/{revision_sha256}",
        "/api/my-work",
        "/api/server-updates",
    ),
    "advisories_read",
)
# Context labels are necessary wherever customer or device information is displayed.
_read(
    ("/api/msp/workspaces", "/api/teams", "/api/sites", "/api/context"),
    "overview_read",
    "advisories_read",
    "customers_read",
    "devices_read",
)
_read(
    ("/api/context",), "overview_read", "advisories_read", "customers_read", "devices_read", "settings_read"
)
_read(("/api/msp/overview", "/api/customers/capabilities"), "customers_read")
_read(
    (
        "/api/assets",
        "/api/assets/{asset_id}",
        "/api/assets/assignment-options",
        "/api/assets/import/capabilities",
    ),
    "devices_read",
)
_read(
    ("/api/device-models", "/api/fortinet-lifecycle"),
    "devices_read",
    "models_read",
    "firmware_read",
    "advisories_read",
)
_read(
    ("/api/fortios-releases", "/api/product-releases"),
    "devices_read",
    "firmware_read",
    "advisories_read",
    "settings_read",
)
_read(("/api/model-catalogue", "/api/model-catalogue/{model_id}/devices"), "models_read")
_read(
    (
        "/api/internal-advisory-report",
        "/api/customers/{customer_id}/advisory-response",
        "/api/findings/export.csv",
        "/api/report-mail/recipients",
        "/api/report-mail/{key}",
    ),
    "reports_export",
)
_read(("/api/audit",), "audit_read")
_read(
    (
        "/api/evaluation-jobs",
        "/api/notifications",
        "/api/sources/fortinet/review",
        "/api/sources/sync-history",
        "/api/kev/sync",
        "/api/fortios-releases/sync",
        "/api/product-releases/{product}/sync",
        "/api/settings/smtp",
        "/api/cisco-checker",
        "/api/sources/msrc",
    ),
    "settings_read",
)

# A successful write authorization is still bounded to this request. The
# underlying tenant authorization and transaction-level role recheck remain.
WRITE_REQUIREMENTS: dict[tuple[str, str], tuple[str, ...]] = {
    ("POST", "/api/report-mail/preview"): ("reports_export",),
    ("POST", "/api/report-mail/{key}/send"): ("reports_export",),
    ("POST", "/api/report-mail/batch-send"): ("reports_export",),
    ("POST", "/api/findings/workflow/batch"): ("advisories_write",),
    ("POST", "/api/findings/assignment/batch"): ("advisories_write",),
    ("PUT", "/api/findings/{asset_id}/{vendor}/{advisory_id}/assignment"): ("advisories_write",),
    ("POST", "/api/findings/{asset_id}/{vendor}/{advisory_id}/workflow"): ("advisories_write",),
    ("POST", "/api/assets"): ("devices_write",),
    ("PATCH", "/api/assets/{asset_id}/team"): ("devices_write",),
    ("PATCH", "/api/assets/{asset_id}/version"): ("devices_write",),
    ("PATCH", "/api/assets/{asset_id}/identity"): ("devices_write",),
    ("POST", "/api/assets/import/preview"): ("devices_write",),
    ("POST", "/api/assets/import/commit"): ("devices_write",),
    ("POST", "/api/assets/import/reconcile/preview"): ("devices_write",),
    ("POST", "/api/assets/import/reconcile/commit"): ("devices_write",),
    ("POST", "/api/assets/import/directory/preview"): ("devices_write", "customers_write"),
    ("POST", "/api/assets/import/directory/commit"): ("devices_write", "customers_write"),
    ("PATCH", "/api/assets/{asset_id}/retirement"): ("decommission_devices",),
    ("POST", "/api/customers"): ("customers_write",),
    ("POST", "/api/customers/team/batch"): ("customers_write",),
    ("PATCH", "/api/customers/{customer_id}"): ("customers_write",),
    ("PATCH", "/api/customers/{customer_id}/lifecycle"): ("customers_write",),
    ("POST", "/api/sites"): ("customers_write",),
    ("PATCH", "/api/sites/{site_id}"): ("customers_write",),
    ("POST", "/api/device-models"): ("models_write",),
    ("PATCH", "/api/device-models/{model_id}"): ("models_write", "devices_write"),
}


def allowed_read(access: FeatureAccess, path: str, query: dict[str, str]) -> bool:
    if access.legacy_read or path == "/api/about":
        return True
    if (
        path == "/api/msp/overview"
        and query.get("directory") == "true"
        and query.get("include_finding_impact") == "false"
    ):
        # Advisory rows and Inventory need the customer/site labels, but not the
        # finding-impact view exposed by the unfiltered directory endpoint.
        if access.permissions & {"advisories_read", "devices_read"}:
            return True
    if path == "/api/assets" and query.get("site_id") and "customers_read" in access.permissions:
        return True
    if path == "/api/assets/{asset_id}" and "customers_read" in access.permissions:
        return True
    return bool(access.permissions.intersection(READ_ALTERNATIVES.get(path, ())))


def required_write(
    access: FeatureAccess, method: str, path: str, legacy: str | None
) -> tuple[str, ...] | None:
    if access.unrestricted_write:
        return ()
    if legacy is not None and legacy in access.permissions:
        return (legacy,)
    requirements = WRITE_REQUIREMENTS.get((method, path))
    if requirements is not None and set(requirements) <= access.permissions:
        return requirements
    return None
