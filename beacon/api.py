"""Tenant-scoped API with separate development and session-based production identities."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, time
from pathlib import Path
from threading import Event, Thread
from time import time as clock_time
from typing import Annotated, Literal, cast
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import Connection, create_engine, func, or_, select, text
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from starlette.middleware.base import RequestResponseEndpoint

from beacon import cvelist, direct_vendor_evidence, release_notices
from beacon.action_notices import action_notices
from beacon.advisory_display import affected_ranges_by_vulnerability, catalog_kev_matches
from beacon.advisory_metadata import (
    advisory_cvss_base_score,
    advisory_severity,
    affected_product_names,
    common_cvss_rating,
)
from beacon.advisory_revisions import advisory_revision_order
from beacon.advisory_status import (
    MODEL_SELECTION_LIMIT,
    CatalogIndices,
    CveIndex,
    ModelIdentity,
    advisory_status,
    workspace_teams,
)
from beacon.audit import list_audit, record_audit
from beacon.auth_config import OidcSettings
from beacon.bootstrap_credential import bootstrap_password_hash
from beacon.build_info import running_revision, running_version
from beacon.cisco_matching import cisco_catalog_ratings, cisco_finding_metadata
from beacon.cmdb_import import CSVStateConflict, commit_cmdb_csv, preview_cmdb_csv
from beacon.csaf import FORTINET_PARSER_REVISION, normalize_csaf
from beacon.csv_import import (
    MAX_CSV_BYTES,
    CSVImportError,
    CSVPreviewChanged,
    commit_asset_csv,
    preview_asset_csv,
)
from beacon.cvrf import CVRF_URL_PREFIX, normalize_cvrf
from beacon.db import Advisory, AdvisoryDescription, AdvisoryRevision, IngestionRun, ManagedLocalRole, Tenant
from beacon.descriptions import complete_vendor_ratings, descriptions_for_revisions, ratings_for_revisions
from beacon.device_model_admin import (
    catalog_for_operator,
    catalogue_device_page,
    model_count_for_operator,
    remove_catalog_model,
)
from beacon.device_models import list_models, model_scope, save_model
from beacon.directory_admin import (
    DirectoryConflict,
    can_create_customer,
    change_customer_lifecycle,
    change_customer_teams,
    create_customer,
    rename_customer,
)
from beacon.directory_csv import commit_directory_csv, preview_directory_csv, require_directory_import
from beacon.entra_assignment_profiles import verified_profile_labels
from beacon.entra_settings import EntraSettingsError, EntraStore
from beacon.entra_setup_http import require_managed_entra
from beacon.epss_db import advisory_epss
from beacon.export import ExportTooLarge, export_findings
from beacon.finding_assignments import (
    MAX_ASSIGNMENT_BATCH_SIZE,
    AssignmentConflict,
    AssignmentTarget,
    assignment_details,
    change_assignment,
    change_assignment_batch,
    my_work,
)
from beacon.findings import finding_overview, list_findings
from beacon.inventory import (
    AssetBatchTarget,
    AssetConflict,
    AssetInput,
    TrustedPrincipal,
    authorize,
    change_asset_batch,
    change_asset_retirement,
    change_site,
    create_asset,
    create_site,
    edit_asset_identity,
    get_asset_detail,
    list_asset_assignment_options,
    list_asset_page,
    list_sites,
    list_team_scopes,
    remove_retired_inventory,
    update_asset_team,
    update_asset_version,
)
from beacon.kev_db import advisory_kev
from beacon.local_auth import LocalAuthSettings
from beacon.managed_accounts import account_name
from beacon.msp_overview import msp_overview, msp_workspaces
from beacon.notifications import list_notifications
from beacon.product_scope import current_scope_review, has_product_scope
from beacon.production_guard import verify_production_database
from beacon.remediation import vendor_remediations
from beacon.sessions import COOKIE_NAME, _digest, session_scope, verify_csrf
from beacon.sign_in_access import require_identity
from beacon.source_catalog_status import native_catalogs
from beacon.source_descriptions import advisory_facts, csaf_note_summary, reference_descriptions
from beacon.source_health import (
    SYNC_HISTORY_SOURCES,
    fortinet_history_coverage,
    last_complete_cisco_sync,
    last_complete_fortinet_sync,
    latest_source_run,
    source_run_history,
)
from beacon.source_settings import history_audit_id, history_cutoff_year, history_years
from beacon.team_registry import (
    create_registered_team,
    delete_registered_team,
    list_registered_teams,
    rename_registered_team,
)
from beacon.technician_work import technician_work_items
from beacon.vendor_modules import (
    ARCHIVE,
    DIRECT,
    NATIVE,
    PUBLIC,
    archive_auto_configured,
    archive_available,
    archive_catalog_visible,
    archive_configured,
    archive_download_status,
    archive_recovery_audit_id,
    module_audit_id,
    native_available,
    native_state,
    projection_worker,
    publish_if_configured,
)
from beacon.vendor_products import NATIVE_CATALOG_PRODUCTS, all_policies, canonical, catalog_kind
from beacon.vendor_products import PRODUCTS as VENDOR_PRODUCTS
from beacon.vendor_products import policy as product_policy
from beacon.vendor_products import validate as validate_products
from beacon.workflow import (
    MAX_WORKFLOW_BATCH_SIZE,
    WorkflowChange,
    WorkflowConflict,
    WorkflowTarget,
    change_workflow,
    change_workflow_batch,
    list_workflow_events,
)


class AssignmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assignee_id: UUID | None
    expected_assignee_id: UUID | None
    expected_revision: int = Field(strict=True, ge=0, le=2_147_483_646)


class AssignmentBatchTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    asset_id: UUID
    expected_assignee_id: UUID | None
    expected_revision: int = Field(strict=True, ge=0, le=2_147_483_646)


class AssignmentBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vendor: str = Field(min_length=1, max_length=40)
    advisory_id: str = Field(min_length=1, max_length=64)
    assignee_id: UUID
    items: list[AssignmentBatchTarget] = Field(min_length=1, max_length=MAX_ASSIGNMENT_BATCH_SIZE)


class WorkflowRequest(BaseModel):
    state: str
    reason: str = Field(min_length=1, max_length=2000)
    expected_event_id: UUID | None
    expected_revision_sha256: str = Field(min_length=64, max_length=64)
    expected_asset_fingerprint: str = Field(min_length=64, max_length=64)
    ticket_reference: str | None = Field(default=None, max_length=200)
    expires_at: str | None = None


class WorkflowBatchTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: UUID
    expected_event_id: UUID | None
    expected_revision_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    expected_asset_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")


class WorkflowBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vendor: str = Field(min_length=1, max_length=40)
    advisory_id: str = Field(min_length=1, max_length=64)
    state: Literal["INVESTIGATING", "PLANNED", "NOT_APPLICABLE", "RESOLVED"]
    reason: str = Field(min_length=1, max_length=2000)
    ticket_reference: str | None = Field(default=None, min_length=1, max_length=200)
    items: list[WorkflowBatchTarget] = Field(min_length=1, max_length=MAX_WORKFLOW_BATCH_SIZE)


class SiteRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    site_code: str | None = Field(default=None, max_length=64)


class CustomerCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    customer_code: str | None = Field(default=None, max_length=80)
    cmdb_id: str | None = Field(default=None, max_length=120)


class CustomerRenameRequest(CustomerCreateRequest):
    expected_name: str = Field(min_length=1, max_length=120)
    responsible_team: str | None = Field(default=None, max_length=120)


class CustomerLifecycleRequest(BaseModel):
    action: Literal["retire", "restore", "delete"]
    expected_name: str = Field(min_length=1, max_length=120)
    expected_retired_at: datetime | None



class DirectoryCSVRequest(BaseModel):
    csv: str = Field(min_length=1, max_length=MAX_CSV_BYTES)
    customer_links: dict[str, UUID] = Field(default_factory=dict, max_length=500)
    edits: dict[int, dict[str, str]] = Field(default_factory=dict, max_length=500)
    update_existing_rows: frozenset[int] = Field(default_factory=frozenset, max_length=500)


class DirectoryCSVPreviewRequest(DirectoryCSVRequest):
    retained_update_keys: dict[int, Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]] = Field(
        default_factory=dict, max_length=500,
    )


class DirectoryCSVCommitRequest(DirectoryCSVRequest):
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    approved_customers: set[str] = Field(default_factory=set, max_length=500)
    approved_sites: set[str] = Field(default_factory=set, max_length=500)


class SiteChangeRequest(BaseModel):
    action: Literal["edit", "retire", "restore"]
    expected_name: str = Field(min_length=1, max_length=120)
    expected_retired: bool
    name: str | None = Field(default=None, min_length=1, max_length=120)
    site_code: str | None = Field(default=None, max_length=64)
    expected_site_code: str | None = Field(default=None, max_length=64)


class DeviceModelRequest(BaseModel):
    vendor: str = Field(min_length=1, max_length=40)
    family: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=80)


class DeviceModelRename(DeviceModelRequest):
    expected: str = Field(min_length=1, max_length=80)
    confirm_device_count: int | None = Field(default=None, ge=1)
    expected_membership: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


class DeviceModelRemoval(BaseModel):
    expected_name: str = Field(min_length=1, max_length=80)
    expected_devices: int = Field(ge=0)
    replacement_id: UUID | None = None


class AssetRequest(BaseModel):
    site_id: UUID
    hostname: str = Field(min_length=1, max_length=253)
    vendor: str = Field(min_length=1, max_length=40)
    product: str = Field(min_length=1, max_length=80)
    version: str = Field(min_length=1, max_length=80)
    platform: str | None = Field(default=None, max_length=40)
    edition: str | None = Field(default=None, max_length=80)
    model: str | None = Field(default=None, max_length=80)
    external_id: str | None = Field(default=None, max_length=120)


class InventoryRemovalRequest(BaseModel):
    expected_retired_at: datetime
    confirmed_name: str = Field(min_length=1, max_length=253)


class AssetRetirementRequest(BaseModel):
    action: Literal["retire", "restore"]


class AssetLabelEdit(BaseModel):
    expected: str | None = Field(max_length=120)
    name: str | None = Field(max_length=120)


class AssetVersionEdit(BaseModel):
    expected: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=80)


class AssetModelEdit(BaseModel):
    expected: str | None = Field(max_length=80)
    name: str | None = Field(max_length=80)


class AssetIdentityRequest(BaseModel):
    expected_hostname: str = Field(min_length=1, max_length=253)
    expected_site_id: UUID
    hostname: str = Field(min_length=1, max_length=253)
    site_id: UUID
    customer: AssetLabelEdit | None = None
    team: AssetLabelEdit | None = None
    software_version: AssetVersionEdit | None = None
    external_id: AssetLabelEdit | None = None
    model: AssetModelEdit | None = None


class AssetBatchItem(BaseModel):
    asset_id: UUID
    hostname: str = Field(min_length=1, max_length=253)
    site_id: UUID
    version: str = Field(min_length=1, max_length=80)
    model: str | None = Field(max_length=80)


class AssetBatchRequest(BaseModel):
    action: Literal["move", "edit", "retire"]
    items: list[AssetBatchItem] = Field(min_length=1, max_length=25)
    destination: UUID | None = None
    version: str | None = Field(default=None, min_length=1, max_length=80)
    model: str | None = Field(default=None, min_length=1, max_length=80)


class AssetTeamRequest(BaseModel):
    expected_team: str | None = Field(max_length=120)
    responsible_team: str | None = Field(max_length=120)


class AssetVersionRequest(BaseModel):
    expected_version: str = Field(min_length=1, max_length=80)
    new_version: str = Field(min_length=1, max_length=80)


class CustomerTeamTarget(BaseModel):
    customer_id: UUID
    expected_team: str | None = Field(max_length=120)


class TeamCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)


class TeamRenameRequest(TeamCreateRequest):
    new_name: str = Field(min_length=1, max_length=120)


class TeamDeleteRequest(TeamCreateRequest):
    confirmation: str = Field(min_length=1, max_length=120)


class CustomerTeamBatchRequest(BaseModel):
    items: list[CustomerTeamTarget] = Field(min_length=1, max_length=25)
    team: str | None = Field(max_length=120)


@dataclass(frozen=True)
class ApiSettings:
    environment: str
    dev_auth_enabled: bool
    database_url: str
    tenant_id: UUID
    principal_id: UUID

    @classmethod
    def from_env(cls) -> ApiSettings:
        environment = os.environ.get("BEACON_ENV", "")
        dev_auth_enabled = os.environ.get("BEACON_DEV_AUTH") == "1"
        if environment != "development" or not dev_auth_enabled:
            raise RuntimeError("P1 API requires explicit development-only auth")
        return cls(
            environment=environment,
            dev_auth_enabled=dev_auth_enabled,
            database_url=os.environ.get("BEACON_DATABASE_URL", ""),
            tenant_id=UUID(os.environ["BEACON_DEV_TENANT_ID"]),
            principal_id=UUID(os.environ["BEACON_DEV_PRINCIPAL_ID"]),
        )


@dataclass(frozen=True)
class ProductionApiSettings:
    environment: str
    database_url: str
    oidc: OidcSettings | LocalAuthSettings
    enabled: bool

    @classmethod
    def from_env(cls) -> ProductionApiSettings:
        auth = (LocalAuthSettings.from_env() if os.environ.get("BEACON_AUTH_MODE") == "local"
                else OidcSettings.from_env())
        return cls(os.environ.get("BEACON_ENV", ""),
                   os.environ.get("BEACON_DATABASE_URL", ""), auth,
                   os.environ.get("BEACON_ENABLE_PRODUCTION_API") == "1")


def _software_pairs(
    values: list[str] | None, *, product_maximum: int = 80,
) -> tuple[tuple[str, str], ...]:
    """Decode exact vendor/product identities from repeated query parameters."""
    pairs: set[tuple[str, str]] = set()
    for value in values or ():
        if len(value) > 1500:
            raise ValueError("software identity is too long")
        try:
            pair = json.loads(value)
        except RecursionError as exc:
            raise ValueError("invalid software identity") from exc
        if not isinstance(pair, list) or len(pair) != 2:
            raise ValueError("invalid software identity")
        vendor, product = pair
        for part, maximum in ((vendor, 40), (product, product_maximum)):
            if (not isinstance(part, str) or not 1 <= len(part) <= maximum
                or part != part.strip() or "\x00" in part):
                raise ValueError("invalid software identity")
            part.encode("utf-8")
        pairs.add((vendor, product))
    return tuple(sorted(pairs))


def _advisory_product_facets(vendor: str, names: list[str]) -> list[dict[str, str]]:
    """Normalize only established product identities; retain unknown source names verbatim."""
    known = VENDOR_PRODUCTS.get(vendor, {})
    result = []
    for name in names:
        key = canonical(vendor, name)
        if key not in known:
            key = next((identity for identity, label in known.items() if label == name), key)
        if key in known:
            result.append({"name": name, "key": "canonical:" + key, "label": known[key]})
        else:
            result.append({"name": name, "key": "source:" + name, "label": name})
    return result


def _model_identities(values: list[str] | None) -> tuple[ModelIdentity, ...]:
    if len(values or ()) > MODEL_SELECTION_LIMIT:
        raise ValueError("model selection limit exceeded")
    result: set[ModelIdentity] = set()
    for value in values or ():
        if len(value) > 800:
            raise ValueError("model identity is too long")
        try:
            parts = json.loads(value)
        except RecursionError as exc:
            raise ValueError("invalid model identity") from exc
        if not isinstance(parts, list) or len(parts) != 3:
            raise ValueError("invalid model identity")
        for part, maximum in zip(parts, (40, 80, 80), strict=True):
            if not isinstance(part, str) or not 1 <= len(part) <= maximum or "\x00" in part:
                raise ValueError("invalid model identity")
            part.encode("utf-8")
        result.add((parts[0], parts[1], parts[2]))
    return tuple(sorted(result))


def create_app(settings: ApiSettings | ProductionApiSettings | None = None) -> FastAPI:
    settings = settings or ApiSettings.from_env()
    if isinstance(settings, ApiSettings):
        if settings.environment != "development" or not settings.dev_auth_enabled:
            raise RuntimeError("development-only API requires explicit development auth")
    elif (settings.environment != "production" or not settings.enabled
          or os.environ.get("BEACON_DEV_AUTH") == "1"):
        raise RuntimeError("production API requires authentication and explicit enablement")
    if not settings.database_url.startswith("postgresql+psycopg://"):
        raise RuntimeError("API requires PostgreSQL")
    engine = create_engine(settings.database_url, pool_pre_ping=True, hide_parameters=True)

    catalog_indices = CatalogIndices()
    entra = EntraStore.from_env(os.environ)

    def local_access(
        local: LocalAuthSettings, principal_id: UUID, *, mutating: bool,
        device_permission: str | None = None,
    ) -> bool:
        if local.username_for(principal_id) is not None:
            if mutating and not local.can_write(principal_id):
                raise PermissionError("local observer is read-only")
            return False
        from beacon.inventory import global_role, managed_account_access, managed_device_permissions

        with engine.connect() as connection:
            role = connection.scalar(
                select(global_role(principal_id)).where(managed_account_access(principal_id)),
            )
            device_write = (
                mutating and role == "viewer" and device_permission is not None
                and device_permission in managed_device_permissions(connection, principal_id)
            )
        if role is None or (mutating and role == "viewer" and not device_write):
            raise PermissionError("managed account has no required access")
        return device_write

    def request_scope(
        request: Request, write: bool = False, *, device_permission: str | None = None,
    ) -> tuple[TrustedPrincipal, UUID]:
        query_selection = request.query_params.get("workspace_id", "")
        try:
            requested_workspace = UUID(query_selection) if query_selection else None
        except ValueError as exc:
            raise PermissionError("customer tenant selection invalid") from exc
        if isinstance(settings, ApiSettings):
            return TrustedPrincipal(settings.principal_id), requested_workspace or settings.tenant_id
        if request.headers.getlist("authorization"):
            from beacon.api_tokens import ROUTES, authenticate, failure

            path = getattr(request.scope.get("route"), "path", "")
            permission = ROUTES.get((request.method, path))
            if not isinstance(settings.oidc, LocalAuthSettings) or permission is None:
                raise failure("API_SCOPE_DENIED")
            token_access = authenticate(engine, settings.oidc, request, permission)
            selected = request.headers.get("X-Beacon-Tenant", "")
            try:
                tenant_id = (UUID(selected) if selected else
                             requested_workspace or settings.oidc.customer_tenant_id)
            except ValueError as exc:
                raise failure("TENANT_ACCESS_DENIED") from exc
            if requested_workspace is not None and requested_workspace != tenant_id:
                raise failure("TENANT_ACCESS_DENIED")
            with engine.begin() as connection:
                from beacon.feature_permissions import account_features

                token_features = account_features(connection, token_access.principal)
                if token_features is None:
                    raise failure("API_SCOPE_DENIED")
                required = (permission,) if not token_features.unrestricted_write and write else ()
                principal = TrustedPrincipal(
                    token_access.principal, feature_permissions=token_features.permissions,
                    required_feature_permissions=required, restricted_features=not token_features.legacy_read,
                    api_token_id=token_access.identifier, api_token_scope=permission,
                )
                authorize(connection, principal, tenant_id, write=write)
                if connection.scalar(select(Tenant.id).where(Tenant.id == tenant_id)) is None:
                    raise failure("TENANT_ACCESS_DENIED")
                if write:
                    record_audit(connection, tenant_id, principal.id,
                                 "API_TOKEN_WRITE_REQUESTED", token_access.identifier)
            return principal, tenant_id
        cookie = request.cookies.get(COOKIE_NAME, "")
        scope = session_scope(engine, settings.oidc.session_key, cookie)
        if scope is None:
            raise PermissionError("authenticated session required")
        device_write = False
        features: frozenset[str] | None = None
        restricted_features = False
        required_features: tuple[str, ...] = ()
        entra_session_hash = None
        if isinstance(settings.oidc, LocalAuthSettings):
            if scope[0].tenant_id.int:
                require_managed_entra(engine, entra, settings.oidc, request, *scope)
                entra_session_hash = _digest(settings.oidc.session_key, cookie)
            else:
                if settings.oidc.username_for(scope[0].principal_id) is not None:
                    device_write = local_access(
                        settings.oidc, scope[0].principal_id,
                        mutating=write or request.method not in {"GET", "HEAD", "OPTIONS"},
                    )
                else:
                    from beacon.feature_permissions import account_features, allowed_read, required_write
                    with engine.connect() as connection:
                        access = account_features(connection, scope[0].principal_id)
                    if access is None:
                        raise PermissionError("managed account has no required access")
                    path = getattr(request.scope.get("route"), "path", "")
                    if not access.legacy_read or not access.unrestricted_write:
                        features = access.permissions if not access.unrestricted_write else None
                        restricted_features = not access.legacy_read
                    if (path == "/api/account/advisory-subscription"
                        or path.startswith("/api/account/assignment-notifications")):
                        pass  # Own-account preference; service checks advisory eligibility.
                    elif write or request.method not in {"GET", "HEAD", "OPTIONS"}:
                        result = required_write(access, request.method, path, device_permission)
                        if result is None:
                            raise PermissionError("feature write permission required")
                        required_features = result
                    elif not allowed_read(access, path, dict(request.query_params)):
                        raise PermissionError("feature read permission required")
        else:
            with engine.begin() as connection:
                require_identity(connection, settings.oidc, scope[0].tenant_id,
                                 scope[0].principal_id, scope[1])
        selected = request.headers.get("X-Beacon-Tenant", "")
        if selected:
            try:
                tenant_id = UUID(selected)
            except ValueError as exc:
                raise PermissionError("customer tenant selection invalid") from exc
        else:
            tenant_id = requested_workspace or scope[1]
        if (scope[0].tenant_id.int and tenant_id != scope[1] and entra_session_hash is None
            and (isinstance(settings.oidc, LocalAuthSettings) or settings.oidc.viewer_id is not None)):
            raise PermissionError("Entra workspace is fixed")
        if requested_workspace is not None and requested_workspace != tenant_id:
            raise PermissionError("conflicting customer tenant selection")
        if write or request.method not in {"GET", "HEAD", "OPTIONS"}:
            auth = settings.oidc
            origins = auth.allowed_origins if isinstance(auth, LocalAuthSettings) else auth.public_origin
            verify_csrf(engine, auth.session_key, cookie,
                        request.headers.get("X-CSRF-Token", ""),
                        request.headers.get("Origin"), origins)
        principal = TrustedPrincipal(
            scope[0].principal_id, device_permission=device_permission if device_write else None,
            entra_session_hash=entra_session_hash, feature_permissions=features,
            required_feature_permissions=required_features, restricted_features=restricted_features,
        )
        return principal, tenant_id

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        release_stop = Event()
        try:
            if isinstance(settings, ProductionApiSettings):
                verify_production_database(
                    engine, manage_local_accounts=isinstance(settings.oidc, LocalAuthSettings),
                )
                from beacon.session_policy import enforce_deployment_cap

                with engine.begin() as conn:
                    enforce_deployment_cap(conn, session_deployment_cap())
                local_mode = isinstance(settings.oidc, LocalAuthSettings)
                # Reconcile a missing, replaced or disabled registration before serving requests.
                try:
                    active_state = entra.read() if local_mode else None
                    activation = active_state.activation_id if active_state else None
                except EntraSettingsError:
                    active_state, activation = None, None
                with engine.begin() as conn:
                    conn.execute(text("SELECT public.invalidate_entra_mail(:activation)"),
                                 {"activation": activation})
                    if active_state and active_state.active and activation:
                        conn.execute(text("SELECT public.bind_entra_sync_context("
                                          ":directory,:app,:activation)"),
                                     {"directory": active_state.active.tenant_id,
                                      "app": active_state.active.client_id, "activation": activation})
                local = (
                    settings.oidc if isinstance(settings.oidc, LocalAuthSettings) else settings.oidc.emergency
                )
                if local is not None:
                    try:
                        with engine.begin() as conn:
                            bootstrap_password_hash(conn, local, "local" if local_mode else "hybrid")
                    except PermissionError:
                        raise RuntimeError("Bootstrap Operator credential state is unavailable") from None
                release_directory = release_notices.configured_directory()
                if release_directory is not None:
                    Thread(target=release_notices.worker, args=(release_directory, release_stop),
                           name="beacon-release-notices", daemon=True).start()
            with projection_worker(engine):
                yield
        finally:
            release_stop.set()
            engine.dispose()

    app = FastAPI(title="Beacon API", lifespan=lifespan)

    @app.middleware("http")
    async def no_cache(request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(PermissionError)
    async def permission_error(_request: Request, _exc: PermissionError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"error": {"code": "TENANT_ACCESS_DENIED"}})

    @app.exception_handler(SQLAlchemyError)
    async def database_error(_request: Request, _exc: SQLAlchemyError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"error": {"code": "DATABASE_UNAVAILABLE"}})

    @app.exception_handler(WorkflowConflict)
    async def workflow_conflict(_request: Request, _exc: WorkflowConflict) -> JSONResponse:
        return JSONResponse(status_code=409, content={"error": {"code": "WORKFLOW_CONFLICT"}})

    @app.exception_handler(ExportTooLarge)
    async def export_too_large(_request: Request, _exc: ExportTooLarge) -> JSONResponse:
        return JSONResponse(status_code=409, content={"error": {"code": "EXPORT_TOO_LARGE"}})

    @app.get("/health/live")
    def liveness() -> dict[str, str]:
        return {"status": "alive"}

    @app.get("/health/ready")
    def readiness() -> dict[str, str]:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"status": "ready"}

    @app.get("/api/fortios-releases")
    def fortios_release_catalog(request: Request) -> dict[str, object]:
        from beacon.fortios_releases import releases

        request_scope(request)
        return {"items": releases()}

    def can_manage_source_sync(principal: TrustedPrincipal) -> bool:
        from beacon.directory_admin import directory_role

        with engine.begin() as connection:
            return directory_role(connection, principal) == "admin"

    def require_source_sync_operator(request: Request) -> None:
        principal, _ = request_scope(request, write=True)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")

    def can_manage_checker(request: Request) -> bool:
        principal, _ = request_scope(request)
        return can_manage_source_sync(principal)

    @app.get("/api/settings/vulnerability-notifications")
    def finding_alert_status(request: Request) -> dict[str, object]:
        from beacon.finding_alerts import alert_settings

        principal, tenant = request_scope(request)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        with engine.begin() as conn:
            authorize(conn, principal, tenant)
            return alert_settings(conn, tenant)

    @app.put("/api/settings/vulnerability-notifications")
    async def save_finding_alerts(request: Request) -> dict[str, object]:
        from beacon.finding_alerts import alert_settings, configure_alerts

        require_source_sync_operator(request)
        principal, tenant = request_scope(request, write=True)
        try:
            body = await request.json()
            if (not isinstance(body, dict) or set(body) not in (
                    {"enabled", "critical", "kev", "recipient"},
                    {"enabled", "critical", "high", "kev", "recipient"},
                ) or any(type(body[key]) is not bool for key in ("enabled", "critical", "kev"))
                    or ("high" in body and type(body["high"]) is not bool)):
                raise ValueError
            recipient = UUID(body["recipient"]) if body["recipient"] else None
            with engine.begin() as conn:
                authorize(conn, principal, tenant, write=True)
                from beacon.directory_admin import directory_role
                if directory_role(conn, principal, lock=True) != "admin":
                    raise PermissionError("Operator required")
                configure_alerts(conn, tenant, recipient, enabled=body["enabled"],
                                 critical=body["critical"], high=body.get("high"), kev=body["kev"])
                from beacon.audit import record_audit
                record_audit(conn, tenant, principal.id, "NOTIFICATION_SETTINGS_CHANGED", tenant)
                return alert_settings(conn, tenant)
        except (ValueError, TypeError, AttributeError):
            raise HTTPException(422, detail={"code": "INVALID_NOTIFICATION_SETTINGS"}) from None

    from beacon.report_mail import install_routes as install_report_mail_routes

    install_report_mail_routes(
        app, engine, request_scope,
        lambda request: (_digest(settings.oidc.session_key, request.cookies.get(COOKIE_NAME, ""))
                         if isinstance(settings, ProductionApiSettings) else None),
    )

    from beacon.external_contacts import install_routes as install_contact_routes

    install_contact_routes(app, engine, request_scope)

    from beacon.global_advisory_recipients import install_routes as install_global_recipient_routes

    install_global_recipient_routes(app, engine, request_scope)

    from beacon.personal_advisories import install_routes as install_personal_advisory_routes

    install_personal_advisory_routes(
        app, engine, request_scope,
        local_auth_mode=isinstance(settings, ApiSettings) or isinstance(settings.oidc, LocalAuthSettings),
    )

    from beacon.backup_api import install_backup_routes

    install_backup_routes(app, engine, request_scope)

    from beacon.netbox_http import install_routes as install_netbox_routes

    install_netbox_routes(app, engine, request_scope,
                          settings.oidc.session_key if isinstance(settings, ProductionApiSettings) else None)

    @app.get("/api/settings/tls")
    def tls_status(request: Request) -> dict[str, object]:
        from beacon.tls_config import active_status

        principal, tenant = request_scope(request)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        with engine.begin() as conn:
            authorize(conn, principal, tenant)
            return active_status()

    @app.get("/api/settings/security")
    def security_policy(request: Request) -> dict[str, int]:
        from beacon.login_protection import policy

        principal, tenant = request_scope(request)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        with engine.begin() as conn:
            authorize(conn, principal, tenant)
            return policy(conn)

    @app.put("/api/settings/security")
    async def save_security_policy(request: Request) -> dict[str, int]:
        from beacon.audit import record_audit
        from beacon.directory_admin import directory_role
        from beacon.login_protection import policy, valid_policy

        principal, tenant = request_scope(request, write=True)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        try:
            values = await request.json()
            if not valid_policy(values):
                raise ValueError
        except ValueError:
            raise HTTPException(422, detail={"code": "INVALID_LOGIN_POLICY"}) from None
        with engine.begin() as conn:
            authorize(conn, principal, tenant, write=True)
            if directory_role(conn, principal, lock=True) != "admin":
                raise PermissionError("Operator required")
            conn.execute(text("""
                UPDATE public.local_login_policy SET failed_attempts=:failed_attempts,
                    initial_seconds=:initial_seconds, maximum_minutes=:maximum_minutes WHERE singleton
            """), values)
            record_audit(conn, tenant, principal.id, "LOGIN_POLICY_CHANGED", tenant)
            return policy(conn)

    def session_deployment_cap() -> int | None:
        if isinstance(settings, ApiSettings):
            return None
        local = settings.oidc if isinstance(settings.oidc, LocalAuthSettings) else settings.oidc.emergency
        return local.deployment_maximum_minutes if local is not None else None

    @app.get("/api/settings/session-policy")
    def session_policy(request: Request) -> dict[str, int | None]:
        from beacon.session_policy import read_policy

        principal, tenant = request_scope(request)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        with engine.begin() as conn:
            authorize(conn, principal, tenant)
            return read_policy(conn, session_deployment_cap()).payload()

    @app.put("/api/settings/session-policy")
    async def save_session_policy(request: Request) -> dict[str, int | None]:
        from beacon.directory_admin import directory_role
        from beacon.session_policy import audit_id, save_policy, valid_policy
        from beacon.sessions import require_current_session

        principal, tenant = request_scope(request, write=True)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        try:
            values = await request.json()
            if not valid_policy(values):
                raise ValueError
        except (ValueError, RecursionError):
            raise HTTPException(422, detail={"code": "INVALID_SESSION_POLICY"}) from None
        if isinstance(settings, ApiSettings):
            installation = settings.tenant_id
        elif isinstance(settings.oidc, LocalAuthSettings):
            installation = settings.oidc.customer_tenant_id
        else:
            installation = settings.oidc.default_workspace_id or tenant
        with engine.begin() as conn:
            authorize(conn, principal, installation, write=True)
            if directory_role(conn, principal, lock=True) != "admin":
                raise PermissionError("Operator required")
            def revalidate() -> None:
                if isinstance(settings, ProductionApiSettings):
                    require_current_session(
                        conn, settings.oidc.session_key, request.cookies.get(COOKIE_NAME, ""),
                        request.headers.get("X-CSRF-Token", ""), principal.id,
                    )
                if directory_role(conn, principal) != "admin":
                    raise PermissionError("Operator required")

            proposed, changed = save_policy(
                conn, values["idle_minutes"], values["maximum_minutes"], session_deployment_cap(),
                revalidate=revalidate,
            )
            if changed:
                record_audit(conn, installation, principal.id, "SESSION_POLICY_CHANGED",
                             audit_id(proposed.idle_minutes, proposed.maximum_minutes))
            return proposed.payload()

    @app.get("/api/settings/maintenance")
    def maintenance(request: Request) -> dict[str, object]:
        from beacon.maintenance_status import maintenance_status

        principal, _ = request_scope(request)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        from beacon.maintenance_status import pending_request
        value = os.environ.get("BEACON_RUNTIME_MAINTENANCE_STATUS_DIR")
        directory = os.environ.get("BEACON_RUNTIME_MAINTENANCE_REQUEST_DIR")
        result = maintenance_status(Path(value) if value else None)
        try:
            pending = pending_request(Path(directory) if directory else None)
        except ValueError:
            pending = None
            directory = None
        return {**result, "can_request": bool(directory), "pending": pending}

    @app.post("/api/settings/maintenance/request", status_code=202, response_model=None)
    def request_backup(request: Request) -> dict[str, object] | JSONResponse:
        from uuid import uuid4

        from beacon.audit import record_audit
        from beacon.directory_admin import directory_role
        from beacon.maintenance_status import pending_request, request_lock, write_request

        principal, tenant = request_scope(request, write=True)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        configured = os.environ.get("BEACON_RUNTIME_MAINTENANCE_REQUEST_DIR")
        if not configured:
            return JSONResponse(status_code=503, content={"error": {"code": "BACKUP_HOST_UNAVAILABLE"}})
        directory = Path(configured)
        identifier = uuid4()
        published = False
        try:
            with request_lock(directory):
                current = pending_request(directory)
                if current is not None and not current["expired"]:
                    return JSONResponse(status_code=409, content={"error": {"code": "BACKUP_PENDING"}})
                try:
                    with engine.begin() as connection:
                        if directory_role(connection, principal, lock=True) != "admin":
                            raise PermissionError("Operator required")
                        authorize(connection, principal, tenant)
                        record_audit(connection, tenant, principal.id, "BACKUP_REQUESTED", identifier)
                        write_request(directory, identifier, principal.id)
                        published = True
                    return {"pending": pending_request(directory)}
                except BaseException:
                    if published:
                        (directory / "request.json").unlink(missing_ok=True)
                    raise
        except (OSError, ValueError):
            return JSONResponse(status_code=503, content={"error": {"code": "BACKUP_HOST_UNAVAILABLE"}})

    from beacon.cisco_checker_control import install_routes as install_checker_routes

    install_checker_routes(app, request_scope, require_source_sync_operator, can_manage_checker,
                           lambda: module_paused("cisco"))

    from beacon.smtp_settings import install_routes as install_smtp_settings_routes

    def smtp_audit_writer(request: Request) -> Callable[[str, UUID], None]:
        from beacon.audit import SMTP_AUDIT_ACTIONS, record_audit
        from beacon.directory_admin import directory_role

        principal, _ = request_scope(request, write=True)
        if isinstance(settings, ApiSettings):
            tenant = settings.tenant_id
        elif isinstance(settings.oidc, LocalAuthSettings):
            tenant = settings.oidc.customer_tenant_id
        else:
            default_tenant = settings.oidc.default_workspace_id
            if default_tenant is None:
                # Legacy OIDC may have no configured default. Use the actual
                # session workspace, never the request's selected customer.
                scope = session_scope(engine, settings.oidc.session_key, request.cookies.get(COOKIE_NAME, ""))
                if scope is None:
                    raise PermissionError("authenticated session required")
                default_tenant = scope[1]
            tenant = default_tenant
        installation_tenant = tenant
        requested: UUID | None = None

        def write(action: str, operation: UUID) -> None:
            nonlocal requested
            if action not in SMTP_AUDIT_ACTIONS:
                raise ValueError("invalid SMTP audit action")
            with engine.begin() as conn:
                if action == "SMTP_SETTINGS_CHANGE_REQUESTED":
                    if requested is not None or directory_role(conn, principal, lock=True) != "admin":
                        raise PermissionError("Operator required")
                    authorize(conn, principal, installation_tenant, write=True)
                else:
                    if requested != operation:
                        raise ValueError("missing SMTP audit request")
                    # The action was authorized and durably recorded already.
                    # Record its outcome even if the actor's role was revoked
                    # while the file replacement was in progress.
                    conn.execute(text("SELECT set_config('beacon.tenant_id', :tenant, true)"),
                                 {"tenant": str(installation_tenant)})
                record_audit(conn, installation_tenant, principal.id, action, operation)
            if action == "SMTP_SETTINGS_CHANGE_REQUESTED":
                requested = operation

        return write

    install_smtp_settings_routes(app, engine, can_manage_checker,
                                 require_source_sync_operator, smtp_audit_writer)

    @app.get("/api/product-releases")
    def product_release_catalog(request: Request) -> dict[str, object]:
        from beacon.product_releases import PRODUCTS, directories, read_catalog

        request_scope(request)
        return {"items": [
            {"product": PRODUCTS[key].name, "vendor": PRODUCTS[key].vendor, **row}
            for key, directory in directories().items()
            for row in read_catalog(directory)
        ]}

    def module_paused(vendor: str) -> bool:
        with engine.begin() as conn:
            return not native_state(conn).get(vendor, False)

    def catalog_policy(vendor: str, product: str) -> tuple[bool, bool, int]:
        with engine.begin() as conn:
            selection = product_policy(conn, vendor)
            return (not native_state(conn).get(vendor, False),
                    not selection.catalog_includes(vendor, NATIVE_CATALOG_PRODUCTS[product]),
                    selection.generation)

    def catalog_control_status(directory: Path | None, vendor: str, product: str,
                               *, allow_refresh: bool = False) -> dict[str, object]:
        import time

        from beacon.fortios_sync import catalog_status, read

        paused, excluded, generation = catalog_policy(vendor, product)
        available = native_available()
        try:
            raw = read(directory)
        except (OSError, ValueError):
            raw = {}
        current = catalog_status(raw, time.time(), generation, paused=paused, excluded=excluded,
                                 available=available, configured=directory is not None)
        return {**current, "module_paused": paused, "product_excluded": excluded,
                "selection_managed": True, "can_manage": False,
                "can_request_refresh": allow_refresh and current["phase"] == "ready"}

    @app.get("/api/product-releases/{product}/sync")
    def product_sync_status(product: str, request: Request) -> dict[str, object]:
        from beacon.product_releases import PRODUCTS, directories

        request_scope(request)
        if product not in PRODUCTS:
            raise HTTPException(404)
        return catalog_control_status(directories().get(product), PRODUCTS[product].vendor.lower(), product)

    @app.put("/api/product-releases/{product}/sync/{setting}")
    def product_sync_configure(
        product: str, setting: Literal["enabled", "disabled"], request: Request,
    ) -> dict[str, object]:
        from beacon.product_releases import directories

        require_source_sync_operator(request)
        if directories().get(product) is None:
            raise HTTPException(status_code=503, detail={"code": "PRODUCT_SYNC_NOT_CONFIGURED"})
        # Obsolete clients may still have the old per-catalog switch. Reject
        # those writes without changing either source policy or legacy files.
        raise HTTPException(status_code=409, detail={"code": "CATALOG_SELECTION_MANAGED"})

    @app.get("/api/fortios-releases/sync")
    def fortios_sync_status(request: Request) -> dict[str, object]:
        from beacon.fortios_sync import configured_directory

        principal, _ = request_scope(request)
        return catalog_control_status(configured_directory(), "fortinet", "fortios",
                                      allow_refresh=can_manage_source_sync(principal))

    @app.post("/api/fortios-releases/sync", status_code=202)
    def fortios_sync_requested(request: Request) -> dict[str, object]:
        import time

        from beacon.fortios_sync import configured_directory, request_refresh

        principal, _ = request_scope(request, write=True)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        directory = configured_directory()
        if directory is None:
            raise HTTPException(status_code=503, detail={"code": "FORTIOS_SYNC_NOT_CONFIGURED"})
        paused, excluded, _ = catalog_policy("fortinet", "fortios")
        if paused:
            raise HTTPException(409, detail={"code": "VENDOR_MODULE_PAUSED"})
        if excluded:
            raise HTTPException(409, detail={"code": "PRODUCT_EXCLUDED"})
        if not native_available():
            raise HTTPException(503, detail={"code": "FORTIOS_SYNC_UNAVAILABLE"})
        try:
            current = request_refresh(directory, time.time(), effective_enabled=True)
        except (OSError, ValueError):
            raise HTTPException(status_code=503, detail={"code": "FORTIOS_SYNC_UNAVAILABLE"}) from None
        if current["phase"] == "unavailable":
            raise HTTPException(status_code=503, detail={"code": "FORTIOS_SYNC_UNAVAILABLE"})
        return {"can_manage": False, "selection_managed": True, **current}

    @app.put("/api/fortios-releases/sync/{setting}")
    def fortios_sync_configure(
        request: Request, setting: Literal["enabled", "disabled"],
    ) -> dict[str, object]:
        from beacon.fortios_sync import configured_directory

        principal, _ = request_scope(request, write=True)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        if configured_directory() is None:
            raise HTTPException(status_code=503, detail={"code": "FORTIOS_SYNC_NOT_CONFIGURED"})
        raise HTTPException(status_code=409, detail={"code": "CATALOG_SELECTION_MANAGED"})

    def kev_control_status(directory: Path | None, *, manage: bool) -> dict[str, object]:
        import time

        from beacon.db import KevSnapshot
        from beacon.fortios_sync import read, status

        with engine.connect() as connection:
            released = connection.scalar(select(func.max(KevSnapshot.released_at)))
        state: dict[str, object] = {"phase": "not_configured"}
        if directory is not None:
            try:
                state = status(read(directory), time.time())
            except (OSError, ValueError):
                state = {"phase": "unavailable"}
                manage = False
        return {**state, "catalog_released_at": released, "can_manage": manage and "enabled" in state}

    @app.get("/api/kev/sync")
    def kev_sync_status(request: Request) -> dict[str, object]:
        principal, _ = request_scope(request)
        directory = os.environ.get("BEACON_RUNTIME_KEV_SYNC_DIR")
        return kev_control_status(Path(directory) if directory else None,
                                  manage=bool(directory) and can_manage_source_sync(principal))

    @app.put("/api/kev/sync/{setting}")
    def kev_sync_configure(request: Request, setting: Literal["enabled", "disabled"]) -> dict[str, object]:
        import time

        from beacon.fortios_sync import configure

        require_source_sync_operator(request)
        directory = os.environ.get("BEACON_RUNTIME_KEV_SYNC_DIR")
        if not directory:
            raise HTTPException(status_code=503, detail={"code": "KEV_SYNC_NOT_CONFIGURED"})
        path = Path(directory)
        try:
            configure(path, setting == "enabled", time.time())
        except (OSError, ValueError):
            raise HTTPException(status_code=503, detail={"code": "KEV_SYNC_UNAVAILABLE"}) from None
        return kev_control_status(path, manage=True)

    @app.get("/api/fortinet-lifecycle")
    def fortinet_software_lifecycle(request: Request) -> dict[str, dict[str, str]]:
        from beacon.fortinet_feed import reference

        request_scope(request)
        return reference()["software"]

    @app.get("/api/msp/workspaces")
    def workspaces(request: Request, limit: int = Query(default=100, ge=1, le=100),
                   offset: int = Query(default=0, ge=0, le=10_000)) -> dict[str, object]:
        principal, _ = request_scope(request)
        result = msp_workspaces(engine, principal, limit, offset)
        if principal.api_token_id is not None:
            # Browser capability flags are not token capabilities. The programmatic
            # directory exposes only identities and external references.
            result["items"] = [
                {key: item[key] for key in ("id", "name", "customer_code", "cmdb_id")}
                for item in cast(list[dict[str, object]], result["items"])
            ]
        return result

    @app.get("/api/msp/overview")
    def overview(request: Request, limit: int = Query(default=25, ge=1, le=100),
                 offset: int = Query(default=0, ge=0, le=10_000),
                 search: str = Query(default="", max_length=120),
                 retired: bool = False, directory: bool = False,
                 include_finding_impact: bool = True) -> dict[str, object]:
        principal, _ = request_scope(request)
        if any(ord(character) < 32 for character in search):
            raise HTTPException(status_code=422, detail={"code": "INVALID_SITE_SEARCH"})
        return msp_overview(
            engine,
            principal,
            limit,
            offset,
            search.strip(),
            retired,
            include_directory=directory,
            include_finding_impact=include_finding_impact, servers=server_area(request),
        )

    @app.get("/api/sources/fortinet/review")
    def fortinet_source_review(request: Request, limit: int = Query(default=20, ge=1, le=100),
                               offset: int = Query(default=0, ge=0, le=10_000)) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        with engine.begin() as connection:
            authorize(connection, principal, tenant_id)
            return current_scope_review(connection, limit, offset)

    def release_operator(request: Request, *, write: bool = False) -> TrustedPrincipal:
        principal, _ = request_scope(request, write=write)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        return principal

    @app.get("/api/release-notices")
    def release_notice_status(request: Request) -> dict[str, object]:
        principal = release_operator(request)
        try:
            return release_notices.status(
                release_notices.configured_directory(), principal.id, running_version(), int(clock_time()),
                host_enabled=release_notices.host_allows_check(),
            )
        except (OSError, ValueError, OverflowError):
            raise HTTPException(status_code=503, detail={"code": "RELEASE_NOTICES_UNAVAILABLE"}) from None

    @app.put("/api/release-notices")
    def release_notice_configure(
        body: release_notices.ConfigureNotice, request: Request,
    ) -> dict[str, object]:
        principal = release_operator(request, write=True)
        directory = release_notices.configured_directory()
        if directory is None or not release_notices.host_allows_check():
            raise HTTPException(status_code=409, detail={"code": "RELEASE_CHECK_DEPLOYMENT_DISABLED"})
        try:
            return release_notices.configure(directory, principal.id, running_version(), int(clock_time()),
                                             enabled=body.enabled, host_enabled=True)
        except (OSError, ValueError, OverflowError):
            raise HTTPException(status_code=503, detail={"code": "RELEASE_NOTICES_UNAVAILABLE"}) from None

    @app.post("/api/release-notices/dismiss")
    def release_notice_dismiss(body: release_notices.DismissNotice, request: Request) -> dict[str, object]:
        principal = release_operator(request, write=True)
        directory = release_notices.configured_directory()
        if directory is None:
            raise HTTPException(status_code=503, detail={"code": "RELEASE_NOTICES_UNAVAILABLE"})
        try:
            return release_notices.dismiss(
                directory, principal.id, running_version(), int(clock_time()), body,
                host_enabled=release_notices.host_allows_check(),
            )
        except release_notices.ReleaseNoticeError:
            raise HTTPException(status_code=409, detail={"code": "RELEASE_NOTICE_CHANGED"}) from None
        except (OSError, ValueError, OverflowError):
            raise HTTPException(status_code=503, detail={"code": "RELEASE_NOTICES_UNAVAILABLE"}) from None

    @app.get("/api/about")
    def about(request: Request) -> dict[str, object]:
        # Help is available to every signed-in role. Only artifact metadata is
        # returned; no tenant labels, settings or customer data are inspected.
        request_scope(request)
        return {
            "running_version": running_version(),
            "running_build_revision": running_revision(),
            "interactive_demo": False,
        }

    @app.get("/api/sources/sync-history")
    def sync_history(
        request: Request,
        limit: int = Query(default=25, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=2_147_483_647),
        vendor: str | None = Query(default=None, max_length=40),
    ) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        if vendor is not None and vendor not in SYNC_HISTORY_SOURCES:
            raise HTTPException(status_code=422, detail={"code": "INVALID_SOURCE"})
        with engine.begin() as connection:
            authorize(connection, principal, tenant_id)
            return source_run_history(
                connection, limit, offset, vendor=vendor,
                archive_only=os.environ.get("BEACON_CVE_LIST_LAB") == "1",
            )

    @app.get("/api/context")
    def context(request: Request, source_details: bool = False) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        with engine.begin() as connection:
            scope = authorize(connection, principal, tenant_id)
            name = connection.scalar(select(Tenant.name).where(Tenant.id == scope.tenant_id))
            if name is None:
                raise HTTPException(status_code=404, detail={"code": "TENANT_NOT_FOUND"})
            cve_lab = os.environ.get("BEACON_CVE_LIST_LAB") == "1"
            archive_enabled = archive_catalog_visible()
            native_modules = native_state(connection)
            policies = all_policies(connection)
            configured_years = history_years(connection)
            cutoff_year = datetime.now(UTC).year - configured_years + 1
            cve_health = latest_source_run(connection, "CVE_LIST_LAB") if archive_enabled else None
            cve_download = archive_download_status(connection)
            cve_modules = connection.execute(text("""
                SELECT count(*) FILTER (WHERE s.enabled) AS enabled,
                    count(*) FILTER (WHERE s.enabled AND (NOT s.ready OR
                        (:automatic AND (d.git_commit IS NULL OR d.git_cache IS NULL OR
                         s.archive_git_commit IS DISTINCT FROM d.git_commit OR
                         s.archive_git_cache IS DISTINCT FROM d.git_cache OR
                         s.archive_cutoff_year IS DISTINCT FROM :cutoff)) OR
                        (:hybrid AND (s.archive_cutoff_year IS DISTINCT FROM :cutoff OR
                            s.archive_product_generation IS DISTINCT FROM p.generation)))) AS pending
                FROM cve_selection s LEFT JOIN cve_archive_download d ON d.singleton
                LEFT JOIN vendor_product_settings p USING(vendor)
                WHERE s.vendor=ANY(:vendors)
            """), {"vendors": sorted(cvelist.VENDORS if cve_lab else ARCHIVE),
                   "automatic": archive_auto_configured(), "cutoff": cutoff_year, "hybrid": not cve_lab}
            ).one() if archive_enabled else None
            cve_complete = connection.scalar(select(func.max(IngestionRun.completed_at)).where(
                IngestionRun.source == "CVE_LIST_LAB", IngestionRun.status == "COMPLETE",
            )) if archive_enabled else None
            cve_source_health = {
                "coverage": "CVE_LIST_LAB", "latest_run": cve_health,
                "last_complete_sync": cve_complete,
                "enabled_modules": cve_modules.enabled if cve_modules else 0,
                "pending_modules": cve_modules.pending if cve_modules else 0,
                **({"download": cve_download} if cve_download is not None else {}),
            }
            source_health = latest_source_run(connection, "FORTINET_CURRENT_RSS")
            if source_health is not None:
                source_health.pop("pending_count")
            last_complete_sync = last_complete_fortinet_sync(connection)
            cisco_health = latest_source_run(connection, "CISCO_IOS_XE")
            last_complete_cisco = last_complete_cisco_sync(connection)
            historical_coverage = fortinet_history_coverage(connection)
            fortinet_history_latest = historical_coverage["latest"] if historical_coverage else None
            if (isinstance(fortinet_history_latest, dict)
                    and (fortinet_history_latest.get("history_cutoff") not in (None, f"{cutoff_year}-01-01")
                         or (fortinet_history_latest.get("product_generation") or 0)
                         != policies["fortinet"].generation)):
                fortinet_history_latest = {"status": "PENDING", "history_cutoff": f"{cutoff_year}-01-01"}
            cisco_history_latest = cisco_health
            if cisco_health and (cisco_health.get("history_cutoff_year") not in (None, cutoff_year)
                    or (cisco_health.get("product_generation") or 0) != policies["cisco"].generation):
                cisco_history_latest = {"status": "PENDING", "history_cutoff_year": cutoff_year}
            detailed: dict[str, dict[str, object]] = {}
            if source_details and not cve_lab:
                from beacon.msrc import coverage_status

                retained_counts = dict(connection.execute(select(Advisory.vendor, func.count()).group_by(
                    Advisory.vendor)).tuples().all())
                for vendor in NATIVE:
                    enabled = native_modules.get(vendor, False)
                    available = native_available() and (vendor != "microsoft" or microsoft_available())
                    detailed[vendor] = {
                        "retained": retained_counts.get(vendor, 0), "module_enabled": enabled,
                        "deployment_available": available, "catalogs": native_catalogs(
                            vendor, policies[vendor], enabled=enabled, available=available),
                    }
                current_msrc = latest_source_run(connection, "MSRC")
                checked, total = coverage_status(connection)
                if current_msrc is not None:
                    current_msrc["pending_count"] = max(total - checked, 0)
                msrc_success = connection.scalar(select(func.max(IngestionRun.completed_at)).where(
                    IngestionRun.source == "MSRC", IngestionRun.status == "COMPLETE",
                    IngestionRun.coverage_details["month"].as_string() != "INDEX"))
                index_run = latest_source_run(connection, "MSRC_INDEX")
                detailed["microsoft"].update({
                    "latest_run": current_msrc, "last_complete_sync": msrc_success,
                    "history": {"mode": "msrc", "enabled": native_modules.get("microsoft", False),
                                "years": configured_years, "confirmed_months": checked, "known_months": total,
                                "latest": current_msrc},
                    "index_failed": bool(index_run and index_run["status"] == "FAILED"),
                })
                if archive_configured():
                    for row in archive_module_rows(connection, PUBLIC):
                        vendor = str(row["vendor"])
                        direct = vendor in DIRECT
                        source = vendor.upper() + "_NATIVE" if direct else "CVE_LIST_LAB"
                        run = latest_source_run(connection, source, vendor=vendor)
                        if (run and not direct and archive_auto_configured()
                                and "shared_parse_failures" not in run):
                            run["shared_parse_failures"] = run.get("failure_count", 0)
                        completed = connection.scalar(select(func.max(IngestionRun.completed_at)).where(
                            IngestionRun.source == source, IngestionRun.status == "COMPLETE",
                            IngestionRun.coverage_details["vendor"].as_string() == vendor))
                        detailed[vendor] = dict(row, module_enabled=row["enabled"], latest_run=run,
                            last_complete_sync=completed, download=None if direct else cve_download,
                            history={
                                "mode": "direct" if direct else "archive", "enabled": row["enabled"],
                                "years": configured_years,
                                "latest": run, "available": row["available"], "ready": row["ready"],
                                "parse_failures": row["archive_parse_failures"],
                                "missing_records": row["archive_missing_count"],
                            })
                    detailed["cvelist"] = {"shared_download": True, "download": cve_download,
                        "enabled_modules": cve_modules.enabled if cve_modules else 0,
                        "pending_modules": 0}
            scope_review = current_scope_review(connection)
            ranked = select(
                AdvisoryRevision.vendor_advisory_id.label("advisory_id"),
                AdvisoryRevision.content_sha256.label("revision_sha256"),
                func.row_number().over(
                    partition_by=AdvisoryRevision.vendor_advisory_id,
                    order_by=advisory_revision_order(),
                ).label("revision_rank"),
            ).where(AdvisoryRevision.vendor == "fortinet").subquery()
            latest = select(ranked.c.advisory_id, ranked.c.revision_sha256).where(
                ranked.c.revision_rank == 1).subquery()
            description_counts = connection.execute(select(
                func.count().label("total"),
                func.count(AdvisoryDescription.content_sha256).label("available"),
            ).select_from(latest.outerjoin(AdvisoryDescription,
                (AdvisoryDescription.vendor == "fortinet")
                & (AdvisoryDescription.vendor_advisory_id == latest.c.advisory_id)
                & (AdvisoryDescription.revision_sha256 == latest.c.revision_sha256),
            ))).one()
            lifecycle_access = connection.execute(text(
                "SELECT has_column_privilege(current_user, 'sites', 'retired_at', 'UPDATE') "
                "AND has_column_privilege(current_user, 'sites', 'name', 'UPDATE'), "
                "has_table_privilege(current_user, 'sites', 'DELETE') "
                "AND has_table_privilege(current_user, 'assets', 'DELETE')"
            )).one()
        return {
            "tenant_id": scope.tenant_id,
            "name": name,
            "can_create_site": scope.role in {"admin", "analyst"}
            or "customers_write" in (principal.feature_permissions or ()),
            "can_manage_sites": (
                scope.role in {"admin", "analyst"}
                or "customers_write" in (principal.feature_permissions or ())
            )
            and bool(lifecycle_access[0]),
            "can_remove_inventory": scope.role == "admin" and bool(lifecycle_access[1]),
            "can_assign_team": scope.role in {"admin", "analyst"}
            or "devices_write" in (principal.feature_permissions or ()),
            "running_build_revision": running_revision(),
            "technician_workqueue": True,
            "approved_workqueue": True,
            "coverage": "CURRENT_RSS_ONLY",
            "applicability_limit": "NO_NEGATIVE_SAFETY_VERDICTS",
            "source_health": source_health,
            "last_complete_sync": last_complete_sync,
            "fortinet_history": historical_coverage,
            "fortinet_history_enabled": {"1": True, "0": False}.get(
                os.environ.get("BEACON_RUNTIME_FORTINET_HISTORY_ENABLED", "")
            ),
            "fortinet_history_years": configured_years,
            "fortinet_scope_review": scope_review,
            **({"cve_list_lab": True} if cve_lab else {}),
            "vendor_modules": not cve_lab,
            "archive_modules": archive_configured(),
            **({"source_details_by_vendor": detailed} if detailed else {}),
            "source_health_by_vendor": ({
                "cvelist": cve_source_health,
            } if cve_lab else {
                **({"cvelist": cve_source_health} if archive_enabled else {}),
                "fortinet": {
                    "coverage": "CURRENT_RSS_ONLY",
                    "module_enabled": native_modules.get("fortinet", False),
                    "deployment_available": native_available(),
                    "latest_run": source_health,
                    "last_complete_sync": last_complete_sync,
                    "history": {
                        "mode": "separate",
                        "enabled": {"1": True, "0": False}.get(
                            os.environ.get("BEACON_RUNTIME_FORTINET_HISTORY_ENABLED", "")
                        ),
                        "years": configured_years,
                        "latest": fortinet_history_latest,
                    },
                },
                "cisco": {
                    "coverage": "CISCO_INCREMENTAL_CHANGES",
                    "module_enabled": native_modules.get("cisco", False),
                    "deployment_available": native_available(),
                    "latest_run": cisco_health,
                    "last_complete_sync": last_complete_cisco,
                    "history": {
                        "mode": "combined",
                        "enabled": True,
                        "years": configured_years,
                        "latest": cisco_history_latest,
                    },
                },
            }),
            "advisory_description_coverage": {
                "available": description_counts.available,
                "total": description_counts.total,
            },
        }

    @app.get("/api/findings")
    def findings(
        request: Request,
        limit: int = Query(default=100, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=10_000),
        site_id: UUID | None = None,
        asset_id: UUID | None = None,
        match_state: str | None = Query(default=None, max_length=20),
        vendor: str | None = Query(default=None, max_length=40),
        product: str | None = Query(default=None, max_length=80),
        site_ids: list[UUID] | None = Query(default=None, max_length=25),
        software: list[str] | None = Query(default=None, max_length=500),
        advisory_id: str | None = Query(default=None, max_length=100),
        decision: str | None = Query(default=None, max_length=8),
        uncertain_only: bool = False,
        team_scope: str | None = Query(default=None, max_length=120),
    ) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        try:
            items = list_findings(engine, principal, tenant_id, limit, offset, site_id,
                                  match_state, vendor, product, asset_id, advisory_id, decision,
                                  software=_software_pairs(software), uncertain_only=uncertain_only,
                                  team_scope=team_scope, site_ids=tuple(site_ids or ()),
                                  include_assignment=True, servers=server_area(request))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_FINDING_FILTER"}) from exc
        return {"items": items}

    @app.get("/api/findings/action-notices")
    def findings_action_notices(
        request: Request,
        site_id: UUID | None = None,
        team_scope: str | None = Query(default=None, max_length=120),
        customer: str | None = Query(default=None, max_length=120),
    ) -> dict[str, object]:
        principal, tenant = request_scope(request)
        try:
            return action_notices(engine, principal, tenant, site_id, team_scope, customer,
                                  servers=server_area(request))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_ACTION_NOTICE_FILTER"}) from exc

    @app.get("/api/findings/technician-items")
    def technician_items(
        request: Request,
        queue: Literal["verification", "handled"],
        asset_id: UUID | None = None,
        site_id: UUID | None = None,
        site_ids: list[UUID] | None = Query(default=None, max_length=25),
        team_scope: str | None = Query(default=None, max_length=120),
        customer: str | None = Query(default=None, max_length=120),
        search: str = Query(default="", max_length=120),
        vendor: str = Query(default="", max_length=40),
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=10_000),
    ) -> dict[str, object]:
        principal, tenant = request_scope(request)
        try:
            return technician_work_items(
                engine, principal, tenant, queue, site_id, team_scope, customer,
                search=search, vendor=vendor, limit=limit, offset=offset, asset_id=asset_id,
                site_ids=tuple(site_ids or ()), servers=server_area(request),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_TECHNICIAN_FILTER"}) from exc

    def server_area(request: Request) -> bool:
        return request.query_params.get("area") == "servers"

    def microsoft_available() -> bool:
        return os.environ.get("BEACON_MSRC_SYNC_AVAILABLE", "1") == "1"

    @app.get("/api/vendor-catalogs")
    def vendor_catalogs(request: Request) -> dict[str, object]:
        principal, tenant = request_scope(request)
        if not archive_catalog_visible():
            return {"items": []}
        with engine.begin() as conn:
            authorize(conn, principal, tenant)
            rows = conn.execute(text("""
                SELECT vendor,state,success_at,payload
                FROM vendor_catalog_snapshots WHERE payload IS NOT NULL
            """)).mappings().all()
        return {"items": [dict(row) for row in rows]}

    def archive_module_rows(conn: Connection, vendors: frozenset[str]) -> list[dict[str, object]]:
        rows = conn.execute(text("""
                    SELECT s.vendor,s.enabled,s.available,
                        CASE WHEN s.vendor=ANY(:direct) THEN s.ready
                            AND s.archive_cutoff_year IS NOT DISTINCT FROM :cutoff
                            AND s.archive_product_generation IS NOT DISTINCT FROM p.generation
                            WHEN :automatic THEN s.ready AND d.git_commit IS NOT NULL
                            AND d.git_cache IS NOT NULL
                            AND s.archive_git_commit IS NOT DISTINCT FROM d.git_commit
                            AND s.archive_git_cache IS NOT DISTINCT FROM d.git_cache
                            AND s.archive_cutoff_year IS NOT DISTINCT FROM :cutoff
                            AND s.archive_product_generation IS NOT DISTINCT FROM p.generation
                            ELSE s.ready AND (NOT :hybrid OR
                                (s.archive_cutoff_year IS NOT DISTINCT FROM :cutoff AND
                                 s.archive_product_generation IS NOT DISTINCT FROM p.generation))
                            END AS ready,
                        CASE WHEN NOT s.enabled THEN 'paused'
                             WHEN c.product_generation IS DISTINCT FROM p.generation
                             THEN 'pending' ELSE c.state END AS catalog_state,
                        CASE WHEN :automatic THEN 0
                            ELSE coalesce(s.archive_baseline_failures,0)+coalesce(s.archive_delta_failures,0)
                            END AS archive_parse_failures,
                        jsonb_array_length(s.archive_git_missing_ids) AS archive_missing_count,
                        s.archive_git_commit AS indexed_git_commit,
                        c.success_at AS catalog_success_at,
                        c.payload->>'lifecycle_refresh_state' AS lifecycle_refresh_state,
                        jsonb_array_length(c.payload->'models') AS model_count,
                        jsonb_array_length(c.payload->'releases') AS release_count,
                        (SELECT count(*) FROM jsonb_array_elements(c.payload->'models') m
                         WHERE m->>'compatibility_known'='true') AS compatibility_count,
                        (SELECT count(*) FROM jsonb_array_elements(c.payload->'models') m
                         WHERE m ? 'end_of_support' OR m ? 'hardware_eol' OR m ? 'hardware_eos'
                           OR m->>'vendor_lifecycle' IN ('legacy','vintage')) AS lifecycle_count,
                        (SELECT count(*) FROM jsonb_array_elements(c.payload->'models') m
                         WHERE m->>'vendor_eol'='true') AS vendor_eol_count,
                        jsonb_array_length(c.payload->'unresolved_model_groups') AS unresolved_groups,
                        (SELECT count(DISTINCT r.vendor_advisory_id)
                        FROM advisory_revisions r WHERE r.vendor=s.vendor
                        AND (s.vendor=ANY(:direct) OR
                            r.source_url LIKE 'https://www.cve.org/CVERecord?id=%')) AS retained
                    FROM cve_selection s LEFT JOIN vendor_catalog_snapshots c USING(vendor)
                    LEFT JOIN vendor_product_settings p USING(vendor)
                    LEFT JOIN cve_archive_download d ON d.singleton
                    WHERE s.vendor=ANY(:vendors) ORDER BY s.vendor
                """), {"vendors": sorted(vendors), "direct": sorted(DIRECT),
                       "automatic": archive_auto_configured(),
                       "cutoff": history_cutoff_year(conn), "hybrid": archive_configured()}).mappings().all()
        items = []
        for row in rows:
            vendor = row["vendor"]
            direct = vendor in DIRECT
            info = dict(row, source_kind="direct" if direct else "cvelist",
                        deployment_available=archive_available())
            if vendor in PUBLIC:
                selected = product_policy(conn, vendor)
                info["catalog_supported"] = any(
                    catalog_kind(vendor, product) != "none" and selected.catalog_includes(vendor, product)
                    for product in VENDOR_PRODUCTS[vendor])
            if direct:
                source = vendor.upper() + "_NATIVE"
                info["latest_run"] = latest_source_run(conn, source, vendor=vendor)
                info["last_complete_sync"] = conn.scalar(select(func.max(IngestionRun.completed_at)).where(
                    IngestionRun.source == source, IngestionRun.status == "COMPLETE"))
            items.append(info)
        return items

    @app.post("/api/sources/cve-archive/resync", status_code=202)
    def request_archive_resync(request: Request) -> dict[str, object]:
        principal, tenant = request_scope(request, write=True)
        from beacon.audit import record_audit
        from beacon.directory_admin import directory_role

        if isinstance(settings, ApiSettings):
            installation_tenant = settings.tenant_id
        elif isinstance(settings.oidc, LocalAuthSettings):
            installation_tenant = settings.oidc.customer_tenant_id
        else:
            installation_tenant = settings.oidc.default_workspace_id or tenant
        with engine.begin() as conn:
            if directory_role(conn, principal, lock=True) != "admin":
                raise PermissionError("Operator required")
            authorize(conn, principal, installation_tenant, write=True)
            if not archive_auto_configured() or not archive_available():
                raise HTTPException(409, detail={"code": "CVE_ARCHIVE_UNAVAILABLE"})
            if not conn.scalar(text("SELECT EXISTS (SELECT FROM cve_selection WHERE enabled "
                                    "AND vendor=ANY(:vendors))"), {"vendors": sorted(ARCHIVE)}):
                raise HTTPException(409, detail={"code": "CVE_ARCHIVE_PAUSED"})
            # Idempotently coalesce duplicate requests; the worker reads the
            # durable counter and acknowledges only after a verified full fetch.
            pending = conn.execute(text("""
                SELECT recovery_requested, recovery_completed FROM cve_archive_download
                WHERE singleton FOR UPDATE
            """)).one()
            counter = pending.recovery_requested
            if counter == pending.recovery_completed:
                counter += 1
                conn.execute(text("UPDATE cve_archive_download "
                                  "SET recovery_requested=:counter WHERE singleton"), {"counter": counter})
                record_audit(conn, installation_tenant, principal.id, "CVE_ARCHIVE_RESYNC_REQUESTED",
                             archive_recovery_audit_id())
        return {"queued": True, "request": counter}

    @app.get("/api/sources/history")
    def source_history_settings(request: Request) -> dict[str, object]:
        principal, tenant = request_scope(request)
        with engine.begin() as conn:
            authorize(conn, principal, tenant)
            years = history_years(conn)
        return {"years": years, "can_manage": can_manage_source_sync(principal),
                "cutoff_year": datetime.now(UTC).year - years + 1}

    @app.put("/api/sources/history/{years}")
    def configure_source_history(request: Request, years: Literal["1", "2", "3"]) -> dict[str, object]:
        principal, tenant = request_scope(request, write=True)
        from beacon.audit import record_audit
        from beacon.directory_admin import directory_role

        if isinstance(settings, ApiSettings):
            installation_tenant = settings.tenant_id
        elif isinstance(settings.oidc, LocalAuthSettings):
            installation_tenant = settings.oidc.customer_tenant_id
        else:
            installation_tenant = settings.oidc.default_workspace_id or tenant
        value = int(years)
        with engine.begin() as conn:
            if directory_role(conn, principal, lock=True) != "admin":
                raise PermissionError("Operator required")
            authorize(conn, principal, installation_tenant, write=True)
            conn.execute(text("SELECT years FROM source_history_settings WHERE singleton FOR UPDATE"))
            before = history_years(conn)
            conn.execute(text("UPDATE source_history_settings SET years=:years WHERE singleton"),
                         {"years": value})
            if before != value:
                record_audit(conn, installation_tenant, principal.id, "ADVISORY_HISTORY_CHANGED",
                             history_audit_id(value))
        return {"years": value, "can_manage": True, "cutoff_year": datetime.now(UTC).year - value + 1}

    @app.get("/api/vendor-modules")

    def vendor_modules(request: Request) -> dict[str, object]:
        principal, tenant = request_scope(request)
        from beacon.directory_admin import directory_role
        from beacon.software_identity import inventory_vendor

        # Use a single database snapshot across authorized workspaces and the
        # saved policy, rather than count a moving device twice (or not at all).
        with engine.connect().execution_options(isolation_level="REPEATABLE READ") as conn, conn.begin():
            authorize(conn, principal, tenant)
            manage = directory_role(conn, principal, lock=True) == "admin"
            rows = conn.execute(text("""
                SELECT n.vendor,n.enabled,
                    (SELECT count(*) FROM advisories a WHERE a.vendor=n.vendor) AS retained
                FROM native_vendor_modules n ORDER BY n.vendor
            """)).mappings().all()
            items: list[dict[str, object]] = [
                dict(row, source_kind="native", ready=row["enabled"], available=None,
                     deployment_available=native_available()
                     and (row["vendor"] != "microsoft" or microsoft_available()))
                for row in rows
            ]
            if archive_configured():
                items.extend(archive_module_rows(conn, PUBLIC))
            download = archive_download_status(conn)
            policies = all_policies(conn)
            # Installation-wide choice, scoped warning: only existing authorized inventory is counted.
            # Do not expose customer names, device identities or unrecognized raw labels.
            inventory_counts = {v: dict.fromkeys(products, 0) for v, products in VENDOR_PRODUCTS.items()}
            unknown_counts = dict.fromkeys(VENDOR_PRODUCTS, 0)
            complete = False
            if manage:
                seen_workspaces: set[UUID] = set()
                for offset in range(0, 10_001, 100):
                    page = msp_workspaces(engine, principal, 100, offset, connection=conn)
                    workspaces = cast(list[dict[str, object]], page["items"])
                    for workspace in workspaces:
                        workspace_id = cast(UUID, workspace["id"])
                        if workspace_id in seen_workspaces:
                            # A moving directory page cannot yield an exact inventory snapshot.
                            break
                        seen_workspaces.add(workspace_id)
                        authorize(conn, principal, workspace_id)
                        for raw_vendor, raw_product, count in conn.execute(text("""
                            SELECT vendor,product,count(*) FROM assets WHERE retired_at IS NULL
                            AND tenant_id=:workspace_id GROUP BY vendor,product
                        """), {"workspace_id": workspace_id}):
                            vendor_key = inventory_vendor(raw_vendor)
                            if vendor_key not in VENDOR_PRODUCTS:
                                continue
                            product_key = canonical(vendor_key, raw_product)
                            if product_key in inventory_counts[vendor_key]:
                                inventory_counts[vendor_key][product_key] += count
                            else:
                                unknown_counts[vendor_key] += count
                    else:
                        if not page["has_more"]:
                            complete = True
                            break
                        continue
                    break
            for item in items:
                vendor = str(item["vendor"])
                selection = policies[vendor]
                if vendor in NATIVE:
                    item["catalogs"] = native_catalogs(vendor, selection, enabled=bool(item["enabled"]),
                                                       available=bool(item["deployment_available"]))
                item["products"] = [
                    {"id": key, "name": label, "catalog": kind != "none", "catalog_kind": kind}
                    for key, label in VENDOR_PRODUCTS[vendor].items()
                    for kind in (catalog_kind(vendor, key),)
                ]
                item["selected_products"] = None if selection.products is None else sorted(selection.products)
                item["excluded_products"] = sorted(selection.excluded or ())
                item["product_generation"] = selection.generation
                if manage:
                    # No raw identities or per-customer counts leave the server.
                    item["product_inventory_counts"] = inventory_counts[vendor] if complete else None
                    item["excluded_inventory"] = (sum(
                        count for product, count in inventory_counts[vendor].items()
                        if selection.products is not None and product not in selection.products
                    ) if complete else None)
                    item["unrecognized_inventory"] = unknown_counts[vendor] if complete else None
                else:
                    # Preserve the old viewer shape, without exposing inventory counts.
                    item["excluded_inventory"] = item["unrecognized_inventory"] = 0
        return {"items": items, "can_manage": manage,
                **({"archive_status": download} if download is not None else {})}

    @app.put("/api/vendor-modules/{vendor}/products")
    def configure_vendor_products(request: Request, vendor: str,
                                  body: dict[str, list[str] | None]) -> dict[str, object]:
        principal, tenant = request_scope(request, write=True)
        from beacon.audit import record_audit
        from beacon.directory_admin import directory_role

        if vendor not in NATIVE and not (archive_configured() and vendor in PUBLIC):
            raise HTTPException(404)
        if set(body) not in ({"products"}, {"products", "excluded_products"}):
            raise HTTPException(422, detail={"code": "INVALID_PRODUCTS"})
        try:
            wanted = validate_products(vendor, body["products"])
            excluded = validate_products(vendor, body.get("excluded_products"))
            if excluded and (wanted is not None or len(excluded) == len(VENDOR_PRODUCTS[vendor])):
                raise ValueError("Conflicting or empty selection")
        except ValueError:
            raise HTTPException(422, detail={"code": "INVALID_PRODUCTS"}) from None
        if isinstance(settings, ApiSettings):
            installation_tenant = settings.tenant_id
        elif isinstance(settings.oidc, LocalAuthSettings):
            installation_tenant = settings.oidc.customer_tenant_id
        else:
            installation_tenant = settings.oidc.default_workspace_id or tenant
        with engine.begin() as conn:
            if directory_role(conn, principal, lock=True) != "admin":
                raise PermissionError("Operator required")
            authorize(conn, principal, installation_tenant, write=True)
            row = conn.execute(text(
                "SELECT products,excluded_products,generation FROM vendor_product_settings "
                "WHERE vendor=:vendor FOR UPDATE"
            ), {"vendor": vendor}).one()
            if row.products != wanted or row.excluded_products != excluded:
                conn.execute(text("UPDATE vendor_product_settings SET products=:products, "
                                  "excluded_products=:excluded, "
                                  "generation=generation+1 "
                                  "WHERE vendor=:vendor"),
                             {"vendor": vendor, "products": wanted, "excluded": excluded})
                record_audit(conn, installation_tenant, principal.id, "VENDOR_PRODUCTS_CHANGED",
                             module_audit_id(vendor))
        if vendor in NATIVE:
            publish_if_configured(engine)
        if excluded:
            return {"selected_products": sorted(VENDOR_PRODUCTS[vendor].keys() - set(excluded)),
                    "excluded_products": excluded}
        return {"selected_products": wanted}

    def configure_archive_module(conn: Connection, vendor: str, enabled: bool) -> None:
        if not conn.execute(text("""
            UPDATE cve_selection SET enabled=:enabled,
                ready=CASE WHEN enabled=:enabled THEN ready ELSE false END
            WHERE vendor=:vendor
        """), {"enabled": enabled, "vendor": vendor}).rowcount:
            raise HTTPException(404)

    @app.put("/api/vendor-modules/{vendor}/{state}")
    def configure_vendor_module(request: Request, vendor: str,
                                state: Literal["enabled", "disabled"]) -> dict[str, bool]:
        principal, tenant = request_scope(request, write=True)
        from beacon.audit import record_audit
        from beacon.directory_admin import directory_role

        enabled = state == "enabled"
        if isinstance(settings, ApiSettings):
            installation_tenant = settings.tenant_id
        elif isinstance(settings.oidc, LocalAuthSettings):
            installation_tenant = settings.oidc.customer_tenant_id
        else:
            installation_tenant = settings.oidc.default_workspace_id or tenant
        with engine.begin() as conn:
            if directory_role(conn, principal, lock=True) != "admin":
                raise PermissionError("Operator required")
            authorize(conn, principal, installation_tenant, write=True)
            if vendor in NATIVE:
                before = conn.scalar(
                    text("SELECT enabled FROM native_vendor_modules WHERE vendor=:vendor FOR UPDATE"),
                    {"vendor": vendor},
                )
                if before is None:
                    raise HTTPException(404)
                conn.execute(text("""
                    UPDATE native_vendor_modules SET enabled=:enabled WHERE vendor=:vendor
                """), {"enabled": enabled, "vendor": vendor})
            elif archive_configured() and vendor in PUBLIC:
                before = conn.scalar(
                    text("SELECT enabled FROM cve_selection WHERE vendor=:vendor FOR UPDATE"),
                    {"vendor": vendor},
                )
                configure_archive_module(conn, vendor, enabled)
            else:
                raise HTTPException(404)
            if before != enabled:
                record_audit(
                    conn, installation_tenant, principal.id,
                    "VENDOR_MODULE_ENABLED" if enabled else "VENDOR_MODULE_DISABLED", module_audit_id(vendor),
                )
        if vendor in NATIVE:
            publish_if_configured(engine)
        return {"enabled": enabled}

    if os.environ.get("BEACON_CVE_LIST_LAB") == "1":
        @app.get("/api/sources/cvelist")
        def cve_selection(request: Request) -> dict[str, object]:
            principal, tenant = request_scope(request)
            with engine.begin() as conn:
                authorize(conn, principal, tenant)
                rows = archive_module_rows(conn, frozenset(cvelist.VENDORS))
            return {"items": rows, "can_manage": can_manage_source_sync(principal)}

        @app.put("/api/sources/cvelist/{vendor}/{state}")
        def select_cve_vendor(request: Request, vendor: str,
                              state: Literal["enabled", "disabled"]) -> dict[str, bool]:
            require_source_sync_operator(request)
            enabled = state == "enabled"
            with engine.begin() as conn:
                configure_archive_module(conn, vendor, enabled)
            return {"enabled": enabled}

    @app.get("/api/sources/msrc")
    def msrc_status(request: Request) -> dict[str, object]:
        from sqlalchemy import text

        from beacon.msrc import coverage_status, latest_run

        principal, tenant = request_scope(request)
        with engine.begin() as conn:
            authorize(conn, principal, tenant)
            last = latest_run(conn)
            success = latest_run(conn, True)
            index = latest_run(conn, index=True)
            pending = conn.execute(text(
                "SELECT month, lease_until > now() AS running FROM msrc_requests"
            )).first()
            module_enabled = native_state(conn).get("microsoft", False)
            checked, total = coverage_status(conn)
        return {"can_manage": can_manage_source_sync(principal),
                "available": microsoft_available(), "automatic_enabled": module_enabled,
                "module_paused": not module_enabled,
                "queued": pending.month if pending else None,
                "running": bool(pending and pending.running),
                "finished": last.completed_at if last else None,
                "status": last.status if last else None,
                "month": last.coverage_details["month"] if last else None,
                "success": success.completed_at if success else None,
                "index_status": index.status if index else None,
                "index_checked": index.completed_at if index else None,
                "confirmed_months": checked, "known_months": total}

    @app.put("/api/sources/msrc/automatic/{state}")
    def msrc_automatic(request: Request, state: Literal["enabled", "disabled"]) -> dict[str, bool]:
        # Compatibility endpoint: it now changes the same audited vendor selection.
        require_source_sync_operator(request)
        if not microsoft_available():
            raise HTTPException(409, detail={"code": "MSRC_OFFLINE"})
        result = configure_vendor_module(request, "microsoft", state)
        return {"automatic_enabled": result["enabled"]}

    @app.post("/api/sources/msrc")
    def msrc_run(request: Request, month: str) -> dict[str, int]:
        from sqlalchemy import text

        require_source_sync_operator(request)
        if not microsoft_available():
            raise HTTPException(409, detail={"code": "MSRC_OFFLINE"})
        try:
            selected = date.fromisoformat(month + "-01")
        except ValueError as exc:
            raise HTTPException(422, detail={"code": "INVALID_MONTH"}) from exc
        if not date(2018, 10, 1) <= selected <= date.today():
            raise HTTPException(422, detail={"code": "INVALID_MONTH"})
        with engine.begin() as conn:
            if not native_state(conn).get("microsoft", False):
                raise HTTPException(409, detail={"code": "VENDOR_MODULE_PAUSED"})
            queued = conn.scalar(text(
                "INSERT INTO msrc_requests(month) VALUES (:month) ON CONFLICT DO NOTHING RETURNING month"
            ), {"month": selected.strftime("%Y-%b")})
        if not queued:
            raise HTTPException(409, detail={"code": "SYNC_ALREADY_QUEUED"})
        return {"queued": 1}

    @app.get("/api/msp/advisory-status")
    def status(
        request: Request, team_scope: str | None = Query(default=None, max_length=120),
        assessed_models: list[str] | None = Query(default=None, max_length=MODEL_SELECTION_LIMIT),
    ) -> dict[str, object]:
        principal, _ = request_scope(request)
        if "workspace_id" in request.query_params or "X-Beacon-Tenant" in request.headers:
            raise PermissionError("aggregate scope cannot select a customer")
        try:
            return advisory_status(engine, principal, team_scope, catalog_indices,
                                   servers=server_area(request), models=_model_identities(assessed_models))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_STATUS_SCOPE"}) from exc

    @app.get("/api/findings/overview")
    def findings_overview(
        request: Request, site_id: UUID | None = None,
        vendor: str | None = Query(default=None, max_length=40),
        product: str | None = Query(default=None, max_length=80),
        site_ids: list[UUID] | None = Query(default=None, max_length=25),
        software: list[str] | None = Query(default=None, max_length=500),
        include_unresolved: bool = False,
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=10_000),
        search: str | None = Query(default=None, max_length=120),
        severity: str | None = Query(default=None, max_length=10),
        group_by: str = Query(default="advisory", pattern="^(advisory|asset|remediation)$"),
        decision: str | None = Query(default=None, pattern="^(OPEN|COMPLETE)$"),
        sort: str = Query(default="severity",
                          pattern="^(priority|severity|affected|open|uncertain|published|updated)$"),
        direction: str = Query(default="desc", pattern="^(asc|desc)$"),
        uncertain_only: bool = False,
        asset_id: UUID | None = None,
        include_unassessed: bool = False,
        catalog_products: list[str] | None = Query(default=None, max_length=500),
        vendors: list[str] | None = Query(default=None, max_length=25),
        team_scope: str | None = Query(default=None, max_length=120),
        customer: str | None = Query(default=None, max_length=120),
        grouped_actions: bool = False,
        work_id: str | None = Query(default=None, max_length=64),
        work_offset: int = Query(default=0, ge=0, le=10_000),
        work_limit: int = Query(default=25, ge=1, le=100),
        work_device: UUID | None = None,
        work_member_offset: int = Query(default=0, ge=0, le=10_000),
        work_member_limit: int = Query(default=25, ge=1, le=100),
    ) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        try:
            return finding_overview(engine, principal, tenant_id, site_id, vendor,
                                    product, include_unresolved, limit, offset, search, severity,
                                    group_by=group_by, decision=decision, sort=sort, direction=direction,
                                    servers=server_area(request),
                                    uncertain_only=uncertain_only, asset_id=asset_id,
                                    software=_software_pairs(software),
                                    include_unassessed=include_unassessed,
                                    catalog_products=_software_pairs(catalog_products, product_maximum=120),
                                    team_scope=team_scope, customer=customer,
                                    grouped_actions=grouped_actions, work_id=work_id, work_offset=work_offset,
                                    work_device=work_device, work_member_offset=work_member_offset,
                                    work_limit=work_limit, work_member_limit=work_member_limit,
                                    site_ids=tuple(site_ids or ()), vendors=tuple(vendors or ()))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_OVERVIEW_FILTER"}) from exc

    @app.get("/api/internal-advisory-report")
    def internal_advisory_report_preview(
        request: Request,
        vendor: Literal["fortinet", "cisco", "microsoft", "juniper", "palo_alto", "ubiquiti",
                        "mikrotik", "hpe", "netgate"],
        advisory_id: str = Query(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9._-]+$"),
    ) -> dict[str, object]:
        from beacon.internal_advisory_report import AdvisoryReportTooLarge, internal_advisory_report

        principal, _ = request_scope(request)
        if (request.query_params.get("area") not in {None, "network", "servers"}
                or (vendor == "microsoft") != server_area(request)):
            raise HTTPException(422, detail={"code": "INVALID_REPORT_AREA"})
        try:
            return internal_advisory_report(engine, principal, vendor, advisory_id)
        except AdvisoryReportTooLarge as exc:
            raise HTTPException(413, detail={"code": "REPORT_TOO_LARGE"}) from exc
        except LookupError as exc:
            raise HTTPException(404, detail={"code": "ADVISORY_NOT_FOUND"}) from exc

    @app.get("/api/customers/{customer_id}/advisory-response")
    def customer_advisory_response(
        request: Request,
        customer_id: UUID,
        vendor: Literal["fortinet", "cisco", "microsoft", "juniper", "palo_alto", "ubiquiti",
                        "mikrotik", "hpe", "netgate"],
        advisory_id: str = Query(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9._-]+$"),
    ) -> Response:
        from beacon.internal_advisory_report import AdvisoryReportTooLarge, internal_advisory_report

        principal, _ = request_scope(request)
        if (request.query_params.get("area") not in {None, "network", "servers"}
                or (vendor == "microsoft") != server_area(request)):
            raise HTTPException(422, detail={"code": "INVALID_REPORT_AREA"})
        try:
            result = internal_advisory_report(engine, principal, vendor, advisory_id, customer_id=customer_id)
        except AdvisoryReportTooLarge as exc:
            raise HTTPException(413, detail={"code": "REPORT_TOO_LARGE"}) from exc
        except LookupError as exc:
            raise HTTPException(404, detail={"code": "ADVISORY_OR_CUSTOMER_NOT_FOUND"}) from exc
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    @app.get("/api/findings/export.csv")
    def findings_csv(request: Request, match_state: str | None = None,
                     site_id: UUID | None = None, vendor: str | None = None,
                     product: str | None = None, decision: str | None = None,
                     asset_id: UUID | None = None,
                     team_scope: str | None = Query(default=None, max_length=120)) -> Response:
        principal, tenant_id = request_scope(request)
        try:
            content = export_findings(engine, principal, tenant_id, match_state, site_id,
                                      vendor, product, decision, asset_id=asset_id, team_scope=team_scope,
                                      servers=server_area(request))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_FINDING_FILTER"}) from exc
        return Response(content=content, media_type="text/csv; charset=utf-8", headers={
            "Content-Disposition": 'attachment; filename="beacon-findings.csv"',
            "X-Content-Type-Options": "nosniff",
        })

    @app.get("/api/advisories")
    def advisories(request: Request, limit: int = Query(default=50, ge=1, le=500),
                   offset: int = Query(default=0, ge=0, le=10000),
                   include_asset_impact: bool = True,
                   site_id: UUID | None = None,
                   sort: str = Query(default="published", pattern="^(published|updated)$"),
                   direction: str = Query(default="desc", pattern="^(asc|desc)$")) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        if limit > 50 and (include_asset_impact or not server_area(request)):
            raise HTTPException(422, detail={"code": "INVALID_ADVISORY_LIMIT"})
        ranked = select(
            AdvisoryRevision.vendor.label("vendor"),
            AdvisoryRevision.vendor_advisory_id.label("advisory_id"),
            AdvisoryRevision.content_sha256.label("content_sha256"),
            AdvisoryRevision.source_url.label("source_url"),
            AdvisoryRevision.imported_at.label("imported_at"),
            AdvisoryRevision.published_date, AdvisoryRevision.updated_date,
            func.row_number().over(
                partition_by=(AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id),
                order_by=advisory_revision_order(),
            ).label("revision_rank"),
        ).where(or_(AdvisoryRevision.vendor.in_(
            ("microsoft",) if server_area(request) else ("fortinet", "cisco", "hpe", "netgate"),
        ), AdvisoryRevision.source_url.startswith(cvelist.SOURCE_PREFIX) if not server_area(request) else
            AdvisoryRevision.vendor == "microsoft")).subquery()
        date_column = ranked.c.published_date if sort == "published" else ranked.c.updated_date
        date_order = date_column.desc() if direction == "desc" else date_column.asc()
        with engine.begin() as connection:
            authorize(connection, principal, tenant_id)
            page = (select(
                ranked.c.vendor, ranked.c.advisory_id, ranked.c.content_sha256,
                ranked.c.source_url, ranked.c.imported_at, ranked.c.published_date, ranked.c.updated_date,
                ((ranked.c.vendor == "cisco") & ~has_product_scope(
                    ranked.c.vendor, ranked.c.advisory_id, ranked.c.content_sha256,
                )).label("product_scope_needs_review"),
            ).where(ranked.c.revision_rank == 1)
                .order_by(date_order.nulls_last(), ranked.c.vendor, ranked.c.advisory_id)
                .offset(offset).limit(limit + 1).subquery())
            # Fetch evidence only for the bounded page. Joining the immutable
            # revision key avoids expanding hundreds of three-column OR terms.
            page_date = page.c.published_date if sort == "published" else page.c.updated_date
            page_order = page_date.desc() if direction == "desc" else page_date.asc()
            rows = connection.execute(
                select(page, AdvisoryRevision.raw_evidence)
                .join(AdvisoryRevision, (AdvisoryRevision.vendor == page.c.vendor)
                      & (AdvisoryRevision.vendor_advisory_id == page.c.advisory_id)
                      & (AdvisoryRevision.content_sha256 == page.c.content_sha256))
                .order_by(page_order.nulls_last(), page.c.vendor, page.c.advisory_id)
            ).mappings().all()
            items = [{key: row[key] for key in page.c.keys()} for row in rows[:limit]]
            summaries: dict[tuple[str, str, str], dict[str, object]] = {}
            if items:
                for source in rows[:limit]:
                    key = (source["vendor"], source["advisory_id"], source["content_sha256"])
                    try:
                        if direct_vendor_evidence.is_source(source["vendor"], source["source_url"]):
                            doc = direct_vendor_evidence.read(source["vendor"], source["raw_evidence"],
                                source["source_url"], expected_digest=source["content_sha256"],
                                expected_id=source["advisory_id"])
                            info = direct_vendor_evidence.describe(source["vendor"], doc)
                            positives = direct_vendor_evidence.positive_map(source["vendor"], doc)
                            catalog_indices.put(key, CveIndex({}, positives))
                            if source["vendor"] == "hpe":
                                info["kev_cves"] = sorted(set().union(*positives.values()))
                            summaries[key] = info
                            continue
                        if cvelist.is_cvelist(source["source_url"]):
                            record = cvelist.parse(source["raw_evidence"], source["source_url"])
                            summaries[key] = cvelist.metadata(record, key[0])
                            catalog_indices.put(key, CveIndex.cvelist(record))
                            continue
                        if source["vendor"] in DIRECT:
                            summaries[key] = {"source_incomplete": True}
                            continue
                        if source["vendor"] == "microsoft":
                            from beacon.msrc import month_order
                            from beacon.windows import PRODUCTS, advisory_rating

                            doc = json.loads(source["raw_evidence"])
                            year, month = month_order(doc["month"])
                            products_ms = doc["products"]
                            severity_ms, score_ms = advisory_rating(doc)
                            summaries[key] = {
                                "title": doc["title"], "cves": [key[1]], "kev_cves": [key[1]],
                                "affected_products": [PRODUCTS[p] for p in products_ms
                                                      if products_ms[p]["statuses"] == ["Known Affected"]],
                                "advisory_severity": severity_ms,
                                "advisory_cvss_base_score": score_ms,
                                "product_scope_needs_review": bool(doc.get("ambiguous_months")),
                                "vendor_summary": f"MSRC {year:04d}-{month:02d} · "
                                                  + ", ".join(doc["components"]),
                            }
                            continue
                        if source["vendor"] == "cisco":
                            metadata = cisco_finding_metadata(source["raw_evidence"], key[1])
                            products, severity, score = cisco_catalog_ratings(metadata)
                            catalog_indices.put(key, CveIndex.cisco(metadata))
                            cves = sorted(set(metadata.cves.values()))
                            summaries[key] = {
                                "title": metadata.title, "cves": cves[:20], "kev_cves": cves,
                                "vendor_summary": metadata.summary, "affected_products": products,
                                "advisory_severity": severity, "advisory_cvss_base_score": score,
                                "source_incomplete": not metadata.entries,
                            }
                            continue
                        if source["source_url"].startswith(CVRF_URL_PREFIX):
                            cvrf = normalize_cvrf(source["raw_evidence"], source["source_url"])
                            cves = cvrf.cves()
                            catalog_indices.put(key, CveIndex.cvrf(cvrf))
                            summaries[key] = {
                                "title": cvrf.title, "cves": cves[:20], "kev_cves": cves,
                                "affected_products": cvrf.affected_products(),
                                "advisory_cvss_base_score": cvrf.base_score,
                                "ambiguous_base_score": cvrf.ambiguous_base_score,
                                "source_incomplete": not cvrf.vulnerabilities,
                            }
                            continue
                        parsed = normalize_csaf(source["raw_evidence"], source["source_url"])
                        entries = cast(list[dict[str, object]], parsed["entries"])
                        cves = sorted({cast(str, entry["cve"]) for entry in entries
                                       if isinstance(entry.get("cve"), str)})
                        severity = advisory_severity(entries)
                        common = common_cvss_rating(entries, severity)
                        catalog_indices.put(key, CveIndex.csaf(entries))
                        summaries[key] = {
                            "title": parsed["title"], "cves": cves,
                            "fortinet_affected_ranges": affected_ranges_by_vulnerability(entries),
                            "source_descriptions": reference_descriptions(
                                entries, source["advisory_id"]),
                            "csaf_note_summary": csaf_note_summary(entries),
                            "affected_products": affected_product_names(source["raw_evidence"], entries),
                            "advisory_severity": severity,
                            "advisory_cvss_base_score": advisory_cvss_base_score(entries, severity),
                            "advisory_cvss_rating": common,
                            "ambiguous_base_score": bool(len({entry.get("cve") for entry in entries}) > 1
                                                         and not common),
                            "source_incomplete": not entries,
                        }
                    except (ValueError, TypeError, UnicodeError, RecursionError):
                        summaries[key] = {}
            kev_matches = catalog_kev_matches(connection, (
                cve for summary in summaries.values()
                for cve in cast(list[str], summary.get("kev_cves", summary.get("cves", [])))
            )) if items else None
            for item in items:
                summary = summaries.get((item["vendor"], item["advisory_id"], item["content_sha256"]), {})
                item["title"] = summary.get("title")
                if "advisory_title_source" in summary:
                    item["advisory_title_source"] = summary["advisory_title_source"]
                item["vendor_summary"] = summary.get("vendor_summary")
                item["cves"] = summary.get("cves", [])
                kev_cves = cast(list[str], summary.get("kev_cves", item["cves"]))
                item["cisa_kev"] = None if kev_matches is None else not kev_matches.isdisjoint(kev_cves)
                item["fortinet_affected_ranges"] = summary.get("fortinet_affected_ranges")
                item["source_descriptions"] = summary.get("source_descriptions", [])
                item["affected_products"] = summary.get("affected_products", [])
                item["affected_product_facets"] = _advisory_product_facets(
                    cast(str, item["vendor"]), cast(list[str], item["affected_products"]),
                )
                item["advisory_severity"] = summary.get("advisory_severity")
                item["advisory_cvss_base_score"] = summary.get("advisory_cvss_base_score")
                if "advisory_cvss_rating" in summary:
                    item["advisory_cvss_rating"] = summary["advisory_cvss_rating"]
                item["source_incomplete"] = summary.get("source_incomplete", False)
                if "source_format" in summary:
                    item["source_format"] = summary["source_format"]
            rating_keys = {
                ("fortinet", cast(str, item["advisory_id"]),
                 cast(str, item["content_sha256"])) for item in items
                if item["vendor"] == "fortinet"
            }
            descriptions = descriptions_for_revisions(connection, rating_keys)
            ratings = ratings_for_revisions(connection, rating_keys, descriptions)
            for item in items:
                item["advisory_description"] = descriptions.get((
                    "fortinet", item["advisory_id"], item["content_sha256"]
                ))
                if item["vendor"] == "fortinet":
                    key = (item["vendor"], item["advisory_id"], item["content_sha256"])
                    description = ratings.get(key)
                    original_severity = cast(str | None, item["advisory_severity"])
                    original_score = cast(float | None, item["advisory_cvss_base_score"])
                    severity, score = complete_vendor_ratings(
                        original_severity, original_score, description,
                        ambiguous_score=bool(summaries.get(key, {}).get("ambiguous_base_score")),
                    )
                    item["advisory_severity"], item["advisory_cvss_base_score"] = severity, score
                    provenance = {}
                    for field, value, original in (
                        ("severity", severity, original_severity), ("cvss_base_score", score, original_score),
                    ):
                        if value is not None:
                            provenance[field] = (
                                {"source_url": description["source_url"], "sha256": description["sha256"]}
                                if original is None and description else
                                {"source_url": item["source_url"], "sha256": item["content_sha256"]}
                            )
                    item["advisory_rating_sources"] = provenance
                if (item["vendor"] == "fortinet" and not cvelist.is_cvelist(item["source_url"])
                    and not item["advisory_description"]
                    and not item["source_descriptions"]):
                    key = (item["vendor"], item["advisory_id"], item["content_sha256"])
                    item["vendor_summary"] = summaries.get(key, {}).get("csaf_note_summary")
        if not include_asset_impact:
            return {"items": items, "has_more": len(rows) > limit}
        for vendor in sorted({item["vendor"] for item in items}):
            vendor_items = [item for item in items if item["vendor"] == vendor]
            impact_result = finding_overview(
                engine, principal, tenant_id, site_id=site_id, vendor=vendor, servers=server_area(request),
                include_unresolved=True, limit=50,
                advisory_ids=frozenset(cast(str, item["advisory_id"]) for item in vendor_items),
            )
            impact_by_id = {cast(str, group["advisory_id"]): group
                            for group in cast(list[dict[str, object]], impact_result["items"])}
            for item in vendor_items:
                group = impact_by_id.get(cast(str, item["advisory_id"]))
                item["asset_impact"] = ({key: group[key] for key in (
                    "affected_assets", "unresolved_assets", "pending_recheck",
                    "no_product_status_assets", "not_affected_assets", "site_impact",
                )} if group else None)
        return {"items": items, "has_more": len(rows) > limit}

    @app.get("/api/advisories/{vendor}/{advisory_id}/revisions/{revision_sha256}")
    def advisory_revision(request: Request, vendor: str, advisory_id: str,
                          revision_sha256: str) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        with engine.begin() as connection:
            authorize(connection, principal, tenant_id)
            row = connection.execute(select(
                AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                AdvisoryRevision.content_sha256, AdvisoryRevision.source_url,
                AdvisoryRevision.parse_status, AdvisoryRevision.issues,
                AdvisoryRevision.imported_at, AdvisoryRevision.raw_evidence,
            ).where(
                AdvisoryRevision.vendor == vendor,
                AdvisoryRevision.vendor_advisory_id == advisory_id,
                AdvisoryRevision.content_sha256 == revision_sha256,
            )).mappings().one_or_none()
            if row is None:
                raise HTTPException(status_code=404, detail={"code": "REVISION_NOT_FOUND"})
            result = dict(row)
            result["advisory_description"] = descriptions_for_revisions(connection, {
                (vendor, advisory_id, revision_sha256),
            }).get((vendor, advisory_id, revision_sha256))
            raw = result.pop("raw_evidence")
            if direct_vendor_evidence.is_source(vendor, result["source_url"]):
                try:
                    doc = direct_vendor_evidence.read(vendor, raw, result["source_url"],
                        expected_digest=revision_sha256, expected_id=advisory_id)
                    result.update(direct_vendor_evidence.describe(vendor, doc))
                    scoped = (sorted(set().union(*direct_vendor_evidence.positive_map(vendor, doc).values()))
                              if vendor == "hpe" else list(doc.cves))
                    result["cisa_kev"] = advisory_kev(connection, raw, verified_cves=scoped)
                    result["first_epss"] = advisory_epss(connection, scoped)
                except direct_vendor_evidence.SOURCE_ERRORS:
                    result.update(source_incomplete=True,
                                  source_format=direct_vendor_evidence.FORMATS[vendor])
                result["source_descriptions"] = []
                result["advisory_facts"] = {"impacts": []}
                result["current_parser"] = {"revision": direct_vendor_evidence.matcher_revision(vendor),
                    "status": "INCOMPLETE", "issues": result["issues"], "issue_count": len(result["issues"]),
                    "issues_truncated": False}
                return result
            if cvelist.is_cvelist(result["source_url"]):
                record = cvelist.parse(raw, result["source_url"])
                result.update(cvelist.metadata(record, vendor))
                result["cisa_kev"] = advisory_kev(connection, raw, verified_cves=[record.cve])
                result["first_epss"] = advisory_epss(connection, [record.cve])
                result["source_descriptions"] = []
                result["advisory_facts"] = {"impacts": []}
                result["cvelist_solutions"] = [s["value"][:4000] for s in record.cna.get("solutions", [])
                    if isinstance(s, dict) and s.get("lang") == "en" and isinstance(s.get("value"), str)][:20]
                result["current_parser"] = {"revision": cvelist.CVE_MATCHER_REVISION,
                    "status": "INCOMPLETE", "issues": result["issues"], "issue_count": len(result["issues"]),
                    "issues_truncated": False}
                return result
            if vendor in DIRECT:
                result.update(source_incomplete=True)
                return result
            if vendor == "microsoft":
                from beacon.windows import advisory_facts as windows_facts

                doc = json.loads(raw)
                result["windows"] = doc
                result["title"] = doc["title"]
                result["cves"] = [advisory_id]
                result["source_format"] = "CVRF"
                result["advisory_facts"] = windows_facts(doc)
                result["cisa_kev"] = advisory_kev(connection, raw, verified_cves=[advisory_id])
                result["first_epss"] = advisory_epss(connection, result["cisa_kev"]["cves"])
                return result
            cvrf = None
            if vendor == "fortinet" and result["source_url"].startswith(CVRF_URL_PREFIX):
                try:
                    cvrf = normalize_cvrf(raw, result["source_url"])
                except ValueError:
                    pass
            result["cisa_kev"] = advisory_kev(connection, raw, verified_cves=cvrf.cves() if cvrf else None)
            result["first_epss"] = advisory_epss(connection, result["cisa_kev"]["cves"])
            issues = result["issues"]
            if isinstance(issues, list):
                result["issues"] = issues[:100]
                result["issues_truncated"] = len(issues) > 100
                result["imported_issue_count"] = len(issues)
            if vendor == "fortinet":
                try:
                    if cvrf is not None:
                        result["current_parser"] = {
                            "revision": FORTINET_PARSER_REVISION,
                            "status": "INCOMPLETE",
                            "issues": list(cvrf.issues[:100]),
                            "issue_count": len(cvrf.issues),
                            "issues_truncated": len(cvrf.issues) > 100,
                        }
                        result["title"] = cvrf.title
                        result["cves"] = cvrf.cves()
                        result["source_descriptions"] = []
                        result["fortinet_remediations"] = []
                        result["source_format"] = "CVRF"
                        return result
                    parsed = normalize_csaf(raw, result["source_url"])
                    current_issues = parsed["issues"]
                    if not isinstance(current_issues, list):
                        raise ValueError("invalid current issue list")
                    result["current_parser"] = {
                        "revision": FORTINET_PARSER_REVISION,
                        "status": "INCOMPLETE",
                        "issues": current_issues[:100],
                        "issue_count": len(current_issues),
                        "issues_truncated": len(current_issues) > 100,
                    }
                    result["title"] = parsed["title"]
                    entries = cast(list[dict[str, object]], parsed["entries"])
                    result["cves"] = sorted({cast(str, entry["cve"]) for entry in entries
                                             if isinstance(entry.get("cve"), str)})
                    result["source_descriptions"] = reference_descriptions(entries, advisory_id)
                    if not result["advisory_description"] and not result["source_descriptions"]:
                        result["vendor_summary"] = csaf_note_summary(entries)
                    result["fortinet_remediations"] = vendor_remediations(parsed)
                    result["fortinet_mitigations"] = vendor_remediations(
                        parsed, categories=("workaround", "mitigation"),
                    )
                    result["advisory_facts"] = advisory_facts(entries)
                    common = common_cvss_rating(entries, advisory_severity(entries))
                    if common:
                        result["advisory_cvss_rating"] = common
                    result["fortinet_affected_ranges"] = affected_ranges_by_vulnerability(entries)
                except (ValueError, TypeError, UnicodeError, RecursionError):
                    result["current_parser"] = {
                        "revision": FORTINET_PARSER_REVISION,
                        "status": "PARSE_FAILED", "issues": [], "issue_count": 0,
                        "issues_truncated": False,
                    }
                    result["title"] = None
                    result["cves"] = []
                    result["source_descriptions"] = []
                    result["fortinet_remediations"] = {"items": [], "incomplete": True}
            return result

    @app.get("/api/assets")
    def assets(
        request: Request,
        limit: int = Query(default=100, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=10_000),
        site_id: UUID | None = None,
        search: str = Query(default="", max_length=253),
        vendor: str = Query(default="", max_length=40),
        product: str = Query(default="", max_length=80),
        sort: str = Query(default="hostname", pattern="^(hostname|site|software|team)$"),
        direction: str = Query(default="asc", pattern="^(asc|desc)$"),
        team: str = Query(default="", max_length=120),
        retired: bool = False,
        include_retired: bool = False,
        include_assessment: bool = True,
        site_ids: list[UUID] | None = Query(default=None, max_length=25),
        vendors: list[str] | None = Query(default=None, max_length=25),
        software: list[str] | None = Query(default=None, max_length=25),
        external_id: str | None = Query(default=None, max_length=120),
        team_scope: str | None = Query(default=None, max_length=120),
    ) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        try:
            return list_asset_page(engine, principal, tenant_id, limit, offset, site_id,
                                   search, vendor, product, sort, direction, team, retired=retired,
                                   include_retired=include_retired,
                                   team_scope=team_scope, external_id=external_id,
                                   site_ids=tuple(site_ids or ()), vendors=tuple(vendors or ()),
                                   software=_software_pairs(software), include_assessment=include_assessment,
                                   servers=server_area(request))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_ASSET_FILTER"}) from exc

    @app.get("/api/settings/teams")
    def settings_teams(request: Request) -> dict[str, object]:
        principal, _ = request_scope(request)
        return list_registered_teams(engine, principal)

    @app.post("/api/settings/teams", status_code=201)
    def create_settings_team(request: Request, body: TeamCreateRequest) -> dict[str, str]:
        principal, _ = request_scope(request, write=True)
        try:
            return {"name": create_registered_team(engine, principal, body.name)}
        except DirectoryConflict as exc:
            raise HTTPException(status_code=409, detail={"code": str(exc)}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_TEAM_NAME"}) from exc

    @app.patch("/api/settings/teams")
    def rename_settings_team(request: Request, body: TeamRenameRequest) -> dict[str, str]:
        principal, _ = request_scope(request, write=True)
        try:
            return {"name": rename_registered_team(engine, principal, body.name, body.new_name)}
        except DirectoryConflict as exc:
            raise HTTPException(status_code=409, detail={"code": str(exc)}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "TEAM_NOT_REGISTERED"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_TEAM_NAME"}) from exc

    @app.delete("/api/settings/teams", status_code=204)
    def delete_settings_team(request: Request, body: TeamDeleteRequest) -> None:
        principal, _ = request_scope(request, write=True)
        try:
            delete_registered_team(engine, principal, body.name, body.confirmation)
        except DirectoryConflict as exc:
            raise HTTPException(status_code=409, detail={"code": str(exc)}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "TEAM_NOT_REGISTERED"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_TEAM_CONFIRMATION"}) from exc

    @app.get("/api/teams")
    def teams(request: Request, all_workspaces: bool = False) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        if all_workspaces:
            if "workspace_id" in request.query_params or "X-Beacon-Tenant" in request.headers:
                raise PermissionError("aggregate scope cannot select a customer")
            return workspace_teams(engine, principal)
        return list_team_scopes(engine, principal, tenant_id)

    @app.get("/api/assets/assignment-options")
    def asset_assignment_options(
        request: Request,
        field: Literal["customer", "team"],
        search: str = Query(default="", max_length=120),
    ) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        try:
            return list_asset_assignment_options(engine, principal, tenant_id, field, search=search)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_ASSIGNMENT_SEARCH"}) from exc

    @app.get("/api/assets/{asset_id}")
    def asset_detail(request: Request, asset_id: UUID) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        detail = get_asset_detail(engine, principal, tenant_id, asset_id)
        if detail is None:
            raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND"})
        return detail

    @app.patch("/api/assets/{asset_id}/team")
    def asset_team_update(request: Request, asset_id: UUID, body: AssetTeamRequest) -> dict[str, object]:
        principal, tenant_id = request_scope(request, write=True)
        try:
            update_asset_team(
                engine, principal, tenant_id, asset_id, body.expected_team, body.responsible_team,
            )
        except AssetConflict as exc:
            raise HTTPException(status_code=409, detail={"code": "STALE_ASSET_TEAM"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_ASSET_TEAM"}) from exc
        return {"responsible_team": body.responsible_team}

    @app.get("/api/sites")
    def sites(request: Request, selected_site_id: UUID | None = None,
              search: str = Query(default="", max_length=120)) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        try:
            return {"items": list_sites(engine, principal, tenant_id, selected_site_id, search=search)}
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_SITE_SEARCH"}) from exc

    @app.post("/api/sites", status_code=201)
    def site_create(request: Request, body: SiteRequest) -> dict[str, UUID]:
        principal, tenant_id = request_scope(request, write=True)
        try:
            site_id = create_site(engine, principal, tenant_id, body.name, body.site_code)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_SITE"}) from exc
        except IntegrityError as exc:
            constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
            code = "SITE_ID_EXISTS" if constraint == "uq_site_code_in_tenant" else "SITE_EXISTS"
            raise HTTPException(status_code=409, detail={"code": code}) from exc
        return {"id": site_id}

    @app.get("/api/customers/capabilities")
    def customer_capabilities(request: Request) -> dict[str, bool]:
        principal, _ = request_scope(request)
        if principal.feature_permissions is not None and "customers_write" in principal.feature_permissions:
            principal = replace(principal, required_feature_permissions=("customers_write",))
        return {"can_create": can_create_customer(engine, principal)}

    @app.post("/api/customers", status_code=201)
    def customer_create(request: Request, body: CustomerCreateRequest) -> dict[str, UUID]:
        principal, _ = request_scope(request, write=True)
        try:
            customer_id = create_customer(engine, principal, body.name, body.customer_code, body.cmdb_id)
        except IntegrityError as exc:
            raise HTTPException(409, detail={"code": "CUSTOMER_REFERENCE_EXISTS"}) from exc
        except ValueError as exc:
            raise HTTPException(422, detail={"code": str(exc)}) from exc
        return {"id": customer_id}

    @app.post("/api/customers/team/batch", status_code=204)
    def customer_team_batch(request: Request, body: CustomerTeamBatchRequest) -> Response:
        principal, _ = request_scope(request, write=True)
        try:
            change_customer_teams(
                engine, principal, [(item.customer_id, item.expected_team) for item in body.items], body.team,
            )
        except DirectoryConflict as exc:
            raise HTTPException(409, detail={"code": str(exc)}) from exc
        except LookupError as exc:
            raise HTTPException(404, detail={"code": "CUSTOMER_NOT_FOUND"}) from exc
        except ValueError as exc:
            raise HTTPException(422, detail={"code": str(exc)}) from exc
        return Response(status_code=204)

    @app.patch("/api/customers/{customer_id}", status_code=204)
    def customer_rename(request: Request, customer_id: UUID, body: CustomerRenameRequest) -> Response:
        principal, tenant_id = request_scope(request, write=True)
        if tenant_id != customer_id:
            raise PermissionError("customer scope mismatch")
        try:
            rename_customer(engine, principal, tenant_id, body.expected_name, body.name,
                            customer_code=body.customer_code, cmdb_id=body.cmdb_id,
                            change_identity=bool({"customer_code", "cmdb_id"} & body.model_fields_set),
                            responsible_team=body.responsible_team,
                            change_team="responsible_team" in body.model_fields_set)
        except IntegrityError as exc:
            raise HTTPException(409, detail={"code": "CUSTOMER_REFERENCE_EXISTS"}) from exc
        except DirectoryConflict as exc:
            raise HTTPException(409, detail={"code": str(exc)}) from exc
        except LookupError as exc:
            raise HTTPException(404, detail={"code": "CUSTOMER_NOT_FOUND"}) from exc
        except ValueError as exc:
            raise HTTPException(422, detail={"code": "INVALID_NAME"}) from exc
        return Response(status_code=204)

    @app.patch("/api/customers/{customer_id}/lifecycle", status_code=204)
    def customer_lifecycle(request: Request, customer_id: UUID, body: CustomerLifecycleRequest) -> Response:
        principal, tenant_id = request_scope(request, write=True)
        if tenant_id != customer_id:
            raise PermissionError("customer scope mismatch")
        if (body.action == "delete" and isinstance(settings, ProductionApiSettings)
            and isinstance(settings.oidc, LocalAuthSettings)
            and settings.oidc.is_default_customer(customer_id)):
            raise HTTPException(409, detail={"code": "DEFAULT_CUSTOMER"})
        if body.expected_retired_at is not None and body.expected_retired_at.utcoffset() is None:
            raise HTTPException(422, detail={"code": "INVALID_CONFIRMATION"})
        try:
            change_customer_lifecycle(
                engine, principal, tenant_id, body.action, body.expected_name, body.expected_retired_at,
            )
        except DirectoryConflict as exc:
            raise HTTPException(409, detail={"code": str(exc)}) from exc
        except LookupError as exc:
            raise HTTPException(404, detail={"code": "CUSTOMER_NOT_FOUND"}) from exc
        return Response(status_code=204)

    @app.patch("/api/sites/{site_id}", status_code=204)
    def site_change(request: Request, site_id: UUID, body: SiteChangeRequest) -> Response:
        principal, tenant_id = request_scope(request, write=True)
        try:
            supplied = {"site_code", "expected_site_code"} & body.model_fields_set
            if supplied and len(supplied) != 2:
                raise ValueError("site ID edits require expected and new values")
            code_change = (body.expected_site_code, body.site_code) if supplied else None
            change_site(engine, principal, tenant_id, site_id, body.action,
                        body.expected_name, body.expected_retired, body.name, site_code_change=code_change)
        except AssetConflict as exc:
            raise HTTPException(status_code=409, detail={"code": str(exc)}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "SITE_NOT_FOUND"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_SITE"}) from exc
        except IntegrityError as exc:
            constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
            code = "SITE_ID_EXISTS" if constraint == "uq_site_code_in_tenant" else "SITE_EXISTS"
            raise HTTPException(status_code=409, detail={"code": code}) from exc
        return Response(status_code=204)

    def remove_inventory(request: Request, kind: Literal["site", "asset"],
                         object_id: UUID, body: InventoryRemovalRequest) -> Response:
        principal, tenant_id = request_scope(request, write=True)
        try:
            remove_retired_inventory(engine, principal, tenant_id, kind, object_id,
                                     body.expected_retired_at, body.confirmed_name)
        except AssetConflict as exc:
            raise HTTPException(status_code=409, detail={"code": str(exc)}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "OBJECT_NOT_FOUND"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_CONFIRMATION"}) from exc
        except IntegrityError as exc:
            raise HTTPException(status_code=409, detail={"code": "HISTORY_OR_DEPENDENCIES"}) from exc
        return Response(status_code=204)

    @app.post("/api/sites/{site_id}/permanent-removal", status_code=204)
    def remove_site(request: Request, site_id: UUID, body: InventoryRemovalRequest) -> Response:
        return remove_inventory(request, "site", site_id, body)

    @app.post("/api/assets/{asset_id}/permanent-removal", status_code=204)
    def remove_asset(request: Request, asset_id: UUID, body: InventoryRemovalRequest) -> Response:
        return remove_inventory(request, "asset", asset_id, body)

    @app.get("/api/device-models")
    def device_models(
        request: Request,
        vendor: str = Query(min_length=1, max_length=40),
        family: str = Query(min_length=1, max_length=80),
        search: str = Query(default="", max_length=80),
    ) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        return list_models(engine, principal, tenant_id, model_scope(vendor, family), search)

    def write_model(
        request: Request, body: DeviceModelRequest, model_id: UUID | None = None,
        expected: str | None = None, confirm_device_count: int | None = None,
        expected_membership: str | None = None,
    ) -> dict[str, object]:
        principal, tenant_id = request_scope(request, write=True)
        scope = model_scope(body.vendor, body.family)
        if scope is None:
            raise HTTPException(status_code=422, detail={"code": "INVALID_MODEL_FAMILY"})
        try:
            return save_model(engine, principal, tenant_id, scope, body.name,
                              model_id=model_id, expected=expected, confirm_device_count=confirm_device_count,
                              expected_membership=expected_membership)
        except AssetConflict as exc:
            raise HTTPException(status_code=409, detail={"code": str(exc)}) from exc
        except IntegrityError as exc:
            raise HTTPException(status_code=409, detail={"code": "MODEL_NAME_EXISTS"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "MODEL_NOT_FOUND"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_MODEL_NAME"}) from exc

    @app.post("/api/device-models")
    def add_device_model(request: Request, body: DeviceModelRequest) -> dict[str, object]:
        return write_model(request, body)

    @app.patch("/api/device-models/{model_id}")
    def rename_device_model(request: Request, model_id: UUID, body: DeviceModelRename) -> dict[str, object]:
        return write_model(request, body, model_id, body.expected,
                           body.confirm_device_count, body.expected_membership)

    @app.get("/api/model-catalogue")
    def model_catalogue(request: Request, count_only: bool = False) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        if count_only:
            return {"total": model_count_for_operator(engine, principal, tenant_id)}
        return {"items": catalog_for_operator(engine, principal, tenant_id)}

    @app.get("/api/model-catalogue/{model_id}/devices")
    def model_catalogue_devices(
        request: Request, model_id: UUID,
        limit: int = Query(default=100, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=10_000),
    ) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        try:
            return catalogue_device_page(
                engine, principal, tenant_id, model_id, limit=limit, offset=offset,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "MODEL_NOT_FOUND"}) from exc

    @app.delete("/api/model-catalogue/{model_id}")
    def model_catalogue_remove(request: Request, model_id: UUID, body: DeviceModelRemoval) -> dict[str, int]:
        principal, tenant_id = request_scope(request, write=True)
        try:
            return remove_catalog_model(
                engine, principal, tenant_id, model_id, expected_name=body.expected_name,
                expected_devices=body.expected_devices, replacement_id=body.replacement_id,
            )
        except AssetConflict as exc:
            raise HTTPException(status_code=409, detail={"code": str(exc)}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "MODEL_NOT_FOUND"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_REPLACEMENT_MODEL"}) from exc

    @app.post("/api/assets", status_code=201)
    def asset_create(request: Request, body: AssetRequest) -> dict[str, UUID]:
        principal, tenant_id = request_scope(request, write=True)
        try:
            asset_id = create_asset(engine, principal, tenant_id, AssetInput(
                body.site_id, body.hostname, body.vendor, body.product, body.version,
                body.platform, body.edition, body.model, body.external_id,
            ))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_ASSET"}) from exc
        except IntegrityError as exc:
            constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
            code = ("DUPLICATE_EXTERNAL_ID" if constraint == "uq_asset_external_id_in_tenant"
                    else "INVALID_SITE_OR_DUPLICATE_ASSET")
            raise HTTPException(status_code=409, detail={"code": code}) from exc
        return {"id": asset_id}

    @app.post("/api/assets/batch", status_code=204)
    def asset_batch(request: Request, body: AssetBatchRequest) -> Response:
        principal, tenant_id = request_scope(request, write=True)
        try:
            change_asset_batch(
                engine, principal, tenant_id,
                [AssetBatchTarget(item.asset_id, item.hostname, item.site_id, item.version, item.model)
                 for item in body.items],
                body.action, destination=body.destination, version=body.version, model=body.model,
            )
        except (AssetConflict, IntegrityError) as exc:
            raise HTTPException(status_code=409, detail={"code": "ASSET_BATCH_CONFLICT"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_ASSET_BATCH"}) from exc
        return Response(status_code=204)

    @app.patch("/api/assets/{asset_id}/retirement", status_code=204)
    def asset_retirement_change(request: Request, asset_id: UUID, body: AssetRetirementRequest) -> Response:
        principal, tenant_id = request_scope(request, write=True, device_permission="decommission_devices")
        try:
            change_asset_retirement(engine, principal, tenant_id, asset_id, body.action)
        except AssetConflict as exc:
            raise HTTPException(status_code=409, detail={"code": str(exc)}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND"}) from exc
        except IntegrityError as exc:
            raise HTTPException(status_code=409, detail={"code": "SITE_RETIRED"}) from exc
        return Response(status_code=204)

    @app.patch("/api/assets/{asset_id}/identity", status_code=204)
    def asset_identity_change(request: Request, asset_id: UUID, body: AssetIdentityRequest) -> Response:
        principal, tenant_id = request_scope(request, write=True, device_permission="edit_devices")
        try:
            customer = (body.customer.expected, body.customer.name) if body.customer else None
            team = (body.team.expected, body.team.name) if body.team else None
            software = body.software_version
            version = (software.expected, software.name) if software else None
            external = (body.external_id.expected, body.external_id.name) if body.external_id else None
            model = (body.model.expected, body.model.name) if body.model else None
            edit_asset_identity(engine, principal, tenant_id, asset_id, body.expected_hostname,
                                body.expected_site_id, body.hostname, body.site_id,
                                customer=customer, team=team, software_version=version,
                                external_id=external, model=model)
        except AssetConflict as exc:
            raise HTTPException(status_code=409, detail={"code": str(exc)}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_ASSET"}) from exc
        except IntegrityError as exc:
            constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
            code = ("DUPLICATE_EXTERNAL_ID" if constraint == "uq_asset_external_id_in_tenant"
                    else "INVALID_SITE_OR_DUPLICATE_ASSET")
            raise HTTPException(status_code=409, detail={"code": code}) from exc
        return Response(status_code=204)

    @app.patch("/api/assets/{asset_id}/version")
    def asset_version_update(request: Request, asset_id: UUID,
                             body: AssetVersionRequest) -> dict[str, object]:
        principal, tenant_id = request_scope(request, write=True, device_permission="edit_devices")
        try:
            return update_asset_version(engine, principal, tenant_id, asset_id,
                                        body.expected_version, body.new_version)
        except AssetConflict as exc:
            raise HTTPException(status_code=409, detail={"code": "ASSET_CHANGED"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_ASSET_VERSION"}) from exc

    def history_cursor(
        before: datetime | None, before_id: UUID | None, offset: int,
    ) -> tuple[datetime, UUID] | None:
        if before is None and before_id is None:
            return None
        if before is None or before_id is None or before.utcoffset() is None or offset:
            raise HTTPException(status_code=422, detail={"code": "INVALID_HISTORY_CURSOR"})
        return before, before_id

    def decorate_local_and_entra_actors(
        connection: Connection, auth: LocalAuthSettings, items: list[dict[str, object]],
        *, include_account_targets: bool = False,
    ) -> dict[UUID, str | None]:
        # Audit/workflow callers have already authorized the displayed workspace.
        # Use the pinned directory even if SSO is disabled: a past actor need
        # not have a live session. Never query an unrelated directory or grant access.
        try:
            directory = entra.read().pinned_tenant_id
        except EntraSettingsError:
            directory = None
        from beacon.audit import FAILED_LOGIN_ACTIONS

        principals = {cast(UUID, item["actor_id"]) for item in items
                      if item.get("action") not in FAILED_LOGIN_ACTIONS}
        if include_account_targets:
            principals.update(cast(UUID, item["object_id"]) for item in items
                              if str(item["action"]).startswith("ACCOUNT_")
                              and item["action"] != "ACCOUNT_ROLE_CREATED")
        local_labels = {identity: account_name(connection, auth, identity) for identity in principals}
        unknown = {identity for identity, label in local_labels.items() if not label}
        profiles = verified_profile_labels(connection, directory, unknown) if directory is not None else {}
        for item in items:
            identity = cast(UUID, item["actor_id"])
            if item.get("action") in FAILED_LOGIN_ACTIONS:
                item["actor_label"] = "Not signed in"
                continue
            item["actor_label"] = ("External contact" if item.get("action") in {
                "NOTIFICATION_CONTACT_VERIFIED", "NOTIFICATION_CONTACT_UNSUBSCRIBED"
            } else local_labels.get(identity) or profiles.get(identity))
        return {identity: local_labels.get(identity) or profiles.get(identity) for identity in principals}

    @app.get("/api/audit")
    def audit_events(
        request: Request,
        limit: int = Query(default=100, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=10_000),
        action: str | None = Query(default=None, max_length=40),
        actions: list[str] | None = Query(default=None, max_length=25),
        date_from: date | None = None, date_to: date | None = None,
        time_from: AwareDatetime | None = None, time_to: AwareDatetime | None = None,
        before: datetime | None = None, before_id: UUID | None = None,
    ) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        cursor = history_cursor(before, before_id, offset)
        if ((date_from or date_to) and (time_from or time_to)
                or date_from is not None and date_to is not None and date_from > date_to
                or time_from is not None and time_to is not None and time_from > time_to):
            raise HTTPException(status_code=422, detail={"code": "INVALID_AUDIT_DATE_RANGE"})
        stockholm = ZoneInfo("Europe/Stockholm")
        start = datetime.combine(date_from, time.min, stockholm) if date_from else time_from
        end = datetime.combine(date_to, time.max, stockholm) if date_to else time_to
        try:
            rows = list_audit(engine, principal, tenant_id, limit, offset, action=action,
                              start=start, end=end, before=cursor, lookahead=True,
                              actions=tuple(actions or ()), include_context=True)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_AUDIT_FILTER"}) from exc
        items = rows[:limit]
        if isinstance(settings, ProductionApiSettings):
            if isinstance(settings.oidc, LocalAuthSettings):
                with engine.connect() as connection:
                    labels = decorate_local_and_entra_actors(connection, settings.oidc, items,
                                                             include_account_targets=True)
                    for item in items:
                        if item["action"] == "ACCOUNT_ROLE_CREATED":
                            item["record_type"] = "Role"
                            item["record_label"] = connection.scalar(
                                select(ManagedLocalRole.name).where(
                                    ManagedLocalRole.id == str(item["object_id"]),
                                ),
                            )
                        elif str(item["action"]).startswith("ACCOUNT_"):
                            item["record_type"] = "Account"
                            item["record_label"] = labels.get(cast(UUID, item["object_id"]))
            elif any(item["actor_id"] == principal.id for item in items):
                identity = session_scope(
                    engine, settings.oidc.session_key, request.cookies.get(COOKIE_NAME, ""),
                )
                if identity is not None and identity[0].principal_id == principal.id:
                    for item in items:
                        if item["actor_id"] == principal.id:
                            item["actor_label"] = identity[0].username
        return {"items": items, "has_more": len(rows) > limit}

    @app.get("/api/evaluation-jobs")
    def current_evaluation_jobs(request: Request, history: bool = False) -> dict[str, object]:
        from beacon.jobs import evaluation_queue

        principal, tenant_id = request_scope(request)
        explicitly_scoped = "workspace_id" in request.query_params or bool(
            request.headers.get("X-Beacon-Tenant")
        )
        return evaluation_queue(
            engine, principal, tenant_id if explicitly_scoped else None, history=history
        )

    @app.get("/api/notifications")
    def notifications(
        request: Request,
        limit: int = Query(default=100, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=10_000),
        search: str | None = Query(default=None, max_length=253),
        status: str | None = Query(default=None, pattern="^(PENDING|RUNNING|DELIVERED|FAILED)$"),
        statuses: list[Literal["PENDING", "RUNNING", "DELIVERED", "FAILED"]] | None = Query(
            default=None, max_length=4),
        before: datetime | None = None, before_id: UUID | None = None,
    ) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        cursor = history_cursor(before, before_id, offset)
        rows = list_notifications(engine, principal, tenant_id, limit, offset,
                                  search=search, status=status, before=cursor, lookahead=True,
                                  statuses=tuple(statuses or ()))
        return {"items": rows[:limit], "has_more": len(rows) > limit}

    async def bounded_csv(request: Request) -> bytes:
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_CSV_BYTES:
                raise HTTPException(status_code=413, detail={"code": "CSV_TOO_LARGE"})
            chunks.append(chunk)
        return b"".join(chunks)

    def pilot_import_allowed(principal: TrustedPrincipal) -> bool:
        return (isinstance(settings, ProductionApiSettings) and isinstance(settings.oidc, LocalAuthSettings)
                and os.environ.get("BEACON_PILOT_IMPORT_PRINCIPAL_ID") == str(principal.id))

    @app.get("/api/assets/import/capabilities")
    def csv_import_capabilities(request: Request) -> dict[str, bool]:
        principal, tenant_id = request_scope(request)
        if principal.feature_permissions is not None:
            if "devices_write" not in principal.feature_permissions:
                return {"single_customer": False, "directory": False}
            single = replace(principal, required_feature_permissions=("devices_write",))
            directory_allowed = {"devices_write", "customers_write"} <= principal.feature_permissions
            with engine.begin() as connection:
                authorize(connection, single, tenant_id, write=True)
                if directory_allowed:
                    directory_principal = replace(
                        principal, required_feature_permissions=("devices_write", "customers_write"),
                    )
                    require_directory_import(connection, directory_principal, pilot_import=False)
            return {"single_customer": True, "directory": directory_allowed}
        # request_scope already verifies the Entra session. Only local accounts
        # need the additional local authentication-mode write gate.
        if (isinstance(settings, ProductionApiSettings) and isinstance(settings.oidc, LocalAuthSettings)
                and principal.entra_session_hash is None):
            try:
                local_access(settings.oidc, principal.id, mutating=True)
            except PermissionError:
                return {"single_customer": False, "directory": False}
        with engine.begin() as connection:
            try:
                authorize(connection, principal, tenant_id, write=True)
                single_customer = True
            except PermissionError:
                single_customer = False
            try:
                require_directory_import(connection, principal, pilot_import=pilot_import_allowed(principal))
                directory = True
            except PermissionError:
                directory = False
        return {"single_customer": single_customer, "directory": directory}

    @app.post("/api/assets/import/directory/preview")
    def directory_csv_preview(request: Request, body: DirectoryCSVPreviewRequest) -> dict[str, object]:
        principal, _ = request_scope(request, write=True)
        try:
            return preview_directory_csv(engine, principal, body.csv, body.customer_links, body.edits,
                                         pilot_import=pilot_import_allowed(principal),
                                         update_existing_rows=body.update_existing_rows,
                                         retained_update_keys=body.retained_update_keys)
        except ValueError as exc:
            raise HTTPException(422, detail={"code": str(exc)}) from exc

    @app.post("/api/assets/import/directory/commit")
    def directory_csv_commit(request: Request, body: DirectoryCSVCommitRequest) -> dict[str, int]:
        principal, _ = request_scope(request, write=True)
        try:
            return commit_directory_csv(engine, principal, body.csv, body.customer_links, body.edits,
                                        body.sha256, body.approved_customers, body.approved_sites,
                                        pilot_import=pilot_import_allowed(principal),
                                        update_existing_rows=body.update_existing_rows)
        except (DirectoryConflict, IntegrityError) as exc:
            raise HTTPException(409, detail={"code": "CSV_STATE_CHANGED"}) from exc
        except OperationalError as exc:
            if getattr(exc.orig, "sqlstate", None) in {"40001", "40P01"}:
                raise HTTPException(409, detail={"code": "CSV_STATE_CHANGED"}) from exc
            raise
        except ValueError as exc:
            raise HTTPException(422, detail={"code": str(exc)}) from exc

    @app.post("/api/assets/import/preview")
    async def csv_preview(request: Request) -> dict[str, object]:
        principal, tenant_id = request_scope(request, write=True)
        raw = await bounded_csv(request)
        try:
            preview = preview_asset_csv(engine, principal, tenant_id, raw)
        except (ValueError, UnicodeError) as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_CSV"}) from exc
        return {"sha256": preview.sha256, "row_count": preview.row_count,
                "valid_count": len(preview.rows),
                "warnings": [{"row": item.row, "code": item.code} for item in preview.warnings],
                "problems": [{"row": item.row, "code": item.code} for item in preview.problems]}

    @app.post("/api/assets/import/commit", response_model=None)
    async def csv_commit(request: Request) -> dict[str, object] | JSONResponse:
        principal, tenant_id = request_scope(request, write=True)
        expected = request.headers.get("X-Preview-SHA256", "")
        if len(expected) != 64 or any(character not in "0123456789abcdef" for character in expected):
            raise HTTPException(status_code=422, detail={"code": "INVALID_PREVIEW_HASH"})
        raw = await bounded_csv(request)
        try:
            imported = commit_asset_csv(engine, principal, tenant_id, raw, expected)
        except CSVImportError as exc:
            return JSONResponse(status_code=409, content={"error": {"code": "CSV_PROBLEMS",
                "problems": [{"row": item.row, "code": item.code} for item in exc.problems]}})
        except (CSVPreviewChanged, IntegrityError) as exc:
            raise HTTPException(status_code=409, detail={"code": "CSV_STATE_CHANGED"}) from exc
        except (ValueError, UnicodeError) as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_CSV"}) from exc
        return {"imported_count": len(imported), "asset_ids": imported}

    @app.post("/api/assets/import/reconcile/preview")
    async def cmdb_preview(request: Request, correct_columns: bool = False) -> dict[str, object]:
        principal, tenant_id = request_scope(request, write=True)
        raw = await bounded_csv(request)
        try:
            preview = preview_cmdb_csv(engine, principal, tenant_id, raw, correct_columns=correct_columns)
        except (ValueError, UnicodeError) as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_CSV"}) from exc
        changes = ([{"action": "CREATE", "site_id": str(item.site_id),
                     "hostname": item.hostname, "old_version": None,
                     "new_version": item.version} for item in preview.creates[:25]] +
                   [{"action": "UPDATE_VERSION", "site_id": str(item.site_id),
                     "hostname": item.hostname, "old_version": item.old_version,
                     "new_version": item.new_version} for item in preview.updates[:25]] +
                   [{"action": "CORRECT_SOFTWARE", "site_id": str(item.site_id), "hostname": item.hostname,
                     "old_software": f"Product: {item.model} · Platform: {item.product}",
                     "new_software": f"Product: {item.product} · Model: {item.model}"}
                    for _, item in preview.corrections[:25]] +
                   [{"action": "LINK_EXTERNAL_ID", "site_id": str(item.site_id),
                     "hostname": item.hostname, "external_id": item.external_id}
                    for _, item in preview.links[:25]])
        return {"sha256": preview.sha256, "state_sha256": preview.state_sha256,
                "row_count": preview.row_count, "create_count": len(preview.creates),
                "update_count": len(preview.updates), "unchanged_count": preview.unchanged_count,
                "corrected_count": len(preview.corrections), "linked_count": len(preview.links),
                "changes": changes,
                "changes_truncated": len(preview.creates) + len(preview.updates)
                + len(preview.corrections) + len(preview.links) > len(changes),
                "warnings": [{"row": item.row, "code": item.code} for item in preview.warnings],
                "problems": [{"row": item.row, "code": item.code} for item in preview.problems]}

    @app.post("/api/assets/import/reconcile/commit", response_model=None)
    async def cmdb_commit(request: Request, correct_columns: bool = False) -> dict[str, int] | JSONResponse:
        principal, tenant_id = request_scope(request, write=True)
        expected = request.headers.get("X-Preview-SHA256", "")
        expected_state = request.headers.get("X-Preview-State-SHA256", "")
        if any(len(value) != 64 or any(character not in "0123456789abcdef" for character in value)
               for value in (expected, expected_state)):
            raise HTTPException(status_code=422, detail={"code": "INVALID_PREVIEW_HASH"})
        raw = await bounded_csv(request)
        try:
            return commit_cmdb_csv(
                engine, principal, tenant_id, raw, expected, expected_state, correct_columns=correct_columns,
            )
        except CSVImportError as exc:
            return JSONResponse(status_code=409, content={"error": {"code": "CSV_PROBLEMS",
                "problems": [{"row": item.row, "code": item.code} for item in exc.problems]}})
        except (CSVStateConflict, IntegrityError):
            return JSONResponse(status_code=409, content={"error": {"code": "CSV_STATE_CHANGED"}})
        except (ValueError, UnicodeError) as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_CSV"}) from exc

    @app.post("/api/findings/workflow/batch")
    def workflow_batch_update(request: Request, body: WorkflowBatchRequest) -> dict[str, object]:
        principal, tenant_id = request_scope(request, write=True)
        try:
            items = change_workflow_batch(
                engine, principal, tenant_id, body.vendor, body.advisory_id, body.state, body.reason,
                [WorkflowTarget(
                    item.asset_id, item.expected_event_id,
                    item.expected_revision_sha256, item.expected_asset_fingerprint,
                ) for item in body.items],
                body.ticket_reference,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_WORKFLOW"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "FINDING_NOT_FOUND"}) from exc
        return {"items": items}

    @app.get("/api/my-work")
    def personal_work(request: Request, limit: int = Query(default=25, ge=1, le=100),
                      offset: int = Query(default=0, ge=0, le=10_000)) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        fixed_workspace = (
            tenant_id if isinstance(settings, ProductionApiSettings)
            and isinstance(settings.oidc, OidcSettings) and settings.oidc.viewer_id == principal.id
            else None
        )
        return my_work(engine, principal, limit, offset, fixed_workspace=fixed_workspace,
                       servers=server_area(request))

    @app.get("/api/server-updates")
    def windows_update_groups(
        request: Request,
        limit: int = Query(default=25, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=100_000),
        team_scope: str | None = Query(default=None, max_length=120),
        search: str = Query(default="", max_length=253),
        asset_id: UUID | None = None,
        kb: str | None = Query(default=None, pattern=r"^(?:KB[0-9]{7}|unverified)$"),
        fixed_build: str | None = Query(default=None, pattern=r"^[0-9]{1,6}\.[0-9]{1,7}$"),
    ) -> dict[str, object]:
        from beacon.server_updates import server_updates

        principal, tenant_id = request_scope(request)
        if not server_area(request):
            raise HTTPException(status_code=404, detail={"code": "SERVER_AREA_REQUIRED"})
        detail = asset_id is not None
        selected_workspace = request.query_params.get("workspace_id")
        if (detail != (kb is not None) or detail and not selected_workspace
            or ((fixed_build is not None) != (kb not in (None, "unverified")))):
            raise HTTPException(status_code=422, detail={"code": "INVALID_UPDATE_GROUP"})
        fixed = (
            tenant_id if selected_workspace or isinstance(settings, ProductionApiSettings)
            and isinstance(settings.oidc, OidcSettings) and settings.oidc.viewer_id == principal.id
            else None
        )
        try:
            return server_updates(
                engine, principal, limit, offset, search=search, team=team_scope, fixed_workspace=fixed,
                asset_id=asset_id,
                selected=(("" if kb == "unverified" else kb), fixed_build or "") if kb else None,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_UPDATE_GROUP"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "UPDATE_GROUP_NOT_FOUND"}) from exc

    def assignment_directory() -> dict[str, UUID | None]:
        try:
            state = entra.read()
            return {"directory": state.pinned_tenant_id, "registration": state.activation_id}
        except EntraSettingsError:
            return {"directory": None, "registration": None}

    from beacon.assignment_notifications import install_routes as install_assignment_notice_routes

    install_assignment_notice_routes(app, engine, request_scope,
                                     settings.oidc if isinstance(settings, ProductionApiSettings) else None,
                                     assignment_directory)

    @app.post("/api/findings/assignment/batch")
    def assign_findings(request: Request, body: AssignmentBatchRequest) -> dict[str, object]:
        principal, tenant_id = request_scope(request, write=True)
        auth = settings.oidc if isinstance(settings, ProductionApiSettings) else None
        try:
            items = change_assignment_batch(
                engine, auth, principal, tenant_id, body.vendor, body.advisory_id, body.assignee_id,
                [AssignmentTarget(item.asset_id, item.expected_assignee_id, item.expected_revision)
                 for item in body.items], **assignment_directory(),
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "FINDING_NOT_FOUND"}) from exc
        except AssignmentConflict as exc:
            raise HTTPException(status_code=409, detail={"code": "ASSIGNMENT_CONFLICT"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "ASSIGNEE_NOT_ELIGIBLE"}) from exc
        return {"items": items}

    @app.get("/api/findings/{asset_id}/{vendor}/{advisory_id}/assignment")
    def finding_assignment(request: Request, asset_id: UUID, vendor: str,
                           advisory_id: str) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        auth = settings.oidc if isinstance(settings, ProductionApiSettings) else None
        try:
            return assignment_details(engine, auth, principal, tenant_id, (asset_id, vendor, advisory_id),
                                      **assignment_directory())
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "FINDING_NOT_FOUND"}) from exc

    @app.put("/api/findings/{asset_id}/{vendor}/{advisory_id}/assignment")
    def assign_finding(request: Request, asset_id: UUID, vendor: str, advisory_id: str,
                       body: AssignmentRequest) -> dict[str, object]:
        principal, tenant_id = request_scope(request, write=True)
        auth = settings.oidc if isinstance(settings, ProductionApiSettings) else None
        try:
            return change_assignment(
                engine,
                auth,
                principal,
                tenant_id,
                (asset_id, vendor, advisory_id),
                body.assignee_id,
                body.expected_assignee_id,
                body.expected_revision,
                **assignment_directory(),
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "FINDING_NOT_FOUND"}) from exc
        except AssignmentConflict as exc:
            raise HTTPException(status_code=409, detail={"code": "ASSIGNMENT_CONFLICT"}) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "ASSIGNEE_NOT_ELIGIBLE"}) from exc

    @app.get("/api/findings/{asset_id}/{vendor}/{advisory_id}/workflow")
    def workflow_history(request: Request, asset_id: UUID, vendor: str,
                         advisory_id: str) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        items = list_workflow_events(
            engine, principal, tenant_id, asset_id, vendor, advisory_id,
        )
        if isinstance(settings, ProductionApiSettings) and isinstance(settings.oidc, LocalAuthSettings):
            with engine.connect() as connection:
                decorate_local_and_entra_actors(connection, settings.oidc, items)
        return {"items": items}

    @app.post("/api/findings/{asset_id}/{vendor}/{advisory_id}/workflow")
    def workflow_update(request: Request, asset_id: UUID, vendor: str, advisory_id: str,
                        body: WorkflowRequest) -> dict[str, object]:
        from datetime import datetime

        principal, tenant_id = request_scope(request, write=True)
        try:
            expiry = datetime.fromisoformat(body.expires_at) if body.expires_at else None
            result = change_workflow(
                engine, principal, tenant_id, asset_id, vendor, advisory_id,
                WorkflowChange(
                    body.state, body.reason, body.expected_event_id,
                    body.expected_revision_sha256, body.expected_asset_fingerprint,
                    body.ticket_reference, expiry,
                ),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_WORKFLOW"}) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "FINDING_NOT_FOUND"}) from exc
        return result

    return app
