"""Tenant-scoped API with separate development and session-based production identities."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import date, datetime, time
from pathlib import Path
from typing import Annotated, Literal, cast
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import Connection, create_engine, func, select, text, tuple_
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from starlette.middleware.base import RequestResponseEndpoint

from fortiwatch.action_notices import action_notices
from fortiwatch.advisory_display import affected_ranges_by_vulnerability, catalog_kev_matches
from fortiwatch.advisory_metadata import advisory_cvss_base_score, advisory_severity, affected_product_names
from fortiwatch.advisory_revisions import advisory_revision_order
from fortiwatch.advisory_status import CatalogIndices, CveIndex, advisory_status, workspace_teams
from fortiwatch.audit import list_audit
from fortiwatch.auth_config import OidcSettings
from fortiwatch.bootstrap_credential import bootstrap_password_hash
from fortiwatch.build_info import running_revision
from fortiwatch.cisco_matching import cisco_catalog_ratings, cisco_finding_metadata
from fortiwatch.cmdb_import import CSVStateConflict, commit_cmdb_csv, preview_cmdb_csv
from fortiwatch.csaf import FORTINET_PARSER_REVISION, normalize_csaf
from fortiwatch.csv_import import (
    MAX_CSV_BYTES,
    CSVImportError,
    CSVPreviewChanged,
    commit_asset_csv,
    preview_asset_csv,
)
from fortiwatch.cvrf import CVRF_URL_PREFIX, normalize_cvrf
from fortiwatch.db import AdvisoryDescription, AdvisoryRevision, ManagedLocalRole, Tenant
from fortiwatch.descriptions import complete_vendor_ratings, descriptions_for_revisions, ratings_for_revisions
from fortiwatch.device_model_admin import (
    catalog_for_operator,
    catalogue_device_page,
    model_count_for_operator,
    remove_catalog_model,
)
from fortiwatch.device_models import list_models, model_scope, save_model
from fortiwatch.directory_admin import (
    DirectoryConflict,
    can_create_customer,
    change_customer_lifecycle,
    change_customer_teams,
    create_customer,
    rename_customer,
)
from fortiwatch.directory_csv import commit_directory_csv, preview_directory_csv, require_directory_import
from fortiwatch.entra_assignment_profiles import verified_profile_labels
from fortiwatch.entra_settings import EntraSettingsError, EntraStore
from fortiwatch.entra_setup_http import require_managed_entra
from fortiwatch.epss_db import advisory_epss
from fortiwatch.export import ExportTooLarge, export_findings
from fortiwatch.finding_assignments import (
    MAX_ASSIGNMENT_BATCH_SIZE, AssignmentConflict, AssignmentTarget, assignment_details,
    change_assignment, change_assignment_batch, my_work,
)
from fortiwatch.findings import finding_overview, list_findings
from fortiwatch.inventory import (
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
from fortiwatch.kev_db import advisory_kev
from fortiwatch.local_auth import LocalAuthSettings
from fortiwatch.managed_accounts import account_name
from fortiwatch.msp_overview import msp_overview, msp_workspaces
from fortiwatch.notifications import list_notifications
from fortiwatch.product_scope import current_scope_review, has_product_scope
from fortiwatch.production_guard import verify_production_database
from fortiwatch.remediation import vendor_remediations
from fortiwatch.sessions import COOKIE_NAME, _digest, session_scope, verify_csrf
from fortiwatch.sign_in_access import require_identity
from fortiwatch.source_descriptions import advisory_facts, csaf_note_summary, reference_descriptions
from fortiwatch.source_health import (
    fortinet_history_coverage,
    last_complete_cisco_sync,
    last_complete_fortinet_sync,
    latest_source_run,
)
from fortiwatch.team_registry import (
    create_registered_team,
    delete_registered_team,
    list_registered_teams,
    rename_registered_team,
)
from fortiwatch.technician_work import technician_work_items
from fortiwatch.workflow import (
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
        environment = os.environ.get("FORTIWATCH_ENV", "")
        dev_auth_enabled = os.environ.get("FORTIWATCH_DEV_AUTH") == "1"
        if environment != "development" or not dev_auth_enabled:
            raise RuntimeError("P1 API requires explicit development-only auth")
        return cls(
            environment=environment,
            dev_auth_enabled=dev_auth_enabled,
            database_url=os.environ.get("FORTIWATCH_DATABASE_URL", ""),
            tenant_id=UUID(os.environ["FORTIWATCH_DEV_TENANT_ID"]),
            principal_id=UUID(os.environ["FORTIWATCH_DEV_PRINCIPAL_ID"]),
        )


@dataclass(frozen=True)
class ProductionApiSettings:
    environment: str
    database_url: str
    oidc: OidcSettings | LocalAuthSettings
    enabled: bool

    @classmethod
    def from_env(cls) -> ProductionApiSettings:
        auth = (LocalAuthSettings.from_env() if os.environ.get("FORTIWATCH_AUTH_MODE") == "local"
                else OidcSettings.from_env())
        return cls(os.environ.get("FORTIWATCH_ENV", ""),
                   os.environ.get("FORTIWATCH_DATABASE_URL", ""), auth,
                   os.environ.get("FORTIWATCH_ENABLE_PRODUCTION_API") == "1")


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


def create_app(settings: ApiSettings | ProductionApiSettings | None = None) -> FastAPI:
    settings = settings or ApiSettings.from_env()
    if isinstance(settings, ApiSettings):
        if settings.environment != "development" or not settings.dev_auth_enabled:
            raise RuntimeError("development-only API requires explicit development auth")
    elif (settings.environment != "production" or not settings.enabled
          or os.environ.get("FORTIWATCH_DEV_AUTH") == "1"):
        raise RuntimeError("production API requires authentication and explicit enablement")
    if not settings.database_url.startswith("postgresql+psycopg://"):
        raise RuntimeError("API requires PostgreSQL")
    engine = create_engine(settings.database_url, pool_pre_ping=True)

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
        from fortiwatch.inventory import global_role, managed_account_access, managed_device_permissions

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
        cookie = request.cookies.get(COOKIE_NAME, "")
        scope = session_scope(engine, settings.oidc.session_key, cookie)
        if scope is None:
            raise PermissionError("authenticated session required")
        device_write = False
        entra_session_hash = None
        if isinstance(settings.oidc, LocalAuthSettings):
            if scope[0].tenant_id.int:
                require_managed_entra(engine, entra, settings.oidc, request, *scope)
                entra_session_hash = _digest(settings.oidc.session_key, cookie)
            else:
                device_write = local_access(
                    settings.oidc, scope[0].principal_id,
                    mutating=write or request.method not in {"GET", "HEAD", "OPTIONS"},
                    device_permission=device_permission,
                )
        else:
            with engine.begin() as connection:
                require_identity(connection, settings.oidc, scope[0].tenant_id,
                                 scope[0].principal_id, scope[1])
        selected = request.headers.get("X-FortiWatch-Tenant", "")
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
        if write:
            auth = settings.oidc
            origins = auth.allowed_origins if isinstance(auth, LocalAuthSettings) else auth.public_origin
            verify_csrf(engine, auth.session_key, cookie,
                        request.headers.get("X-CSRF-Token", ""),
                        request.headers.get("Origin"), origins)
        principal = TrustedPrincipal(
            scope[0].principal_id, device_permission=device_permission if device_write else None,
            entra_session_hash=entra_session_hash,
        )
        return principal, tenant_id

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            if isinstance(settings, ProductionApiSettings):
                verify_production_database(
                    engine, manage_local_accounts=isinstance(settings.oidc, LocalAuthSettings),
                )
                local_mode = isinstance(settings.oidc, LocalAuthSettings)
                local = (
                    settings.oidc if isinstance(settings.oidc, LocalAuthSettings) else settings.oidc.emergency
                )
                if local is not None:
                    try:
                        with engine.begin() as conn:
                            bootstrap_password_hash(conn, local, "local" if local_mode else "hybrid")
                    except PermissionError:
                        raise RuntimeError("Bootstrap Operator credential state is unavailable") from None
            yield
        finally:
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
        from fortiwatch.fortios_releases import releases

        request_scope(request)
        return {"items": releases()}

    def can_manage_source_sync(principal: TrustedPrincipal) -> bool:
        from fortiwatch.directory_admin import directory_role

        with engine.begin() as connection:
            return directory_role(connection, principal) == "admin"

    def require_source_sync_operator(request: Request) -> None:
        principal, _ = request_scope(request, write=True)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")

    def can_manage_checker(request: Request) -> bool:
        principal, _ = request_scope(request)
        return can_manage_source_sync(principal)

    from fortiwatch.cisco_checker_control import install_routes as install_checker_routes

    install_checker_routes(app, request_scope, require_source_sync_operator, can_manage_checker)

    from fortiwatch.smtp_settings import install_routes as install_smtp_settings_routes

    install_smtp_settings_routes(app, engine, can_manage_checker, require_source_sync_operator)

    @app.get("/api/product-releases")
    def product_release_catalog(request: Request) -> dict[str, object]:
        from fortiwatch.product_releases import PRODUCTS, directories, read_catalog

        request_scope(request)
        return {"items": [
            {"product": PRODUCTS[key].name, "vendor": PRODUCTS[key].vendor, **row}
            for key, directory in directories().items()
            for row in read_catalog(directory)
        ]}

    @app.get("/api/product-releases/{product}/sync")
    def product_sync_status(product: str, request: Request) -> dict[str, object]:
        import time

        from fortiwatch.fortios_sync import read, status
        from fortiwatch.product_releases import directories

        principal, _ = request_scope(request)
        directory = directories().get(product)
        if directory is None:
            return {"phase": "not_configured"}
        try:
            state = read(directory)
            if "enabled" not in state:
                return {"phase": "unavailable"}
            return {"can_manage": can_manage_source_sync(principal), **status(state, time.time())}
        except (OSError, ValueError):
            return {"phase": "unavailable"}

    @app.put("/api/product-releases/{product}/sync/{setting}")
    def product_sync_configure(
        product: str, setting: Literal["enabled", "disabled"], request: Request,
    ) -> dict[str, object]:
        import time

        from fortiwatch.fortios_sync import configure, read
        from fortiwatch.product_releases import directories

        require_source_sync_operator(request)
        directory = directories().get(product)
        if directory is None:
            raise HTTPException(status_code=503, detail={"code": "PRODUCT_SYNC_NOT_CONFIGURED"})
        try:
            if "enabled" not in read(directory):
                raise ValueError("Worker has not initialized")
            return {"can_manage": True, **configure(directory, setting == "enabled", time.time())}
        except (OSError, ValueError):
            raise HTTPException(status_code=503, detail={"code": "PRODUCT_SYNC_UNAVAILABLE"}) from None

    @app.get("/api/fortios-releases/sync")
    def fortios_sync_status(request: Request) -> dict[str, object]:
        import time

        from fortiwatch.fortios_sync import configured_directory, read, status

        principal, _ = request_scope(request)
        directory = configured_directory()
        if directory is None:
            return {"phase": "not_configured"}
        manage = can_manage_source_sync(principal)
        try:
            return {"can_manage": manage, **status(read(directory), time.time())}
        except (OSError, ValueError):
            return {"phase": "unavailable"}

    @app.post("/api/fortios-releases/sync", status_code=202)
    def fortios_sync_requested(request: Request) -> dict[str, object]:
        import time

        from fortiwatch.fortios_sync import configured_directory, request_refresh

        principal, _ = request_scope(request, write=True)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        directory = configured_directory()
        if directory is None:
            raise HTTPException(status_code=503, detail={"code": "FORTIOS_SYNC_NOT_CONFIGURED"})
        try:
            state = request_refresh(directory, time.time())
        except (OSError, ValueError):
            raise HTTPException(status_code=503, detail={"code": "FORTIOS_SYNC_UNAVAILABLE"}) from None
        if state["phase"] == "unavailable":
            raise HTTPException(status_code=503, detail={"code": "FORTIOS_SYNC_UNAVAILABLE"})
        return {"can_manage": True, **state}

    @app.put("/api/fortios-releases/sync/{setting}")
    def fortios_sync_configure(
        request: Request, setting: Literal["enabled", "disabled"],
    ) -> dict[str, object]:
        import time

        from fortiwatch.fortios_sync import configure, configured_directory

        principal, _ = request_scope(request, write=True)
        if not can_manage_source_sync(principal):
            raise PermissionError("Operator required")
        directory = configured_directory()
        if directory is None:
            raise HTTPException(status_code=503, detail={"code": "FORTIOS_SYNC_NOT_CONFIGURED"})
        try:
            return {"can_manage": True, **configure(directory, setting == "enabled", time.time())}
        except (OSError, ValueError):
            raise HTTPException(status_code=503, detail={"code": "FORTIOS_SYNC_UNAVAILABLE"}) from None

    def kev_control_status(directory: Path | None, *, manage: bool) -> dict[str, object]:
        import time

        from fortiwatch.db import KevSnapshot
        from fortiwatch.fortios_sync import read, status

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
        directory = os.environ.get("FW_KEV_SYNC_DIR")
        return kev_control_status(Path(directory) if directory else None,
                                  manage=bool(directory) and can_manage_source_sync(principal))

    @app.put("/api/kev/sync/{setting}")
    def kev_sync_configure(request: Request, setting: Literal["enabled", "disabled"]) -> dict[str, object]:
        import time

        from fortiwatch.fortios_sync import configure

        require_source_sync_operator(request)
        directory = os.environ.get("FW_KEV_SYNC_DIR")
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
        from fortiwatch.fortinet_feed import reference

        request_scope(request)
        return reference()["software"]

    @app.get("/api/msp/workspaces")
    def workspaces(request: Request, limit: int = Query(default=100, ge=1, le=100),
                   offset: int = Query(default=0, ge=0, le=10_000)) -> dict[str, object]:
        principal, _ = request_scope(request)
        return msp_workspaces(engine, principal, limit, offset)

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
            include_finding_impact=include_finding_impact,
        )

    @app.get("/api/sources/fortinet/review")
    def fortinet_source_review(request: Request, limit: int = Query(default=20, ge=1, le=100),
                               offset: int = Query(default=0, ge=0, le=10_000)) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        with engine.begin() as connection:
            authorize(connection, principal, tenant_id)
            return current_scope_review(connection, limit, offset)

    @app.get("/api/context")
    def context(request: Request) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
        with engine.begin() as connection:
            scope = authorize(connection, principal, tenant_id)
            name = connection.scalar(select(Tenant.name).where(Tenant.id == scope.tenant_id))
            if name is None:
                raise HTTPException(status_code=404, detail={"code": "TENANT_NOT_FOUND"})
            source_health = latest_source_run(connection, "FORTINET_CURRENT_RSS")
            if source_health is not None:
                source_health.pop("pending_count")
            last_complete_sync = last_complete_fortinet_sync(connection)
            cisco_health = latest_source_run(connection, "CISCO_IOS_XE")
            last_complete_cisco = last_complete_cisco_sync(connection)
            historical_coverage = fortinet_history_coverage(connection)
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
            "can_create_site": scope.role in {"admin", "analyst"},
            "can_manage_sites": scope.role in {"admin", "analyst"} and bool(lifecycle_access[0]),
            "can_remove_inventory": scope.role == "admin" and bool(lifecycle_access[1]),
            "can_assign_team": scope.role in {"admin", "analyst"},
            "running_build_revision": running_revision(),
            "technician_workqueue": True,
            "approved_workqueue": True,
            "coverage": "CURRENT_RSS_ONLY",
            "applicability_limit": "NO_NEGATIVE_SAFETY_VERDICTS",
            "source_health": source_health,
            "last_complete_sync": last_complete_sync,
            "fortinet_history": historical_coverage,
            "fortinet_history_enabled": {"1": True, "0": False}.get(
                os.environ.get("FW_FORTINET_HISTORY_ENABLED", "")),
            "fortinet_history_years": {"1": 1, "2": 2, "3": 3}.get(
                os.environ.get("FORTIWATCH_ADVISORY_HISTORY_YEARS", "3")),
            "fortinet_scope_review": scope_review,
            "source_health_by_vendor": {
                "fortinet": {
                    "coverage": "CURRENT_RSS_ONLY", "latest_run": source_health,
                    "last_complete_sync": last_complete_sync,
                    "history": {
                        "mode": "separate",
                        "enabled": {"1": True, "0": False}.get(os.environ.get("FW_FORTINET_HISTORY_ENABLED", "")),
                        "years": {"1": 1, "2": 2, "3": 3}.get(os.environ.get("FORTIWATCH_ADVISORY_HISTORY_YEARS", "3")),
                        "latest": historical_coverage["latest"] if historical_coverage else None,
                    },
                },
                "cisco": {
                    "coverage": "CISCO_INCREMENTAL_CHANGES", "latest_run": cisco_health,
                    "last_complete_sync": last_complete_cisco,
                    "history": {
                        "mode": "combined",
                        "enabled": True,
                        "years": {"1": 1, "2": 2, "3": 3}.get(os.environ.get("FORTIWATCH_ADVISORY_HISTORY_YEARS", "3")),
                        "latest": cisco_health,
                    },
                },
            },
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
                                  include_assignment=True)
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
            return action_notices(engine, principal, tenant, site_id, team_scope, customer)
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
                site_ids=tuple(site_ids or ()),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_TECHNICIAN_FILTER"}) from exc

    @app.get("/api/msp/advisory-status")
    def status(
        request: Request, team_scope: str | None = Query(default=None, max_length=120),
    ) -> dict[str, object]:
        principal, _ = request_scope(request)
        if "workspace_id" in request.query_params or "X-FortiWatch-Tenant" in request.headers:
            raise PermissionError("aggregate scope cannot select a customer")
        try:
            return advisory_status(engine, principal, team_scope, catalog_indices)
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
        vendor: Literal["fortinet", "cisco"],
        advisory_id: str = Query(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9._-]+$"),
    ) -> dict[str, object]:
        from fortiwatch.internal_advisory_report import AdvisoryReportTooLarge, internal_advisory_report

        principal, _ = request_scope(request)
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
        vendor: Literal["fortinet", "cisco"],
        advisory_id: str = Query(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9._-]+$"),
    ) -> Response:
        from fortiwatch.internal_advisory_report import AdvisoryReportTooLarge, internal_advisory_report

        principal, _ = request_scope(request)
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
                                      vendor, product, decision, asset_id=asset_id, team_scope=team_scope)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "INVALID_FINDING_FILTER"}) from exc
        return Response(content=content, media_type="text/csv; charset=utf-8", headers={
            "Content-Disposition": 'attachment; filename="beacon-findings.csv"',
            "X-Content-Type-Options": "nosniff",
        })

    @app.get("/api/advisories")
    def advisories(request: Request, limit: int = Query(default=50, ge=1, le=50),
                   offset: int = Query(default=0, ge=0, le=10000),
                   include_asset_impact: bool = True,
                   site_id: UUID | None = None,
                   sort: str = Query(default="published", pattern="^(published|updated)$"),
                   direction: str = Query(default="desc", pattern="^(asc|desc)$")) -> dict[str, object]:
        principal, tenant_id = request_scope(request)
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
        ).where(AdvisoryRevision.vendor.in_(("fortinet", "cisco"))).subquery()
        date_column = ranked.c.published_date if sort == "published" else ranked.c.updated_date
        date_order = date_column.desc() if direction == "desc" else date_column.asc()
        with engine.begin() as connection:
            authorize(connection, principal, tenant_id)
            rows = connection.execute(select(
                ranked.c.vendor, ranked.c.advisory_id, ranked.c.content_sha256,
                ranked.c.source_url, ranked.c.imported_at, ranked.c.published_date, ranked.c.updated_date,
                ((ranked.c.vendor == "cisco") & ~has_product_scope(
                    ranked.c.vendor, ranked.c.advisory_id, ranked.c.content_sha256,
                )).label("product_scope_needs_review"),
            ).where(ranked.c.revision_rank == 1)
                .order_by(date_order.nulls_last(), ranked.c.vendor, ranked.c.advisory_id)
                .offset(offset).limit(limit + 1)).mappings().all()
            items = [dict(row) for row in rows[:limit]]
            keys = {(item["vendor"], item["advisory_id"], item["content_sha256"]) for item in items}
            summaries: dict[tuple[str, str, str], dict[str, object]] = {}
            if keys:
                source_rows = connection.execute(select(
                    AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                    AdvisoryRevision.content_sha256,
                    AdvisoryRevision.source_url, AdvisoryRevision.raw_evidence,
                ).where(
                    tuple_(AdvisoryRevision.vendor, AdvisoryRevision.vendor_advisory_id,
                           AdvisoryRevision.content_sha256).in_(keys),
                )).mappings()
                for source in source_rows:
                    key = (source["vendor"], source["vendor_advisory_id"], source["content_sha256"])
                    try:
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
                        catalog_indices.put(key, CveIndex.csaf(entries))
                        summaries[key] = {
                            "title": parsed["title"], "cves": cves,
                            "fortinet_affected_ranges": affected_ranges_by_vulnerability(entries),
                            "source_descriptions": reference_descriptions(
                                entries, source["vendor_advisory_id"]),
                            "csaf_note_summary": csaf_note_summary(entries),
                            "affected_products": affected_product_names(source["raw_evidence"], entries),
                            "advisory_severity": severity,
                            "advisory_cvss_base_score": advisory_cvss_base_score(entries, severity),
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
                item["vendor_summary"] = summary.get("vendor_summary")
                item["cves"] = summary.get("cves", [])
                kev_cves = cast(list[str], summary.get("kev_cves", item["cves"]))
                item["cisa_kev"] = None if kev_matches is None else not kev_matches.isdisjoint(kev_cves)
                item["fortinet_affected_ranges"] = summary.get("fortinet_affected_ranges")
                item["source_descriptions"] = summary.get("source_descriptions", [])
                item["affected_products"] = summary.get("affected_products", [])
                item["advisory_severity"] = summary.get("advisory_severity")
                item["advisory_cvss_base_score"] = summary.get("advisory_cvss_base_score")
                item["source_incomplete"] = summary.get("source_incomplete", False)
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
                if (item["vendor"] == "fortinet" and not item["advisory_description"]
                    and not item["source_descriptions"]):
                    key = (item["vendor"], item["advisory_id"], item["content_sha256"])
                    item["vendor_summary"] = summaries.get(key, {}).get("csaf_note_summary")
        if not include_asset_impact:
            return {"items": items, "has_more": len(rows) > limit}
        for vendor in sorted({item["vendor"] for item in items}):
            vendor_items = [item for item in items if item["vendor"] == vendor]
            impact_result = finding_overview(
                engine, principal, tenant_id, site_id=site_id, vendor=vendor,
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
                                   software=_software_pairs(software), include_assessment=include_assessment)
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
            if "workspace_id" in request.query_params or "X-FortiWatch-Tenant" in request.headers:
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
        principals = {cast(UUID, item["actor_id"]) for item in items}
        if include_account_targets:
            principals.update(cast(UUID, item["object_id"]) for item in items
                              if str(item["action"]).startswith("ACCOUNT_")
                              and item["action"] != "ACCOUNT_ROLE_CREATED")
        local_labels = {identity: account_name(connection, auth, identity) for identity in principals}
        unknown = {identity for identity, label in local_labels.items() if not label}
        profiles = verified_profile_labels(connection, directory, unknown) if directory is not None else {}
        for item in items:
            identity = cast(UUID, item["actor_id"])
            item["actor_label"] = local_labels.get(identity) or profiles.get(identity)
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
        from fortiwatch.jobs import evaluation_queue

        principal, tenant_id = request_scope(request)
        explicitly_scoped = "workspace_id" in request.query_params or bool(
            request.headers.get("X-FortiWatch-Tenant")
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
                and os.environ.get("FORTIWATCH_PILOT_IMPORT_PRINCIPAL_ID") == str(principal.id))

    @app.get("/api/assets/import/capabilities")
    def csv_import_capabilities(request: Request) -> dict[str, bool]:
        principal, tenant_id = request_scope(request)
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
        return my_work(engine, principal, limit, offset, fixed_workspace=fixed_workspace)

    def assignment_directory() -> UUID | None:
        try:
            return entra.read().pinned_tenant_id
        except EntraSettingsError:
            return None

    @app.post("/api/findings/assignment/batch")
    def assign_findings(request: Request, body: AssignmentBatchRequest) -> dict[str, object]:
        principal, tenant_id = request_scope(request, write=True)
        auth = settings.oidc if isinstance(settings, ProductionApiSettings) else None
        try:
            items = change_assignment_batch(
                engine, auth, principal, tenant_id, body.vendor, body.advisory_id, body.assignee_id,
                [AssignmentTarget(item.asset_id, item.expected_assignee_id, item.expected_revision)
                 for item in body.items], directory=assignment_directory(),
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
                                      directory=assignment_directory())
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "FINDING_NOT_FOUND"}) from exc

    @app.put("/api/findings/{asset_id}/{vendor}/{advisory_id}/assignment")
    def assign_finding(request: Request, asset_id: UUID, vendor: str, advisory_id: str,
                       body: AssignmentRequest) -> dict[str, object]:
        principal, tenant_id = request_scope(request, write=True)
        auth = settings.oidc if isinstance(settings, ProductionApiSettings) else None
        try:
            return change_assignment(
                engine, auth, principal, tenant_id, (asset_id, vendor, advisory_id),
                body.assignee_id, body.expected_assignee_id, body.expected_revision, directory=assignment_directory(),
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
