"""Append-only audit identifiers for tenant-owned analyst actions."""

from __future__ import annotations

import logging
import time
from datetime import datetime
from typing import cast
from uuid import UUID, uuid4

from sqlalchemy import Connection, Engine, and_, insert, select, text, tuple_
from sqlalchemy.exc import SQLAlchemyError

from beacon.db import Asset, AuditEvent, DeviceModel, NotificationOutbox, Site, Tenant, WorkflowEvent
from beacon.inventory import TrustedPrincipal, authorize, global_role
from beacon.source_settings import history_audit_id
from beacon.vendor_modules import NATIVE, PUBLIC, module_audit_id

FAILED_LOGIN_ACTIONS = frozenset({"LOGIN_FAILED", "LOGIN_FAILURES_SUPPRESSED"})
SMTP_AUDIT_ACTIONS = frozenset({"SMTP_SETTINGS_CHANGE_REQUESTED", "SMTP_SETTINGS_CHANGED",
                                "SMTP_SETTINGS_CHANGE_FAILED"})
VENDOR_MODULE_ACTIONS = frozenset({"VENDOR_MODULE_ENABLED", "VENDOR_MODULE_DISABLED",
                                  "VENDOR_PRODUCTS_CHANGED"})
SECURITY_ACTIONS = (FAILED_LOGIN_ACTIONS | SMTP_AUDIT_ACTIONS | VENDOR_MODULE_ACTIONS
                    | {"LOGIN_POLICY_CHANGED", "SESSION_POLICY_CHANGED", "ADVISORY_HISTORY_CHANGED",
                       "CVE_ARCHIVE_RESYNC_REQUESTED",
                       "API_TOKEN_CREATED", "API_TOKEN_REVOKED", "API_TOKEN_WRITE_REQUESTED"})
MODULE_LABELS = {
    module_audit_id(vendor): {
        "fortinet": "Fortinet", "cisco": "Cisco", "microsoft": "Microsoft",
        "palo_alto": "Palo Alto Networks", "ubiquiti": "Ubiquiti", "juniper": "Juniper",
        "hpe": "HPE Aruba", "mikrotik": "MikroTik", "netgate": "Netgate",
    }[vendor] for vendor in NATIVE | PUBLIC
}
_ANONYMOUS = UUID(int=0)
_FAILURE_CAP = 4
_last_warning = float("-inf")
_LOG = logging.getLogger(__name__)

AUDIT_ACTIONS = {
    *SECURITY_ACTIONS,
    "NETBOX_CONFIG_CHANGED", "NETBOX_CONFIG_TESTED", "NETBOX_IMPORT_COMMITTED",
    "NETBOX_WRITEBACK_REQUESTED", "NETBOX_WRITEBACK_SUCCEEDED", "NETBOX_WRITEBACK_FAILED",
    "REPORT_MAIL_QUEUED", "REPORT_MAIL_ACCEPTED", "REPORT_MAIL_FAILED",
    "REPORT_MAIL_CANCELLED", "REPORT_MAIL_UNCERTAIN",
    "ENTRA_GRAPH_DRAFT_SAVED",
    "ENTRA_GRAPH_TEST_REQUESTED",
    "ENTRA_GRAPH_ENABLED",
    "ENTRA_GRAPH_DISABLED",
    "ENTRA_MAIL_APPROVED",
    "ENTRA_MAIL_REVOKED",
    "BACKUP_REQUESTED",
    "BACKUP_START_REQUESTED",
    "BACKUP_DOWNLOAD_REQUESTED",
    "BACKUP_CANCEL_REQUESTED",
    "ACCOUNT_API_ACCESS_CHANGED",
    "API_TOKEN_CREATED", "API_TOKEN_REVOKED", "API_TOKEN_WRITE_REQUESTED",
    "NOTIFICATION_SETTINGS_CHANGED",
    "NOTIFICATION_CONTACT_CREATED",
    "NOTIFICATION_CONTACT_CHANGED",
    "NOTIFICATION_CONTACT_REMOVED",
    "NOTIFICATION_CONTACT_VERIFY_REQUESTED",
    "NOTIFICATION_CONTACT_VERIFIED",
    "NOTIFICATION_CONTACT_UNSUBSCRIBED",
    "ACCOUNT_INVITATION_REQUESTED",
    "ACCOUNT_INVITATION_CANCELLED",
    "ACCOUNT_INVITATION_REDEEMED",
    "ENTRA_SETUP_DRAFT_SUBMITTED",
    "ENTRA_SETUP_TEST_VERIFIED",
    "ENTRA_SETUP_ACTIVATION_REQUESTED",
    "ENTRA_SETUP_DEACTIVATION_REQUESTED",
    "ACCOUNT_CREATED",
    "ACCOUNT_EDITED",
    "ACCOUNT_BLOCKED",
    "ACCOUNT_UNBLOCKED",
    "ACCOUNT_REMOVED",
    "ACCOUNT_PASSWORD_RESET",
    "ACCOUNT_PASSWORD_CHANGED",
    "ACCOUNT_RECOVERY_EMAIL_VERIFIED",
    "ACCOUNT_PASSWORD_RECOVERED",
    "ACCOUNT_RECOVERY_REQUESTED",
    "ACCOUNT_ROLES_CHANGED",
    "ACCOUNT_TEAM_CHANGED",
    "ACCOUNT_ROLE_CREATED",
    "DEVICE_MODEL_ADDED",
    "DEVICE_MODEL_RENAMED",
    "DEVICE_MODEL_REPLACED",
    "DEVICE_MODEL_REMOVED",
    "DEVICE_MODEL_CORRECTED",
    "CUSTOMER_CREATED",
    "CUSTOMER_RENAMED",
    "CUSTOMER_RETIRED",
    "CUSTOMER_RESTORED",
    "CUSTOMER_REMOVED",
    "SITE_DECOMMISSIONED",
    "SITE_DELETED",
    "SITE_REMOVED",
    "SITE_ID_CHANGED",
    "ASSET_REMOVED",
    "SITE_RENAMED",
    "SITE_RETIRED",
    "SITE_RESTORED",
    "ASSET_IDENTITY_CHANGED",
    "ASSET_RETIRED",
    "ASSET_RESTORED",
    "SITE_CREATED",
    "ASSET_CREATED",
    "WORKFLOW_CHANGED",
    "LOGIN_SUCCEEDED",
    "LOGOUT_SUCCEEDED",
    "FINDINGS_EXPORTED",
    "NOTIFICATION_DELIVERED",
    "NOTIFICATION_FAILED",
    "ASSET_VERSION_CHANGED",
    "ASSET_SOFTWARE_CORRECTED",
    "ASSET_TEAM_CHANGED",
    "ASSET_CUSTOMER_CHANGED",
}


def record_audit(
    connection: Connection, tenant_id: UUID, actor_id: UUID,
    action: str, object_id: UUID,
) -> None:
    if action not in AUDIT_ACTIONS:
        raise ValueError("invalid audit action")
    connection.execute(insert(AuditEvent).values(
        tenant_id=tenant_id, id=uuid4(), actor_id=actor_id,
        action=action, object_id=object_id,
    ))


def record_failed_login(engine: Engine, tenant_id: UUID) -> None:
    """Record at most four rejected local sign-ins and one overflow marker per minute.

    The configured installation tenant is trusted; no attempted identity or input is
    persisted. A nonblocking shared lock prevents concurrent inserts exceeding the
    limit and prevents a flood from queuing on the log writer. Never expose logging
    failures through an authentication response.
    """
    try:
        with engine.begin() as connection:
            if not connection.scalar(text("SELECT pg_try_advisory_xact_lock(1842271602, 0)")):
                return
            connection.execute(text("SELECT set_config('beacon.tenant_id', :tenant, true)"),
                               {"tenant": str(tenant_id)})
            count = connection.scalar(text("""
                SELECT count(*) FROM (
                    SELECT 1 FROM public.audit_events
                    WHERE tenant_id=:tenant
                      AND action IN ('LOGIN_FAILED','LOGIN_FAILURES_SUPPRESSED')
                      AND created_at>=date_trunc('minute',CURRENT_TIMESTAMP)
                      AND created_at<date_trunc('minute',CURRENT_TIMESTAMP)+interval '1 minute'
                    LIMIT :limit
                ) AS recent
            """), {"tenant": tenant_id, "limit": _FAILURE_CAP + 1})
            if count is not None and count <= _FAILURE_CAP:
                action = "LOGIN_FAILED" if count < _FAILURE_CAP else "LOGIN_FAILURES_SUPPRESSED"
                record_audit(connection, tenant_id, _ANONYMOUS, action, _ANONYMOUS)
    except SQLAlchemyError:
        # Do not log request data, SQL parameters, DB errors or credentials.
        global _last_warning
        now = time.monotonic()
        if now - _last_warning >= 60:
            _last_warning = now
            _LOG.warning("Local authentication failure audit unavailable")


def list_audit(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    limit: int = 100, offset: int = 0, *,
    action: str | None = None, start: datetime | None = None, end: datetime | None = None,
    before: tuple[datetime, UUID] | None = None, lookahead: bool = False,
    actions: tuple[str, ...] = (), include_context: bool = False,
) -> list[dict[str, object]]:
    if not 1 <= limit <= 100 or not 0 <= offset <= 10_000:
        raise ValueError("invalid pagination")
    if (action is not None and action not in AUDIT_ACTIONS
            or len(actions) > 25 or any(value not in AUDIT_ACTIONS for value in actions)):
        raise ValueError("invalid audit action")
    with engine.begin() as connection:
        scope = authorize(connection, principal, tenant_id)
        if scope.role == "viewer":
            from beacon.feature_permissions import account_features
            access = (account_features(connection, principal.id)
                      if principal.feature_permissions is not None else None)
            if access is None or "audit_read" not in access.permissions:
                raise PermissionError("audit requires an analyst or delegated audit grant")
        query = select(
            AuditEvent.id, AuditEvent.actor_id, AuditEvent.action,
            AuditEvent.object_id, AuditEvent.created_at,
        ).where(AuditEvent.tenant_id == scope.tenant_id)
        # Installation security events are for global Operators, not customer
        # analysts or accounts that only have a delegated audit-read grant.
        if connection.scalar(select(global_role(principal.id, principal.entra_session_hash))) != "admin":
            query = query.where(AuditEvent.action.not_in(SECURITY_ACTIONS))
        if action is not None:
            query = query.where(AuditEvent.action == action)
        if actions:
            query = query.where(AuditEvent.action.in_(actions))
        if start is not None:
            query = query.where(AuditEvent.created_at >= start)
        if end is not None:
            query = query.where(AuditEvent.created_at <= end)
        if before is not None:
            query = query.where(tuple_(AuditEvent.created_at, AuditEvent.id) < before)
        rows = connection.execute(query
            .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
            .limit(limit + int(lookahead)).offset(offset)).mappings()
        events = [dict(row) for row in rows]
        if include_context:
            _read_context(connection, scope.tenant_id, events)
        return events


def _read_context(connection: Connection, tenant_id: UUID, events: list[dict[str, object]]) -> None:
    """Resolve labels only within the already-authorized workspace."""
    def ids(prefix: str) -> set[UUID]:
        return {cast(UUID, row["object_id"]) for row in events if str(row["action"]).startswith(prefix)}

    models = ids("DEVICE_MODEL_")
    model_labels = dict(connection.execute(select(DeviceModel.id, DeviceModel.name).where(
        DeviceModel.id.in_(models),
    )).tuples().all()) if models else {}
    assets = ids("ASSET_")
    sites = ids("SITE_")
    workflows = ids("WORKFLOW_")
    deliveries = ids("NOTIFICATION_")
    asset_labels = dict(connection.execute(select(Asset.id, Asset.hostname).where(
        Asset.tenant_id == tenant_id, Asset.id.in_(assets),
    )).tuples().all()) if assets else {}
    site_labels = dict(connection.execute(select(Site.id, Site.name).where(
        Site.tenant_id == tenant_id, Site.id.in_(sites),
    )).tuples().all()) if sites else {}
    customer = connection.scalar(select(Tenant.name).where(
        Tenant.id == tenant_id,
    )) if tenant_id in ids("CUSTOMER_") else None
    workflow_details = {row["id"]: dict(row) for row in connection.execute(select(
        WorkflowEvent.id, WorkflowEvent.state, WorkflowEvent.reason, WorkflowEvent.ticket_reference,
        WorkflowEvent.vendor_advisory_id.label("advisory_id"), Asset.hostname.label("record_label"),
    ).outerjoin(Asset, and_(
        Asset.tenant_id == WorkflowEvent.tenant_id, Asset.id == WorkflowEvent.asset_id,
    )).where(
        WorkflowEvent.tenant_id == tenant_id, WorkflowEvent.id.in_(workflows),
    )).mappings()} if workflows else {}
    delivery_details = {row["id"]: dict(row) for row in connection.execute(select(
        NotificationOutbox.id, NotificationOutbox.vendor_advisory_id.label("advisory_id"),
        Asset.hostname.label("record_label"),
    ).outerjoin(Asset, and_(Asset.tenant_id == NotificationOutbox.tenant_id,
                            Asset.id == NotificationOutbox.asset_id)).where(
        NotificationOutbox.tenant_id == tenant_id, NotificationOutbox.id.in_(deliveries),
    )).mappings()} if deliveries else {}
    for row in events:
        object_id = cast(UUID, row["object_id"])
        action = str(row["action"])
        if action.startswith("ASSET_"):
            row.update(record_type="Device", record_label=asset_labels.get(object_id))
        elif action.startswith("DEVICE_MODEL_"):
            row.update(record_type="Device model", record_label=model_labels.get(object_id))
        elif action.startswith("SITE_"):
            row.update(record_type="Site", record_label=site_labels.get(object_id))
        elif action.startswith("CUSTOMER_"):
            row.update(record_type="Customer", record_label=customer if object_id == tenant_id else None)
        elif action.startswith("WORKFLOW_"):
            row.update(record_type="Device finding",
                       **{k: v for k, v in workflow_details.get(object_id, {}).items() if k != "id"})
        elif action == "NOTIFICATION_SETTINGS_CHANGED":
            row.update(record_type="Customer notifications",
                       record_label=customer if object_id == tenant_id else None)
        elif action.startswith("NOTIFICATION_CONTACT_"):
            row.update(record_type="External notification contact")
            if action in {"NOTIFICATION_CONTACT_VERIFIED", "NOTIFICATION_CONTACT_UNSUBSCRIBED"}:
                row["actor_label"] = "External contact"
        elif action.startswith("NOTIFICATION_"):
            row.update(record_type="Notification",
                       **{k: v for k, v in delivery_details.get(object_id, {}).items() if k != "id"})
        elif action in FAILED_LOGIN_ACTIONS:
            row.update(record_type="Local sign-in", actor_label="Not signed in",
                       reason=("Local sign-in was rejected." if action == "LOGIN_FAILED" else
                               "Further failed sign-ins in this minute are omitted."))
        elif action == "LOGIN_POLICY_CHANGED":
            row.update(record_type="Local sign-in settings")
        elif action == "SESSION_POLICY_CHANGED":
            from beacon.session_policy import audit_label

            row.update(record_type="Session duration", record_label=audit_label(object_id))
        elif action in SMTP_AUDIT_ACTIONS:
            row.update(record_type="SMTP configuration")
        elif action == "ADVISORY_HISTORY_CHANGED":
            labels = {history_audit_id(n): f"{n} calendar years" if n != 1 else "Current calendar year"
                      for n in (1, 2, 3)}
            row.update(record_type="Advisory history", record_label=labels.get(object_id))
        elif action == "CVE_ARCHIVE_RESYNC_REQUESTED":
            row.update(record_type="CVE archive", record_label="Shared CVE List cache")
        elif action in VENDOR_MODULE_ACTIONS:
            row.update(record_type="Vendor module", record_label=MODULE_LABELS.get(object_id))
        elif action in {"API_TOKEN_CREATED", "API_TOKEN_REVOKED", "API_TOKEN_WRITE_REQUESTED"}:
            row.update(record_type="API token")
        elif action in {"LOGIN_SUCCEEDED", "LOGOUT_SUCCEEDED"}:
            row.update(record_type="Session")
        elif action == "FINDINGS_EXPORTED":
            row.update(record_type="Findings export")
