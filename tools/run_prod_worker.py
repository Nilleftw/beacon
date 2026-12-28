"""Tenant-scoped production evaluation worker; external notifications stay disabled."""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Iterable
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import Engine, case, create_engine, func, select
from sqlalchemy.exc import SQLAlchemyError

from beacon.db import PrincipalGrant, Tenant
from beacon.finding_alerts import stage_digest
from beacon.global_advisory_recipients import stage_global_advisories
from beacon.inventory import TrustedPrincipal, global_role
from beacon.jobs import ReconciliationCursor, process_one, reconcile_tenant, reconcile_tenant_page
from beacon.personal_advisories import stage_personal_advisories
from beacon.production_guard import verify_production_database
from beacon.vendor_modules import projection_worker


@dataclass(frozen=True)
class WorkerSettings:
    database_url: str
    tenant_id: UUID
    principal_id: UUID
    all_authorized_customers: bool = False

    @classmethod
    def from_env(cls) -> WorkerSettings:
        if (os.environ.get("BEACON_ENV") != "production"
            or os.environ.get("BEACON_DEV_AUTH") == "1"
            or os.environ.get("BEACON_ENABLE_PRODUCTION_WORKER") != "1"):
            raise RuntimeError("production worker is disabled")
        database_url = os.environ.get("BEACON_DATABASE_URL", "")
        if not database_url.startswith("postgresql+psycopg://"):
            raise RuntimeError("production worker requires PostgreSQL")
        try:
            return cls(database_url, UUID(os.environ["BEACON_WORKER_TENANT_ID"]),
                       UUID(os.environ["BEACON_WORKER_PRINCIPAL_ID"]),
                       os.environ.get("BEACON_WORKER_ALL_AUTHORIZED_CUSTOMERS") == "1")
        except (KeyError, ValueError) as exc:
            raise RuntimeError("production worker scope is invalid") from exc


def process_cycle(
    engine: Engine, principal: TrustedPrincipal, tenant_id: UUID,
    reconcile: bool = False,
) -> dict[str, object] | None:
    if reconcile:
        reconcile_tenant(engine, principal, tenant_id)
    return process_one(engine, principal, tenant_id)


def run_evaluation_loop(engine: Engine, principal: TrustedPrincipal, tenant_id: UUID) -> None:
    next_reconciliation = 0.0
    next_alert = 0.0
    cursor: ReconciliationCursor | None = None
    while True:
        if cursor is not None or time.monotonic() >= next_reconciliation:
            _, cursor = reconcile_tenant_page(engine, principal, tenant_id, cursor)
            if cursor is None:
                next_reconciliation = time.monotonic() + 30
        result = process_one(engine, principal, tenant_id)
        if time.monotonic() >= next_alert:
            next_alert = time.monotonic() + 60
            _stage_alert(engine, principal, tenant_id)
            _stage_personal(engine, principal)
        if result is None and cursor is None:
            time.sleep(0.5)


def authorized_customer_ids(engine: Engine, principal: TrustedPrincipal) -> tuple[UUID, ...]:
    """Use the ordinary directory RLS and write-grant precedence."""
    with engine.begin() as conn:
        conn.execute(select(func.set_config("beacon.directory_principal_id", str(principal.id), True)))
        scoped = select(PrincipalGrant.role).where(
            PrincipalGrant.principal_id == principal.id, PrincipalGrant.tenant_id == Tenant.id,
        ).correlate(Tenant).scalar_subquery()
        role = func.coalesce(global_role(principal.id), scoped,
                             case((Tenant.pilot_imported_by == principal.id, "analyst")))
        return tuple(conn.scalars(select(Tenant.id).where(
            Tenant.deleted_at.is_(None), Tenant.retired_at.is_(None),
            role.in_(("admin", "analyst")),
        ).order_by(Tenant.id)))


@dataclass
class CustomerWork:
    cursor: ReconciliationCursor | None = None
    reconcile_at: float = 0.0
    retry_at: float = 0.0
    alert_at: float = 0.0


def _stage_alert(engine: Engine, principal: TrustedPrincipal, tenant_id: UUID) -> None:
    try:
        stage_digest(engine, principal, tenant_id)
    except Exception as exc:  # noqa: BLE001 - optional alerts must not stop evaluation
        logging.getLogger(__name__).warning("Alert staging deferred: %s", type(exc).__name__)


def _stage_personal(engine: Engine, principal: TrustedPrincipal) -> None:
    try:
        # A scoped evaluator cannot produce a complete installation-wide count.
        with engine.begin() as conn:
            if conn.scalar(select(global_role(principal.id))) not in {"admin", "analyst"}:
                return
        customer_ids = authorized_customer_ids(engine, principal)
        stage_personal_advisories(engine, principal, customer_ids)
    except Exception as exc:  # noqa: BLE001 - optional alerts cannot stop evaluation
        logging.getLogger(__name__).warning("Personal advisory staging deferred: %s", type(exc).__name__)
    try:
        with engine.begin() as conn:
            if conn.scalar(select(global_role(principal.id))) not in {"admin", "analyst"}:
                return
        stage_global_advisories(engine, principal, authorized_customer_ids(engine, principal))
    except Exception as exc:  # noqa: BLE001 - optional alerts cannot stop evaluation
        logging.getLogger(__name__).warning("Recurring advisory staging deferred: %s", type(exc).__name__)


def run_customer_round(
    engine: Engine, principal: TrustedPrincipal, tenant_ids: Iterable[UUID],
    states: dict[UUID, CustomerWork], now: float,
) -> bool:
    """One reconciliation page and one job per customer per round."""
    active = False
    for tenant_id in tenant_ids:
        work = states.setdefault(tenant_id, CustomerWork())
        if now < work.retry_at:
            continue
        try:
            if work.cursor is not None or now >= work.reconcile_at:
                _, work.cursor = reconcile_tenant_page(engine, principal, tenant_id, work.cursor)
                if work.cursor is None:
                    work.reconcile_at = now + 30.0
            active = (process_one(engine, principal, tenant_id) is not None
                      or work.cursor is not None or active)
            if now >= work.alert_at:
                work.alert_at = now + 60
                _stage_alert(engine, principal, tenant_id)
        except (PermissionError, SQLAlchemyError) as exc:
            # One revoked grant or database failure does not starve other customers.
            work.retry_at = now + 5.0
            logging.getLogger(__name__).warning("Evaluation customer deferred: %s", type(exc).__name__)
    return active


def run_authorized_customer_loop(engine: Engine, principal: TrustedPrincipal) -> None:
    tenant_ids: tuple[UUID, ...] = ()
    states: dict[UUID, CustomerWork] = {}
    refresh_at = 0.0
    personal_at = 0.0
    while True:
        now = time.monotonic()
        if now >= refresh_at:
            try:
                tenant_ids = authorized_customer_ids(engine, principal)
            except SQLAlchemyError as exc:
                # A failed directory refresh never widens scope or keeps a stale list.
                tenant_ids = ()
                logging.getLogger(__name__).warning("Evaluation directory deferred: %s", type(exc).__name__)
            allowed = set(tenant_ids)
            states = {tenant: work for tenant, work in states.items() if tenant in allowed}
            refresh_at = now + 15.0
        active = run_customer_round(engine, principal, tenant_ids, states, now)
        if now>=personal_at:
            personal_at=now+60
            _stage_personal(engine, principal)
        if not active:
            time.sleep(0.5)


def main() -> None:
    settings = WorkerSettings.from_env()
    engine = create_engine(settings.database_url, pool_pre_ping=True)
    try:
        verify_production_database(engine)
        principal = TrustedPrincipal(settings.principal_id)
        with projection_worker(engine):
            if settings.all_authorized_customers:
                run_authorized_customer_loop(engine, principal)
            else:
                run_evaluation_loop(engine, principal, settings.tenant_id)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
