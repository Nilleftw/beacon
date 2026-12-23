from uuid import uuid4

from fortiwatch.inventory import TrustedPrincipal
from tools import run_prod_worker as worker


def test_pilot_opt_in_does_not_change_default_scope(monkeypatch):
    for key, value in {
        "FORTIWATCH_ENV": "production",
        "FORTIWATCH_ENABLE_PRODUCTION_WORKER": "1",
        "FORTIWATCH_DATABASE_URL": "postgresql+psycopg://synthetic",
        "FORTIWATCH_WORKER_TENANT_ID": str(uuid4()),
        "FORTIWATCH_WORKER_PRINCIPAL_ID": str(uuid4()),
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("FORTIWATCH_WORKER_ALL_AUTHORIZED_CUSTOMERS", raising=False)
    assert not worker.WorkerSettings.from_env().all_authorized_customers
    monkeypatch.setenv("FORTIWATCH_WORKER_ALL_AUTHORIZED_CUSTOMERS", "1")
    assert worker.WorkerSettings.from_env().all_authorized_customers


def test_customer_round_revoked_grant_does_not_block_another_customer(monkeypatch):
    denied, allowed = uuid4(), uuid4()
    principal = TrustedPrincipal(uuid4())
    events = []
    def reconcile(_engine, _principal, tenant, cursor):
        events.append(("reconcile", tenant))
        if tenant == denied:
            raise PermissionError
        return 0, None

    def process(_engine, _principal, tenant):
        events.append(("process", tenant))
        return {"status": "DONE"}

    monkeypatch.setattr(worker, "reconcile_tenant_page", reconcile)
    monkeypatch.setattr(worker, "process_one", process)
    states = {}
    assert worker.run_customer_round(None, principal, (denied, allowed), states, 0)
    assert worker.run_customer_round(None, principal, (denied, allowed), states, 1)
    assert events == [
        ("reconcile", denied),
        ("reconcile", allowed),
        ("process", allowed),
        ("process", allowed),
    ]
