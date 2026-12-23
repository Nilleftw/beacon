"""Production worker never inherits development auth or an implicit tenant."""

from uuid import uuid4

import pytest

from tools.run_prod_worker import WorkerSettings


def test_worker_requires_explicit_production_scope(monkeypatch):
    monkeypatch.setenv("FORTIWATCH_ENV", "production")
    monkeypatch.setenv("FORTIWATCH_DATABASE_URL", "postgresql+psycopg://synthetic")
    monkeypatch.setenv("FORTIWATCH_WORKER_TENANT_ID", str(uuid4()))
    monkeypatch.setenv("FORTIWATCH_WORKER_PRINCIPAL_ID", str(uuid4()))
    monkeypatch.delenv("FORTIWATCH_ENABLE_PRODUCTION_WORKER", raising=False)
    with pytest.raises(RuntimeError, match="disabled"):
        WorkerSettings.from_env()
    monkeypatch.setenv("FORTIWATCH_ENABLE_PRODUCTION_WORKER", "1")
    monkeypatch.setenv("FORTIWATCH_DEV_AUTH", "1")
    with pytest.raises(RuntimeError, match="disabled"):
        WorkerSettings.from_env()
    monkeypatch.delenv("FORTIWATCH_DEV_AUTH", raising=False)
    assert WorkerSettings.from_env().database_url == "postgresql+psycopg://synthetic"
