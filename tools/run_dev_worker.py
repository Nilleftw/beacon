"""Process one synthetic tenant's queued evaluations in explicit development mode."""

from __future__ import annotations

import os
from uuid import UUID

from sqlalchemy import create_engine

from fortiwatch.inventory import TrustedPrincipal
from tools.run_prod_worker import run_evaluation_loop


def main() -> None:
    if os.environ.get("FORTIWATCH_ENV") != "development" or os.environ.get("FORTIWATCH_DEV_AUTH") != "1":
        raise RuntimeError("development worker requires explicit development-only auth")
    url = os.environ.get("FORTIWATCH_DATABASE_URL", "")
    if not url.startswith("postgresql+psycopg://"):
        raise RuntimeError("development worker requires PostgreSQL")
    tenant_id = UUID(os.environ["FORTIWATCH_DEV_TENANT_ID"])
    principal = TrustedPrincipal(UUID(os.environ["FORTIWATCH_DEV_PRINCIPAL_ID"]))
    engine = create_engine(url, pool_pre_ping=True)
    try:
        run_evaluation_loop(engine, principal, tenant_id)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
