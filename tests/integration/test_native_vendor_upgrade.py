"""Upgrade an isolated copy of the exact v0.1.3 database schema."""

import os
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, insert, text
from sqlalchemy.engine import make_url

from beacon.db import (
    Advisory,
    AdvisoryRevision,
    Asset,
    AuditEvent,
    EvaluationHistory,
    Finding,
    PrincipalGrant,
    Site,
    Tenant,
    WorkflowEvent,
)
from beacon.production_guard import EXPECTED_MIGRATION
from beacon.vendor_modules import NATIVE, native_state

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("old_automatic", [False, True])
def test_upgrade_v013_preserves_inventory_findings_history_and_native_feeds(monkeypatch, old_automatic):
    raw_url = os.environ.get("BEACON_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not raw_url:
        pytest.skip("isolated catalog lab not configured")
    url = make_url(raw_url)
    database = "beacon_native_upgrade_" + uuid4().hex
    target_url = url.set(database=database)
    owner = create_engine(url, isolation_level="AUTOCOMMIT")
    engine = create_engine(target_url)
    try:
        with owner.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{database}"'))
        monkeypatch.setenv("BEACON_DATABASE_URL", target_url.render_as_string(hide_password=False))
        config = Config(str(ROOT / "alembic.ini"))
        command.upgrade(config, "0107_beacon_namespace")
        tenant, site, asset, actor = (uuid4() for _ in range(4))
        digest, fingerprint = "a" * 64, "b" * 64
        tables = (
            "tenants",
            "principal_grants",
            "sites",
            "assets",
            "advisories",
            "advisory_revisions",
            "findings",
            "evaluation_history",
            "workflow_events",
            "audit_events",
        )
        with engine.begin() as conn:
            conn.execute(text("UPDATE msrc_settings SET automatic_enabled=:value"), {"value": old_automatic})
            conn.execute(insert(Tenant).values(id=tenant, name="Synthetic customer"))
            conn.execute(insert(PrincipalGrant).values(tenant_id=tenant, principal_id=actor, role="admin"))
            conn.execute(insert(Site).values(tenant_id=tenant, id=site, name="Synthetic site"))
            conn.execute(
                insert(Asset).values(
                    tenant_id=tenant,
                    id=asset,
                    site_id=site,
                    hostname="synthetic-firewall.example",
                    vendor="fortinet",
                    product="fortios",
                    version="7.4.8",
                    last_verified_at=datetime(2026, 12, 1, tzinfo=UTC),
                )
            )
            for vendor in sorted(NATIVE):
                conn.execute(insert(Advisory).values(vendor=vendor, vendor_advisory_id=f"synthetic-{vendor}"))
                conn.execute(
                    insert(AdvisoryRevision).values(
                        vendor=vendor,
                        vendor_advisory_id=f"synthetic-{vendor}",
                        content_sha256=digest,
                        source_url=f"https://example.test/{vendor}",
                        raw_evidence=b"synthetic",
                        parse_status="INCOMPLETE",
                        issues=[],
                    )
                )
            evidence = dict(
                tenant_id=tenant, asset_id=asset, vendor="fortinet", vendor_advisory_id="synthetic-fortinet"
            )
            conn.execute(
                insert(Finding).values(
                    **evidence,
                    latest_revision_sha256=digest,
                    latest_asset_fingerprint=fingerprint,
                    match_state="AFFECTED",
                    exposure_state="UNKNOWN",
                    reason="Synthetic observation",
                    evidence_pointers=[],
                )
            )
            conn.execute(
                insert(EvaluationHistory).values(
                    **evidence,
                    id=uuid4(),
                    revision_sha256=digest,
                    asset_fingerprint=fingerprint,
                    match_state="AFFECTED",
                    exposure_state="UNKNOWN",
                    reason="Synthetic observation",
                    evidence_pointers=[],
                )
            )
            conn.execute(
                insert(WorkflowEvent).values(
                    **evidence,
                    id=uuid4(),
                    state="INVESTIGATING",
                    reason="Synthetic investigation",
                    actor_id=actor,
                    revision_sha256=digest,
                    asset_fingerprint=fingerprint,
                )
            )
            conn.execute(
                insert(AuditEvent).values(
                    tenant_id=tenant,
                    id=uuid4(),
                    actor_id=actor,
                    action="WORKFLOW_CHANGED",
                    object_id=asset,
                )
            )
            before = {
                table: set(conn.execute(text(f"SELECT row_to_json(t)::text FROM {table} t")).scalars())
                for table in tables
            }
        command.upgrade(config, "head")
        with engine.begin() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == EXPECTED_MIGRATION
            assert native_state(conn) == {"fortinet": True, "cisco": True, "microsoft": old_automatic}
            assert not conn.scalar(text("SELECT count(*) FROM cve_selection WHERE enabled"))
            assert conn.scalar(text("SELECT count(*) FROM vendor_product_settings "
                                    "WHERE products IS NULL AND generation=0")) == 6
            after = {
                table: set(conn.execute(text(f"SELECT row_to_json(t)::text FROM {table} t")).scalars())
                for table in tables
            }
            assert after == before
    finally:
        engine.dispose()
        with owner.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{database}"'))
        owner.dispose()
