"""Disposable PostgreSQL coverage for both previously deployed schema lineages."""

import os
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from fortiwatch.production_guard import EXPECTED_MIGRATION

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.integration


@pytest.mark.parametrize("start", [
    "0030_site_lifecycle", "0036_awaiting_verification", "0040_customer_lifecycle",
])
def test_carbon_directory_upgrade_keeps_retirement_teams_and_audit(start, monkeypatch):
    raw_url = os.environ.get("FORTIWATCH_DATABASE_URL")
    if not raw_url:
        pytest.skip("real PostgreSQL not configured")
    url = make_url(raw_url)
    database = "fortiwatch_migration_" + uuid4().hex
    target_url = url.set(database=database)
    owner = create_engine(url, isolation_level="AUTOCOMMIT")
    engine = create_engine(target_url)
    try:
        with owner.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{database}"'))
        monkeypatch.setenv("FORTIWATCH_DATABASE_URL", target_url.render_as_string(hide_password=False))
        config = Config(str(ROOT / "alembic.ini"))
        command.upgrade(config, start)
        site_id, closed_id, tenant_id, asset_id, principal_id = [uuid4() for _ in range(5)]
        stamp = datetime(2026, 12, 1, tzinfo=UTC)
        legacy = start == "0030_site_lifecycle"
        with engine.begin() as conn:
            if legacy:
                # The actual pilot release added this under its original revision stamp.
                conn.execute(text("ALTER TABLE assets ADD COLUMN responsible_team varchar(120)"))
            conn.execute(text("INSERT INTO tenants (id, name) VALUES (:id, 'Example workspace')"),
                         {"id": tenant_id})
            for ident, name, retired_at in ((site_id, "Current", None), (closed_id, "Closed", stamp)):
                conn.execute(text("INSERT INTO sites (tenant_id, id, name, retired_at) "
                                  "VALUES (:tenant, :site, :name, :retired)"),
                             {"tenant": tenant_id, "site": ident, "name": name, "retired": retired_at})
            conn.execute(text("INSERT INTO assets (tenant_id, id, site_id, hostname, vendor, "
                              "product, version, last_verified_at, responsible_team) "
                              "VALUES (:tenant, :asset, :site, 'device.example', 'fortinet', 'fortimanager', "
                              "'7.4.9', :stamp, 'Example team')"),
                         {"tenant": tenant_id, "asset": asset_id, "site": site_id, "stamp": stamp})
            event_names = (["CUSTOMER_RENAMED", "SITE_DECOMMISSIONED", "SITE_DELETED"]
                           if legacy else ["ASSET_CUSTOMER_CHANGED", "SITE_RETIRED"])
            for name in event_names:
                conn.execute(text("INSERT INTO audit_events (tenant_id, id, actor_id, action, object_id) "
                                  "VALUES (:tenant, :id, :actor, :action, :site)"),
                             {"tenant": tenant_id, "id": uuid4(), "actor": principal_id, "action": name,
                              "site": closed_id})
            before = conn.execute(text("SELECT * FROM audit_events ORDER BY id")).all()
        command.upgrade(config, "head")
        with engine.begin() as conn:
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalars().all() == [
                EXPECTED_MIGRATION,
            ]
            assert conn.execute(text("SELECT * FROM audit_events ORDER BY id")).all() == before
            assert conn.execute(text("SELECT retired_at, site_code FROM sites WHERE id = :site"),
                                {"site": closed_id}).one() == (stamp, None)
            assert conn.execute(text("SELECT id, name, site_code FROM sites WHERE id = :site"),
                                {"site": site_id}).one() == (site_id, "Current", None)
            assert conn.execute(text("SELECT responsible_team, external_id FROM assets WHERE id = :id"),
                                {"id": asset_id}).one() == ("Example team", None)
    finally:
        engine.dispose()
        with owner.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{database}"'))
        owner.dispose()
