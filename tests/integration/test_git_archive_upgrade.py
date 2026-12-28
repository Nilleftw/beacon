"""Upgrade an isolated copy of the exact preceding product-selection schema."""

import os
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]


def test_upgrade_retains_legacy_archive_state_without_claiming_git_cursor(monkeypatch):
    raw_url = os.environ.get("BEACON_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not raw_url:
        pytest.skip("isolated catalog lab not configured")
    url = make_url(raw_url)
    database = "beacon_git_upgrade_" + uuid4().hex
    target_url = url.set(database=database)
    owner = create_engine(url, isolation_level="AUTOCOMMIT")
    engine = create_engine(target_url)
    try:
        with owner.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{database}"'))
        monkeypatch.setenv("BEACON_DATABASE_URL", target_url.render_as_string(hide_password=False))
        config = Config(str(ROOT / "alembic.ini"))
        command.upgrade(config, "0117_vendor_products")
        with engine.begin() as conn:
            conn.execute(text("""
                UPDATE cve_selection SET enabled=true,ready=true,available=1,
                    archive_baseline_sha256=:sha,archive_delta_sha256=:sha,
                    archive_cutoff_year=2024,archive_current_ids='["CVE-2026-1234"]',
                    archive_product_generation=3,archive_baseline_failures=2
                WHERE vendor='palo_alto'
            """), {"sha": "a" * 64})
            conn.execute(text("""
                UPDATE cve_archive_download SET state='success',checked_at=now(),last_success_at=now(),
                    release_tag='legacy-snapshot',published_at=now(),
                    baseline_sha256=:sha,delta_sha256=:sha
            """), {"sha": "a" * 64})
            before_selection = conn.execute(text("""
                SELECT row_to_json(s)::jsonb FROM cve_selection s WHERE vendor='palo_alto'
            """)).scalar_one()
            before_download = conn.execute(text("""
                SELECT row_to_json(d)::jsonb FROM cve_archive_download d
            """)).scalar_one()
        command.upgrade(config, "head")
        with engine.begin() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "0118_archive_git"
            after_selection = conn.execute(text("""
                SELECT row_to_json(s)::jsonb FROM cve_selection s WHERE vendor='palo_alto'
            """)).scalar_one()
            after_download = conn.execute(text("""
                SELECT row_to_json(d)::jsonb FROM cve_archive_download d
            """)).scalar_one()
            assert {k: after_selection[k] for k in before_selection} == before_selection
            assert {k: after_download[k] for k in before_download} == before_download
            assert after_selection["archive_git_commit"] is None
            assert after_selection["archive_git_cache"] is None
            assert after_selection["archive_git_parse_failures"] == []
            assert after_selection["archive_git_missing_ids"] == []
            assert after_download["git_commit"] is None
            assert after_download["git_tree"] is None
            assert after_download["git_cache"] is None
            assert after_download["recovery_requested"] == after_download["recovery_completed"] == 0
            assert after_download["error_code"] is None
    finally:
        engine.dispose()
        with owner.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{database}"'))
        owner.dispose()
