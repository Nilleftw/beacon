"""Synthetic PostgreSQL source-role worker: verified revision and manual recovery."""

import os
from unittest.mock import Mock

import pytest
from sqlalchemy import create_engine, text
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.cve_git_cache import GitFailure, GitSnapshot
from tools.cve_archive_worker import refresh_git_once
from tools.cvelist_selection import record_auto_failure

pytestmark = pytest.mark.integration


def test_git_worker_requests_state_and_source_role(tenant_context):  # noqa: F811
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated source role unavailable")
    owner, _, _, _, _, _ = tenant_context
    source = create_engine(source_url)
    one = GitSnapshot("a" * 40, "b" * 40, "2026-12-28T15:00:00+00:00", "git-cache-" + "1" * 32)
    two = GitSnapshot("c" * 40, "d" * 40, "2026-12-28T16:00:00+00:00", "git-cache-" + "2" * 32)
    three = GitSnapshot(two.commit, two.tree, two.published_at, "git-cache-" + "3" * 32)
    cache = Mock()
    try:
        with owner.begin() as conn:
            conn.execute(
                text(
                    "UPDATE cve_selection SET enabled=false "
                    "WHERE vendor IN ('palo_alto','juniper','ubiquiti','mikrotik')"
                )
            )
            conn.execute(
                text("""UPDATE cve_archive_download SET state='idle',git_commit=NULL,git_tree=NULL,
                git_cache=NULL,recovery_requested=0,recovery_completed=0,error_code=NULL,
                automatic_recovery_at=NULL WHERE singleton""")
            )
        assert refresh_git_once(source, cache) is None
        cache.refresh.assert_not_called()
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='juniper'"))
        cache.refresh.return_value = one
        assert refresh_git_once(source, cache) == one
        assert not cache.refresh.call_args.kwargs["force"]
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_archive_download SET recovery_requested=1 WHERE singleton"))
        cache.refresh.side_effect = GitFailure("transport")
        assert refresh_git_once(source, cache) is None
        assert cache.refresh.call_args.kwargs["force"]
        with owner.begin() as conn:
            assert conn.execute(
                text("""SELECT state,git_commit,recovery_completed,error_code
                FROM cve_archive_download WHERE singleton""")
            ).one() == ("failed", one.commit, 0, "transport")
        cache.refresh.side_effect = None
        cache.refresh.return_value = two
        assert refresh_git_once(source, cache) == two
        assert cache.refresh.call_args.kwargs["force"]
        with owner.begin() as conn:
            assert conn.execute(
                text("""SELECT state,git_commit,git_tree,git_cache,recovery_completed,error_code
                FROM cve_archive_download WHERE singleton""")
            ).one() == ("success", two.commit, two.tree, two.repo, 1, None)
        # DB-only importer reports integrity against the current generation.
        record_auto_failure(source, reset_cursor=True, git=True)
        cache.refresh.return_value = three
        assert refresh_git_once(source, cache) == three
        assert cache.refresh.call_args.kwargs["force"]
        # A previous generation's failure must not force another clone.
        assert refresh_git_once(source, cache) == three
        assert not cache.refresh.call_args.kwargs["force"]
        # Persistent importer integrity failure in the replacement must not
        # create another large download every check. Manual resync remains available.
        record_auto_failure(source, reset_cursor=True, git=True)
        assert refresh_git_once(source, cache) is None
        assert not cache.refresh.call_args.kwargs["force"]
        record_auto_failure(source, reset_cursor=False, git=True)
        assert refresh_git_once(source, cache) == three
        assert not cache.refresh.call_args.kwargs["force"]
    finally:
        source.dispose()


def test_upgrade_from_0117_preserves_legacy_cache_cursors_and_vendor_policy(monkeypatch):
    from pathlib import Path
    from uuid import uuid4

    from alembic import command
    from alembic.config import Config
    from sqlalchemy.engine import make_url

    raw_url = os.environ.get("BEACON_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not raw_url:
        pytest.skip("isolated upgrade database not configured")
    url = make_url(raw_url)
    database = "beacon_git_upgrade_" + uuid4().hex
    target = url.set(database=database)
    owner = create_engine(url, isolation_level="AUTOCOMMIT")
    engine = create_engine(target)
    fields = (
        "vendor,enabled,ready,available,archive_baseline_sha256,archive_delta_sha256,"
        "archive_cutoff_year,archive_current_ids,archive_baseline_failures,archive_delta_failures,"
        "archive_product_generation"
    )
    try:
        with owner.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{database}"'))
        monkeypatch.setenv("BEACON_DATABASE_URL", target.render_as_string(hide_password=False))
        config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
        command.upgrade(config, "0117_vendor_products")
        with engine.begin() as conn:
            conn.execute(
                text("""UPDATE cve_selection SET enabled=true,ready=true,available=1,
                archive_baseline_sha256=:base,archive_delta_sha256=:delta,archive_cutoff_year=2026,
                archive_current_ids='["CVE-2026-1000"]',archive_baseline_failures=2,archive_delta_failures=0
                WHERE vendor='juniper'"""),
                {"base": "a" * 64, "delta": "b" * 64},
            )
            conn.execute(text("UPDATE native_vendor_modules SET enabled=false WHERE vendor='microsoft'"))
            conn.execute(text("UPDATE source_history_settings SET years=1 WHERE singleton"))
            conn.execute(text("UPDATE vendor_product_settings SET generation=3 WHERE vendor='juniper'"))
            before = conn.execute(text(f"SELECT {fields} FROM cve_selection ORDER BY vendor")).all()
            policies = conn.execute(text(
                "SELECT vendor,products,generation FROM vendor_product_settings ORDER BY vendor"
            )).all()
            native = conn.execute(text("SELECT * FROM native_vendor_modules ORDER BY vendor")).all()
        command.upgrade(config, "head")
        with engine.begin() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == (
                "0128_hpe_catalog_scope")
            assert conn.execute(text(f"SELECT {fields} FROM cve_selection ORDER BY vendor")).all() == before
            assert (
                conn.execute(text("SELECT vendor,products,generation FROM vendor_product_settings "
                                      "WHERE vendor NOT IN "
                                      "('hpe','mikrotik','netgate') ORDER BY vendor")).all() == policies
            )
            assert conn.execute(text("""SELECT vendor,products,generation FROM vendor_product_settings
                WHERE vendor IN ('hpe','mikrotik','netgate') ORDER BY vendor""")).all() == [
                    ('hpe', None, 0), ('mikrotik', None, 0), ('netgate', None, 0)]
            assert conn.execute(text("SELECT * FROM native_vendor_modules ORDER BY vendor")).all() == native
            assert conn.scalar(text("SELECT years FROM source_history_settings WHERE singleton")) == 1
            assert not conn.scalar(
                text("SELECT count(*) FROM cve_selection WHERE archive_git_commit IS NOT NULL")
            )
            assert conn.execute(
                text("SELECT recovery_requested,recovery_completed,git_commit FROM cve_archive_download")
            ).one() == (0, 0, None)
    finally:
        engine.dispose()
        with owner.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{database}"'))
        owner.dispose()
