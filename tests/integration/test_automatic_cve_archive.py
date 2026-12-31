"""Isolated PostgreSQL replay and restricted automatic archive controls."""

import hashlib
import json
import os
from dataclasses import asdict
from datetime import UTC, datetime
from unittest.mock import Mock
from zipfile import ZipFile

import pytest
from sqlalchemy import create_engine, insert, text
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.cve_archive import Snapshot
from beacon.db import Advisory, AdvisoryRevision
from beacon.vendor_modules import archive_download_status
from tools import cve_archive_worker
from tools.cvelist_selection import sync_auto_pending

pytestmark = pytest.mark.integration
OLD = "CVE-2026-989910"
NEW = "CVE-2026-989911"
JUNOS = "CVE-2026-989912"
FORTI = "CVE-2026-989913"
INVALID = "CVE-2026-989914"


def record(cve, vendor, product, *, state="PUBLISHED", hour="00", year=2026):
    value = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2",
        "cveMetadata": {
            "cveId": cve,
            "state": state,
            "datePublished": f"{year}-12-01T10:00:00Z",
            "dateUpdated": f"{year}-12-28T{hour}:00:00Z",
        },
        "containers": {
            "cna": {
                "title": "Synthetic archive test",
                "affected": [
                    {
                        "vendor": vendor,
                        "product": product,
                        "versions": [{"version": "0", "lessThan": "1.0", "status": "affected"}],
                    }
                ],
            }
        },
    }
    return json.dumps(value).encode()


def create_zip(directory, entries, *, baseline):
    target = directory / "temp.zip"
    with ZipFile(target, "w") as archive:
        for cve, data in entries.items():
            name = f"cves/{cve[4:8]}/989xxx/{cve}.json" if baseline else f"deltaCves/{cve}.json"
            archive.writestr(name, data)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    filename = directory / f"{'baseline' if baseline else 'delta'}-{digest}.zip"
    target.replace(filename)
    return digest, filename.stat().st_size


def publish(directory, baseline, delta, *, tag):
    snapshot = Snapshot(
        tag, "2026-12-29T01:00:00Z", baseline[0], baseline[0], baseline[1], delta[0], delta[1]
    )
    (directory / "cache.lock").touch()
    (directory / "manifest.json").write_text(json.dumps(asdict(snapshot)))
    return snapshot


def test_automatic_replay_only_reads_delta_and_keeps_native_evidence(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated archive database not configured")
    owner, _, _, _, _, _ = tenant_context
    source = create_engine(source_url)
    try:
        with owner.begin() as conn:
            conn.execute(
                text("""
                UPDATE cve_selection SET enabled=false,ready=false,available=NULL,
                    archive_baseline_sha256=NULL,archive_delta_sha256=NULL,
                    archive_cutoff_year=NULL,archive_current_ids='[]',
                    archive_baseline_failures=NULL,archive_delta_failures=NULL
            """)
            )
            conn.execute(insert(Advisory).values(vendor="fortinet", vendor_advisory_id="native-fortinet"))
            conn.execute(
                insert(AdvisoryRevision).values(
                    vendor="fortinet",
                    vendor_advisory_id="native-fortinet",
                    content_sha256="a" * 64,
                    source_url="https://example.test/fortinet",
                    raw_evidence=b"native",
                    parse_status="INCOMPLETE",
                    issues=[],
                )
            )
        assert sync_auto_pending(source, tmp_path / "missing", cutoff=2024) is False
        # A previous lab selection for Fortinet must not affect auto mode.
        with owner.begin() as conn:
            conn.execute(
                text("UPDATE cve_selection SET enabled=true WHERE vendor IN ('palo_alto','fortinet')")
            )
        base = create_zip(
            tmp_path,
            {
                OLD: record(OLD, "Palo Alto Networks", "PAN-OS"),
                FORTI: record(FORTI, "Fortinet", "FortiOS"),
                INVALID: b"not valid JSON",
            },
            baseline=True,
        )
        first = publish(tmp_path, base, create_zip(tmp_path, {}, baseline=False), tag="cve_2026-12-28_0000Z")
        cve_archive_worker.state(source, "success", first)
        assert sync_auto_pending(source, tmp_path, cutoff=2024)
        assert not sync_auto_pending(source, tmp_path, cutoff=2024)
        with owner.begin() as conn:
            assert conn.execute(
                text("""
                SELECT available,archive_baseline_failures,archive_delta_failures,ready
                FROM cve_selection WHERE vendor='palo_alto'
            """)
            ).one() == (1, 1, 0, True)
        changed = create_zip(
            tmp_path,
            {
                OLD: record(OLD, "Palo Alto Networks", "PAN-OS", state="REJECTED", hour="01"),
                NEW: record(NEW, "Palo Alto Networks", "PAN-OS", hour="01"),
                JUNOS: record(JUNOS, "Juniper Networks", "Junos OS", hour="01"),
            },
            baseline=False,
        )
        second = publish(tmp_path, base, changed, tag="cve_2026-12-28_0100Z")
        cve_archive_worker.state(source, "success", second)
        from tools import cvelist_selection

        original = cvelist_selection.iter_records
        reads = []

        def observe(path, **kwargs):
            reads.append((path.name, kwargs["expect_delta"]))
            return original(path, **kwargs)

        monkeypatch.setattr(cvelist_selection, "iter_records", observe)
        assert sync_auto_pending(source, tmp_path, cutoff=2024)
        assert reads == [(second.delta_name, True)]
        with owner.begin() as conn:
            assert conn.execute(
                text("""
                SELECT available,archive_baseline_failures,archive_delta_failures,ready
                FROM cve_selection WHERE vendor='palo_alto'
            """)
            ).one() == (1, 1, 0, True)
            status, count, details = conn.execute(
                text("""
                SELECT status,discovered,coverage_details FROM ingestion_runs
                WHERE source='CVE_LIST_LAB' AND coverage_details->>'vendor'='palo_alto'
                ORDER BY completed_at DESC LIMIT 1
            """)
            ).one()
            assert (status, count, details["archive_kind"]) == ("PARTIAL", 3, "delta")
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='palo_alto'")) == 3
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false WHERE vendor='palo_alto'"))
        assert sync_auto_pending(source, tmp_path / "missing", cutoff=2024) is False
        with owner.begin() as conn:
            conn.execute(
                text("UPDATE cve_selection SET enabled=true WHERE vendor IN ('palo_alto','juniper')")
            )
        reads.clear()
        assert sync_auto_pending(source, tmp_path, cutoff=2024)
        # Re-enabled PAN-OS is already current; a newly selected Juniper
        # gets both baseline and cumulative delta.
        assert reads == [(second.baseline_name, False), (second.delta_name, True)]
        assert not sync_auto_pending(source, tmp_path, cutoff=2024)
        with owner.begin() as conn:
            assert set(conn.execute(text("SELECT vendor,vendor_advisory_id FROM advisories")).all()) == {
                ("palo_alto", OLD),
                ("palo_alto", NEW),
                ("juniper", JUNOS),
                ("fortinet", "native-fortinet"),
            }
            assert (
                conn.scalar(text("SELECT raw_evidence FROM advisory_revisions WHERE vendor='fortinet'"))
                == b"native"
            )
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='palo_alto'")) == 3
        monkeypatch.setenv("BEACON_VENDOR_MODULES_ARCHIVE", "1")
        monkeypatch.setenv("BEACON_CVE_ARCHIVE_MODE", "auto")
        with owner.begin() as conn:
            assert archive_download_status(conn)["release_tag"] == second.tag
    finally:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
        source.dispose()


def test_download_failure_preserves_previous_snapshot_status(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated archive database not configured")
    owner, _, _, _, _, _ = tenant_context
    source = create_engine(source_url)
    monkeypatch.setenv("BEACON_VENDOR_MODULES_ARCHIVE", "1")
    monkeypatch.setenv("BEACON_CVE_ARCHIVE_MODE", "auto")
    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false"))
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='palo_alto'"))
        snap = Snapshot("cve_2026-12-28_0000Z", "2026-12-28T00:30:00Z", "a" * 64, "a" * 64, 60, "b" * 64, 22)
        cve_archive_worker.state(source, "success", snap)
        cache = Mock()
        cache.refresh.side_effect = ValueError("synthetic signed URL must not leak")
        assert cve_archive_worker.refresh_once(source, cache, Mock()) is None
        with owner.begin() as conn:
            status = archive_download_status(conn)
            assert status["state"] == "failed" and status["release_tag"] == snap.tag
            assert status["last_success_at"] is not None
            conn.execute(text("UPDATE cve_selection SET enabled=false"))
            assert archive_download_status(conn)["state"] == "paused"
        cache.refresh.reset_mock()
        assert cve_archive_worker.refresh_once(source, cache, Mock()) is None
        cache.refresh.assert_not_called()
    finally:
        source.dispose()


def test_archive_download_and_cursor_status_is_real_authenticated_api(tenant_context, monkeypatch):  # noqa: F811
    from datetime import UTC, datetime, timedelta
    from uuid import uuid4

    from fastapi.testclient import TestClient

    from beacon.api import ProductionApiSettings
    from beacon.db import ManagedLocalAccount, MspGrant
    from beacon.local_auth import LocalAuthSettings, hash_password
    from beacon.production import create_production_app
    from beacon.sessions import CSRF_COOKIE_NAME

    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1":
        pytest.skip("isolated archive database not configured")
    owner, _, tenant, _, operator, _ = tenant_context
    member = uuid4()
    member_name = f"synthetic-archive-viewer-{member.hex}"
    origin = "https://archive.example.test"
    password = "synthetic-archive-password"
    auth = LocalAuthSettings(
        origin, "synthetic-archive-session-key-for-test-only", "operator-archive",
        hash_password(password), operator.id, tenant,
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], auth, True)
    monkeypatch.setenv("BEACON_VENDOR_MODULES_ARCHIVE", "1")
    monkeypatch.setenv("BEACON_CVE_ARCHIVE_MODE", "auto")
    monkeypatch.setenv("BEACON_CVE_ARCHIVE_AVAILABLE", "1")
    monkeypatch.delenv("BEACON_CVE_LIST_LAB", raising=False)
    now = datetime.now(UTC)
    verified = "b" * 40
    tree = "c" * 40
    generation = "git-cache-" + str(uuid4())
    previous = "git-cache-" + str(uuid4())
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=member, username=member_name, password_hash=auth.password_hash, roles=["viewer"],
        ))
        conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
        conn.execute(text("UPDATE source_history_settings SET years=3"))
        conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0"))
        conn.execute(text("""
            UPDATE cve_selection SET enabled=true, ready=true, available=2,
                archive_baseline_sha256=:old,archive_delta_sha256=:old,
                archive_current_ids='["CVE-2026-1234"]',archive_git_commit=NULL,
                archive_git_cache=NULL,archive_git_parse_failures='[]',archive_git_missing_ids='[]',
                archive_cutoff_year=:cutoff,archive_product_generation=0
            WHERE vendor IN ('palo_alto','juniper')
        """), {"old": "a" * 64, "cutoff": now.year - 2})
        conn.execute(text("""
            UPDATE cve_archive_download SET state='success',checked_at=:now,last_success_at=:now,
                release_tag='legacy-snapshot',published_at=:now,git_commit=NULL,git_tree=NULL,git_cache=NULL,
                recovery_requested=0,recovery_completed=0,error_code=NULL
        """), {"now": now})

    def signin(client, username):
        assert client.post("/auth/local/login", headers={"Origin": origin},
                           json={"username": username, "password": password}).status_code == 204
        return {"Origin": origin, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}

    endpoint = "/api/sources/cve-archive/resync"
    try:
        with (
            TestClient(create_production_app(settings), base_url=origin) as admin,
            TestClient(create_production_app(settings), base_url=origin) as viewer,
        ):
            headers = signin(admin, auth.username)
            viewer_headers = signin(viewer, member_name)
            path = "/api/vendor-modules"
            result = admin.get(path).json()
            assert result["archive_status"]["state"] == "pending"
            assert result["archive_status"]["release_tag"] == "legacy-snapshot"
            assert result["archive_status"]["git_commit"] is None
            assert not next(r for r in result["items"] if r["vendor"] == "palo_alto")["ready"]
            with owner.begin() as conn:
                conn.execute(text("""
                    UPDATE cve_archive_download SET git_commit=:commit,git_tree=:tree,git_cache=:cache,
                        checked_at=:now,published_at=:old
                """), {"commit": verified, "tree": tree, "cache": generation, "now": now,
                       "old": now - timedelta(days=2)})
                conn.execute(text("""
                    UPDATE cve_selection SET archive_git_commit=:commit,archive_git_cache=:cache,
                        archive_git_parse_failures='["CVE-2026-1100","CVE-2026-1101"]',
                        archive_git_missing_ids='["CVE-2026-1234"]' WHERE vendor='palo_alto'
                """), {"commit": verified, "cache": generation})
                conn.execute(text("""
                    UPDATE cve_selection SET archive_git_commit=:commit,archive_git_cache=:cache,
                        archive_git_parse_failures='["CVE-2026-1100"]' WHERE vendor='juniper'
                """), {"commit": verified, "cache": previous})
            result = admin.get(path).json()
            status = result["archive_status"]
            assert status["state"] == "success"
            assert status["git_commit"] == verified and status["git_tree"] == tree
            assert status["parse_failures"] == 2 and "git_cache" not in status
            assert status["parse_failure_ids"] == ["CVE-2026-1100", "CVE-2026-1101"]
            assert not status["recovery_pending"]
            rows = {r["vendor"]: r for r in result["items"]}
            assert rows["palo_alto"]["ready"] and rows["palo_alto"]["archive_missing_count"] == 1
            assert not rows["juniper"]["ready"] and rows["juniper"]["archive_parse_failures"] == 0
            assert "archive_current_ids" not in rows["palo_alto"]
            assert "archive_git_missing_ids" not in rows["palo_alto"]
            health = admin.get("/api/context?source_details=true").json()
            assert health["source_health_by_vendor"]["cvelist"]["pending_modules"] == 1
            assert health["source_details_by_vendor"]["cvelist"]["download"]["parse_failures"] == 2
            assert health["source_details_by_vendor"]["cvelist"]["download"]["parse_failure_ids"] == [
                "CVE-2026-1100", "CVE-2026-1101",
            ]
            assert admin.post(endpoint).status_code == 403
            assert viewer.post(endpoint, headers=viewer_headers).status_code == 403
            queued = admin.post(endpoint, headers=headers)
            assert queued.status_code == 202 and queued.json() == {"queued": True, "request": 1}
            assert admin.post(endpoint, headers=headers).json() == queued.json()
            assert admin.get(path).json()["archive_status"]["recovery_pending"]
            with owner.begin() as conn:
                assert conn.scalar(text(
                    "SELECT count(*) FROM audit_events WHERE action='CVE_ARCHIVE_RESYNC_REQUESTED'"
                )) == 1
                conn.execute(text("UPDATE cve_archive_download SET state='failed',error_code='integrity'"))
            failed = admin.get(path).json()["archive_status"]
            assert failed["git_commit"] == verified and failed["error_code"] == "integrity"
            assert failed["state"] == "failed" and failed["recovery_pending"]
            with owner.begin() as conn:
                conn.execute(text("""
                    UPDATE cve_archive_download SET state='success',error_code=NULL,recovery_completed=1,
                        checked_at=:old
                """), {"old": now - timedelta(hours=1)})
            assert admin.get(path).json()["archive_status"]["state"] == "stale"
            monkeypatch.setenv("BEACON_CVE_ARCHIVE_AVAILABLE", "0")
            assert admin.post(endpoint, headers=headers).status_code == 409
            monkeypatch.setenv("BEACON_CVE_ARCHIVE_AVAILABLE", "1")
            with owner.begin() as conn:
                conn.execute(text("UPDATE cve_selection SET enabled=false"))
            assert admin.post(endpoint, headers=headers).status_code == 409
            assert admin.get(path).json()["archive_status"]["state"] == "paused"
    finally:
        with owner.begin() as conn:
            conn.execute(text("""
                UPDATE cve_selection SET enabled=false,ready=false, archive_git_commit=NULL,
                    archive_git_cache=NULL, archive_git_parse_failures='[]', archive_git_missing_ids='[]'
            """))
            conn.execute(text("""
                UPDATE cve_archive_download SET state='idle',checked_at=NULL,last_success_at=NULL,
                    release_tag=NULL,published_at=NULL,git_commit=NULL,git_tree=NULL,git_cache=NULL,
                    recovery_requested=0,recovery_completed=0,error_code=NULL
            """))
            conn.execute(text("UPDATE source_history_settings SET years=NULL"))

def test_live_history_window_reindexes_verified_cache_and_retains_prior_evidence(tenant_context, tmp_path):  # noqa: F811
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated archive database not configured")
    owner, _, _, _, _, _ = tenant_context
    source = create_engine(source_url)
    year = datetime.now(UTC).year
    recent, older = f"CVE-{year}-989990", f"CVE-{year - 1}-989991"
    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='palo_alto'"))
            conn.execute(text("UPDATE source_history_settings SET years=1"))
        base = create_zip(tmp_path, {
            recent: record(recent, "Palo Alto Networks", "PAN-OS", year=year),
            older: record(older, "Palo Alto Networks", "PAN-OS", year=year - 1),
        }, baseline=True)
        snapshot = publish(tmp_path, base, create_zip(tmp_path, {}, baseline=False),
                           tag="cve_2026-12-28_0000Z")
        cve_archive_worker.state(source, "success", snapshot)
        cache = tmp_path / snapshot.baseline_name
        before = cache.stat()
        assert sync_auto_pending(source, tmp_path)
        with owner.begin() as conn:
            assert set(conn.scalars(text("SELECT vendor_advisory_id FROM advisories"))) == {recent}
            assert conn.scalar(text("SELECT available FROM cve_selection WHERE vendor='palo_alto'")) == 1
            conn.execute(text("UPDATE source_history_settings SET years=2"))
        assert sync_auto_pending(source, tmp_path)
        with owner.begin() as conn:
            assert set(conn.scalars(text("SELECT vendor_advisory_id FROM advisories"))) == {recent, older}
            assert conn.scalar(text("SELECT available FROM cve_selection WHERE vendor='palo_alto'")) == 2
            conn.execute(text("UPDATE source_history_settings SET years=1"))
        assert sync_auto_pending(source, tmp_path)
        assert not sync_auto_pending(source, tmp_path)
        with owner.begin() as conn:
            assert set(conn.scalars(text("SELECT vendor_advisory_id FROM advisories"))) == {recent, older}
            assert conn.scalar(text("SELECT available FROM cve_selection WHERE vendor='palo_alto'")) == 1
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 2
        after = cache.stat()
        assert (after.st_ino, after.st_mtime_ns, after.st_size) == (
            before.st_ino, before.st_mtime_ns, before.st_size)
    finally:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
            conn.execute(text("UPDATE source_history_settings SET years=NULL"))
        source.dispose()


def test_product_selection_widens_verified_archive_replay_without_erasing_evidence(tenant_context, tmp_path):  # noqa:F811
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated archive database not configured")
    owner, _, _, _, _, _ = tenant_context
    source = create_engine(source_url)
    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='juniper'"))
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['junos os'],generation=1 "
                              "WHERE vendor='juniper'"))
        recent, evolved, unknown = "CVE-2026-989920", "CVE-2026-989921", "CVE-2026-989922"
        base = create_zip(tmp_path, {
            recent: record(recent, "Juniper Networks", "Junos OS"),
            evolved: record(evolved, "Juniper Networks", "Junos OS Evolved"),
            unknown: record(unknown, "Juniper Networks", "Future product without verified mapping"),
        }, baseline=True)
        snapshot = publish(tmp_path, base, create_zip(tmp_path, {}, baseline=False),
                           tag="cve_2026-12-28_0000Z")
        cve_archive_worker.state(source, "success", snapshot)
        assert sync_auto_pending(source, tmp_path)
        with owner.begin() as conn:
            assert set(conn.scalars(text("SELECT vendor_advisory_id FROM advisories"))) == {recent, unknown}
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=2 "
                              "WHERE vendor='juniper'"))
        assert sync_auto_pending(source, tmp_path)
        with owner.begin() as conn:
            assert set(conn.scalars(text("SELECT vendor_advisory_id FROM advisories"))) == {
                recent, evolved, unknown}
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['junos os'],generation=3 "
                              "WHERE vendor='juniper'"))
        delta = create_zip(tmp_path, {evolved: record(evolved, "Juniper Networks", "Junos OS Evolved",
                                                     state="REJECTED", hour="01")}, baseline=False)
        changed = publish(tmp_path, base, delta, tag="cve_2026-12-28_0100Z")
        cve_archive_worker.state(source, "success", changed)
        assert sync_auto_pending(source, tmp_path)
        assert not sync_auto_pending(source, tmp_path)
        with owner.begin() as conn:
            assert set(conn.scalars(text("SELECT vendor_advisory_id FROM advisories"))) == {
                recent, evolved, unknown}
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor_advisory_id=:id"),
                               {"id": evolved}) == 2
            assert conn.scalar(text("SELECT archive_product_generation FROM cve_selection "
                                    "WHERE vendor='juniper'")) == 3
    finally:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0"))
        source.dispose()
