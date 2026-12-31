"""Synthetic PostgreSQL acceptance for the network-free Git archive importer."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from test_automatic_cve_archive import record
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.cve_git_cache import ACTIVE, CONFIG, _snapshot
from tools import cvelist_selection as selection

pytestmark = pytest.mark.integration
OLD = "CVE-2026-989910"
REMOVED = "CVE-2026-989911"
JUNOS = "CVE-2026-989912"
INVALID = "CVE-2026-989913"
NEW = "CVE-2026-989914"
EVOLVED = "CVE-2026-989915"
HISTORICAL = "CVE-2024-989916"


def git(directory, *args):
    return subprocess.check_output(["git", "-C", str(directory), *args],
                                   stderr=subprocess.DEVNULL).decode().strip()


class SyntheticGit:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.work = directory / "work"
        self.work.mkdir()
        git(self.work, "init", "--object-format=sha1")
        git(self.work, "config", "user.name", "Synthetic test")
        git(self.work, "config", "user.email", "synthetic@example.test")
        (directory / "cache.lock").touch()
        self.repo = directory / ("git-cache-" + uuid4().hex)
        git(self.work, "init", "--bare", str(self.repo))
        (self.repo / "config").write_text(CONFIG)

    def publish(self, changes):
        for cve, raw in changes.items():
            target = self.work / f"cves/{cve[4:8]}/{int(cve[9:]) // 1000}xxx/{cve}.json"
            if raw is None:
                target.unlink()
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
        git(self.work, "add", "--all")
        git(self.work, "commit", "-m", "synthetic Git update")
        commit = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", str(self.repo), f"HEAD:{ACTIVE}")
        snapshot = _snapshot(self.repo, commit)
        (self.directory / "git-manifest.json").write_text(json.dumps(asdict(snapshot)))
        return snapshot

    def replace_same_commit(self):
        self.repo = self.directory / ("git-cache-" + uuid4().hex)
        git(self.work, "init", "--bare", str(self.repo))
        (self.repo / "config").write_text(CONFIG)
        git(self.work, "push", str(self.repo), f"HEAD:{ACTIVE}")
        snapshot = _snapshot(self.repo, git(self.work, "rev-parse", "HEAD"))
        (self.directory / "git-manifest.json").write_text(json.dumps(asdict(snapshot)))
        return snapshot


def rows(conn):
    return {row.vendor: row for row in conn.execute(text("""
        SELECT vendor,available,ready,archive_git_commit,archive_git_cache,archive_git_parse_failures,
            archive_git_missing_ids,archive_current_ids FROM cve_selection
        WHERE vendor IN ('palo_alto','juniper')
    """))}


def test_git_replay_selection_removal_policy_and_recovery(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated archive database not configured")
    owner, _, _, _, _, _ = tenant_context
    source = create_engine(source_url)
    real_iter = selection.iter_git_records
    calls = []

    def observe(repo, commit, prior, **kwargs):
        calls.append((commit, prior))
        yield from real_iter(repo, commit, prior, **kwargs)

    monkeypatch.setattr(selection, "iter_git_records", observe)
    try:
        with owner.begin() as conn:
            conn.execute(text("""
                UPDATE cve_selection SET enabled=false,ready=false,available=NULL,
                    archive_git_commit=NULL,archive_git_cache=NULL,archive_git_parse_failures='[]',
                    archive_git_missing_ids='[]',archive_cutoff_year=NULL,archive_current_ids='[]'
            """))
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0"))
        assert not selection.sync_git_pending(source, tmp_path / "missing", cutoff=2026)
        repo = SyntheticGit(tmp_path)
        first = repo.publish({
            OLD: record(OLD, "Palo Alto Networks", "PAN-OS"),
            REMOVED: record(REMOVED, "Palo Alto Networks", "PAN-OS"),
            JUNOS: record(JUNOS, "Juniper Networks", "Junos OS"),
            EVOLVED: record(EVOLVED, "Juniper Networks", "Junos OS Evolved"),
            HISTORICAL: record(HISTORICAL, "Juniper Networks", "Junos OS", year=2024),
            INVALID: b"invalid JSON",
        })
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true "
                              "WHERE vendor IN ('palo_alto','juniper')"))
        assert selection.sync_git_pending(source, tmp_path, cutoff=2026)
        assert calls == [(first.commit, None)]
        assert not selection.sync_git_pending(source, tmp_path, cutoff=2026)
        with owner.begin() as conn:
            state = rows(conn)
            assert state["palo_alto"].available == state["juniper"].available == 2
            assert all(row.ready and row.archive_git_parse_failures == [INVALID] for row in state.values())
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 4
        calls.clear()
        changed = record(OLD, "Juniper Networks", "Junos OS", hour="01")
        second = repo.publish({
            OLD: changed, REMOVED: None, JUNOS: record(JUNOS, "Juniper Networks", "Junos OS",
                                                      hour="01", state="REJECTED"),
            NEW: record(NEW, "Palo Alto Networks", "PAN-OS", hour="01"),
            INVALID: record(INVALID, "Other vendor", "Other product", hour="01"),
        })
        assert selection.sync_git_pending(source, tmp_path, cutoff=2026)
        assert calls == [(second.commit, first.commit)]
        with owner.begin() as conn:
            state = rows(conn)
            assert state["palo_alto"].available == 1 and state["juniper"].available == 2
            assert state["palo_alto"].archive_git_missing_ids == [REMOVED]
            assert state["juniper"].archive_git_missing_ids == []
            assert all(row.archive_git_parse_failures == [] for row in state.values())
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 8
            assert conn.execute(text("""
                SELECT content_sha256,raw_evidence FROM advisory_revisions
                WHERE vendor='palo_alto' AND vendor_advisory_id=:id AND content_sha256=:digest
            """), {"id": OLD, "digest": hashlib.sha256(changed).hexdigest()}).one().raw_evidence == changed
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor_advisory_id=:id"),
                               {"id": REMOVED}) == 1
            latest = conn.execute(text("""
                SELECT coverage_details,status FROM ingestion_runs WHERE source='CVE_LIST_LAB'
                AND coverage_details->>'vendor'='palo_alto' ORDER BY completed_at DESC,id DESC LIMIT 1
            """)).one()
            assert latest.status == "PARTIAL" and latest.coverage_details["missing_records"] == 1
            # Narrowing changes only future eligible source counts, never retained history.
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['junos os'],generation=1 "
                              "WHERE vendor='juniper'"))
        calls.clear()
        assert selection.sync_git_pending(source, tmp_path, cutoff=2026)
        assert calls == [(second.commit, None)]
        with owner.begin() as conn:
            assert rows(conn)["juniper"].available == 1
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 8
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=2 "
                              "WHERE vendor='juniper'"))
        calls.clear()
        assert selection.sync_git_pending(source, tmp_path, cutoff=2024)
        assert calls == [(second.commit, None)]
        with owner.begin() as conn:
            state = rows(conn)
            assert state["juniper"].available == 3
            assert state["palo_alto"].archive_git_missing_ids == [REMOVED]
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 9
            # A pruned cursor falls back to one full LOCAL scan, never network.
            conn.execute(text("UPDATE cve_selection SET archive_git_commit=:missing WHERE vendor='juniper'"),
                         {"missing": "1" * 40})
        calls.clear()
        assert selection.sync_git_pending(source, tmp_path, cutoff=2024)
        assert calls == [(second.commit, None)]
        calls.clear()
        same = repo.replace_same_commit()
        assert same.commit == second.commit and same.repo != second.repo
        assert selection.sync_git_pending(source, tmp_path, cutoff=2024)
        assert calls == [(same.commit, None)]
        with owner.begin() as conn:
            state = rows(conn)
            assert all(row.archive_git_cache == same.repo for row in state.values())
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 9
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false WHERE vendor='palo_alto'"))
        calls.clear()
        restored = record(REMOVED, "Palo Alto Networks", "PAN-OS", hour="02")
        third = repo.publish({REMOVED: restored})
        assert selection.sync_git_pending(source, tmp_path, cutoff=2024)
        assert calls == [(third.commit, same.commit)]
        with owner.begin() as conn:
            assert rows(conn)["palo_alto"].archive_git_commit == same.commit
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='palo_alto'"))
        calls.clear()
        assert selection.sync_git_pending(source, tmp_path, cutoff=2024)
        assert calls == [(third.commit, same.commit)]
        with owner.begin() as conn:
            assert rows(conn)["palo_alto"].archive_git_missing_ids == []
            assert rows(conn)["palo_alto"].available == 2
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 10
        with owner.begin() as conn:
            failed_before = conn.scalar(text("""
                SELECT count(*) FROM ingestion_runs WHERE status='FAILED'
                AND coverage_details->>'archive_kind'='automatic_git'
            """))
        selection.record_auto_failure(source, reset_cursor=True, git=True)
        with owner.begin() as conn:
            assert all(not row.ready and row.archive_git_commit is None for row in rows(conn).values())
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 10
            assert conn.scalar(text("""
                SELECT count(*) FROM ingestion_runs WHERE status='FAILED'
                AND coverage_details->>'archive_kind'='automatic_git'
            """)) == failed_before + 2
    finally:
        source.dispose()
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0"))


def test_git_correction_reaches_real_evaluation_worker(tenant_context, tmp_path):  # noqa: F811
    from beacon.inventory import AssetInput, create_asset, create_site
    from tools.run_prod_worker import process_cycle

    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated archive database not configured")
    owner, app, tenant, _, principal, _ = tenant_context
    source = create_engine(source_url)
    repo = SyntheticGit(tmp_path)

    def evidence(status, hour):
        value = json.loads(record(OLD, "Palo Alto Networks", "PAN-OS", hour=hour))
        value["containers"]["cna"]["affected"][0]["versions"] = [
            {"version": "10.2.7", "status": status}
        ]
        return json.dumps(value).encode()

    try:
        with owner.begin() as conn:
            conn.execute(text("""
                UPDATE cve_selection SET enabled=false,ready=false,available=NULL,
                    archive_git_commit=NULL,archive_git_cache=NULL,archive_git_parse_failures='[]',
                    archive_git_missing_ids='[]',archive_cutoff_year=NULL,archive_current_ids='[]'
            """))
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0"))
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='palo_alto'"))
        first = evidence("affected", "00")
        repo.publish({OLD: first})
        assert selection.sync_git_pending(source, tmp_path, cutoff=2026)
        site = create_site(app, principal, tenant, "Synthetic Git Site")
        asset = create_asset(app, principal, tenant, AssetInput(site, "synthetic-fw.example.test",
                                                               "palo_alto", "PAN-OS", "10.2.7"))
        outcome = process_cycle(app, principal, tenant, reconcile=True)
        assert outcome is not None and outcome["status"] == "DONE" and outcome["match_state"] == "AFFECTED"
        with owner.begin() as conn:
            prior = conn.execute(text("""
                SELECT latest_revision_sha256,match_state FROM findings WHERE asset_id=:id
            """), {"id": asset}).one()
            assert prior.match_state == "AFFECTED"
            assert prior.latest_revision_sha256 == hashlib.sha256(first).hexdigest()
        corrected = evidence("unaffected", "01")
        repo.publish({OLD: corrected})
        assert selection.sync_git_pending(source, tmp_path, cutoff=2026)
        outcome = process_cycle(app, principal, tenant, reconcile=True)
        assert (outcome is not None and outcome["status"] == "DONE"
                and outcome["match_state"] == "NOT_AFFECTED")
        with owner.begin() as conn:
            latest = conn.execute(text("""
                SELECT latest_revision_sha256,match_state FROM findings WHERE asset_id=:id
            """), {"id": asset}).one()
            assert latest.latest_revision_sha256 == hashlib.sha256(corrected).hexdigest()
            assert conn.scalar(text("SELECT count(*) FROM evaluation_history WHERE asset_id=:id"),
                               {"id": asset}) == 2
        # No source disappearance is represented as a fictitious rejection or fix.
        repo.publish({OLD: None})
        assert selection.sync_git_pending(source, tmp_path, cutoff=2026)
        assert process_cycle(app, principal, tenant, reconcile=True) is None
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT match_state FROM findings WHERE asset_id=:id"),
                               {"id": asset}) == "NOT_AFFECTED"
            assert rows(conn)["palo_alto"].archive_git_missing_ids == [OLD]
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 2
        # A conflicting byte change at the same or earlier dateUpdated must
        # never overwrite the prior immutable evidence under the legacy guard.
        repo.publish({OLD: evidence("affected", "01")})
        assert selection.sync_git_pending(source, tmp_path, cutoff=2026)
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 2
            state = rows(conn)["palo_alto"]
            assert state.archive_git_missing_ids == [OLD] and state.available == 0
            status, details = conn.execute(text("""
                SELECT status,coverage_details FROM ingestion_runs WHERE source='CVE_LIST_LAB'
                AND coverage_details->>'vendor'='palo_alto' ORDER BY completed_at DESC,id DESC LIMIT 1
            """)).one()
            assert status == "PARTIAL" and details["unresolved_records"] == 1
        # A reappearing, exactly identical retained revision is not a conflict.
        repo.publish({OLD: corrected})
        assert selection.sync_git_pending(source, tmp_path, cutoff=2026)
        with owner.begin() as conn:
            assert rows(conn)["palo_alto"].archive_git_missing_ids == []
            assert rows(conn)["palo_alto"].available == 1
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 2
        # A second conflicting stale revision followed by a newer correction
        # clears the unresolved state, and the worker evaluates the new evidence.
        repo.publish({OLD: evidence("affected", "00")})
        assert selection.sync_git_pending(source, tmp_path, cutoff=2026)
        with owner.begin() as conn:
            assert rows(conn)["palo_alto"].archive_git_missing_ids == [OLD]
        repo.publish({OLD: evidence("affected", "02")})
        assert selection.sync_git_pending(source, tmp_path, cutoff=2026)
        outcome = process_cycle(app, principal, tenant, reconcile=True)
        assert outcome is not None and outcome["status"] == "DONE" and outcome["match_state"] == "AFFECTED"
        with owner.begin() as conn:
            assert rows(conn)["palo_alto"].archive_git_missing_ids == []
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 3
    finally:
        source.dispose()
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
