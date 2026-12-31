"""Real PostgreSQL transaction and immutable revision checks."""

import hashlib
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.exc import DBAPIError

from beacon.cisco_db import sync_recent_ios_xe
from beacon.cisco_source import BASE_URL, CHANGES_URL, INDEX_URL, PROVIDER_URL
from beacon.db import Advisory, AdvisoryDescription, AdvisoryRevision, IngestionRun
from beacon.fortinet_history import backfill_historical
from beacon.importer import import_csaf, import_cvrf, sync_current_to_db
from beacon.source_health import (
    fortinet_history_coverage,
    last_complete_cisco_sync,
    latest_source_run,
    record_fortinet_history,
    source_run_history,
)
from beacon.source_sync import RSS_URL
from tools.check_cisco_source_health import main as check_cisco_health
from tools.check_fortinet_source_freshness import main as check_freshness
from tools.run_cisco_source_worker import sync_cycle

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]
RAW = (ROOT / "tests/fixtures/live-source/fg-ir-24-535.csaf.json").read_bytes()
LIVE_RSS = (ROOT / "tests/fixtures/live-source/ir.xml").read_bytes()
CURRENT_RAW = (ROOT / "tests/fixtures/live-csaf/fg-ir-26-247.csaf.json").read_bytes()
DETAIL_RAW = (ROOT / "tests/fixtures/fortinet-detail/fg-ir-26-247-summary.html").read_bytes()
SOURCE_URL = (
    "https://filestore.fortinet.com/fortiguard/psirt/"
    "csaf_authentication-bypass-in-node-js-websocket-module_fg-ir-24-535.json"
)


@pytest.fixture
def engine():
    url = os.environ.get("BEACON_DATABASE_URL")
    if not url:
        pytest.skip("real PostgreSQL integration database not configured")
    instance = create_engine(url)
    with instance.begin() as connection:
        connection.execute(text("TRUNCATE ingestion_runs, advisory_revisions, advisories CASCADE"))
    try:
        yield instance
    finally:
        instance.dispose()


def test_historical_backfill_is_idempotent_and_does_not_replace_a_current_revision(engine, tmp_path):
    advisory_id = "FG-IR-24-535"
    absent_csaf_id = "FG-IR-21-165"
    historic = RAW
    changed = json.loads(RAW)
    changed["document"]["title"] = "Synthetic current revision"
    current = json.dumps(changed).encode()

    def fixture_fetch(url, kind):
        if kind == "csaf":
            assert url == SOURCE_URL
            return historic
        detail_id = url.rsplit("/", 1)[1]
        identity = f"<table><tr><td>IR Number</td><td>{detail_id}</td></tr></table>"
        if url.endswith(absent_csaf_id):
            return identity.encode()
        assert url.endswith(advisory_id)
        return (identity + f'<a href="/psirt/csaf/{advisory_id}?csaf_url={SOURCE_URL}">CSAF</a>').encode()

    imported = backfill_historical(engine, tmp_path, [advisory_id, absent_csaf_id], fixture_fetch)
    assert [item["status"] for item in imported["items"]] == ["IMPORTED", "NO_CSAF_LINK"]
    assert imported["failures"] == []
    new = import_csaf(engine, current, SOURCE_URL)
    assert new["new_revision"]
    repeated = backfill_historical(engine, tmp_path, [advisory_id], fixture_fetch)
    assert repeated["items"][0]["status"] == "ALREADY_PRESENT"
    # Even a different saved capture must not create a newer DB revision.
    changed["document"]["title"] = "Another synthetic historical capture"
    historic = json.dumps(changed).encode()
    repeated = backfill_historical(engine, tmp_path, [advisory_id], fixture_fetch)
    assert repeated["items"][0]["status"] == "ALREADY_PRESENT"
    assert repeated["items"][0]["observed_sha256"] == hashlib.sha256(historic).hexdigest()
    assert (tmp_path / "csaf" / advisory_id / f"{hashlib.sha256(historic).hexdigest()}.json").is_file()
    with engine.connect() as connection:
        revisions = connection.execute(select(AdvisoryRevision.content_sha256).order_by(
            AdvisoryRevision.imported_at.desc())).scalars().all()
    assert revisions == [new["content_sha256"], hashlib.sha256(RAW).hexdigest()]


def test_historical_refresh_retains_revision_unless_publication_date_is_newer(engine, tmp_path):
    advisory_id = "FG-IR-24-535"

    def make_revision(day, title):
        doc = json.loads(RAW)
        doc["document"]["tracking"]["current_release_date"] = f"{day}T00:00:00"
        doc["document"]["title"] = title
        return json.dumps(doc).encode()

    active = make_revision("2026-11-26", "Active synthetic revision")
    candidate = make_revision("2026-11-27", "Newer synthetic revision")

    def fetch(url, kind):
        if kind == "csaf":
            return candidate
        return (f"<table><tr><td>IR Number</td><td>{advisory_id}</td></tr></table>"
                f'<a href="/psirt/csaf/{advisory_id}?csaf_url={SOURCE_URL}">CSAF</a>').encode()

    def reconcile():
        result = backfill_historical(engine, tmp_path, [advisory_id], fetch, reconcile=True)
        assert result["failures"] == []
        return result["items"][0]["status"]

    first = import_csaf(engine, active, SOURCE_URL)
    assert reconcile() == "IMPORTED"
    refreshed = hashlib.sha256(candidate).hexdigest()
    assert reconcile() == "ALREADY_PRESENT"
    candidate = make_revision("2026-11-27", "Ambiguous same-day synthetic revision")
    assert reconcile() == "UNCONFIRMED_ORDER"
    candidate = make_revision("2026-11-25", "Older synthetic revision")
    assert reconcile() == "OLDER_REVISION"
    assert import_csaf(engine, candidate, SOURCE_URL)["retained_reason"] == "OLDER_REVISION"
    assert list(tmp_path.glob(f"csaf/{advisory_id}/{hashlib.sha256(candidate).hexdigest()}.json"))
    with engine.connect() as connection:
        hashes = connection.scalars(select(AdvisoryRevision.content_sha256).order_by(
            AdvisoryRevision.imported_at.desc(),
        )).all()
    assert hashes == [refreshed, first["content_sha256"]]


def test_history_coverage_keeps_last_completed_sweep_during_next_discovery(engine):
    report = {
        "outcomes": {"IMPORTED": 12, "ALREADY_PRESENT": 6, "UNCONFIRMED_ORDER": 1},
        "discovered_ids": 19, "catalog_total": 19, "catalog_discovered": True,
        "catalog_error": None, "failures": [], "products": ["FortiOS"], "complete": True,
    }
    record_fortinet_history(engine, report, 20)
    record_fortinet_history(engine, report, 20)
    record_fortinet_history(engine, {**report, "complete": False, "outcomes": {"PENDING": 7},
                                     "discovered_ids": 7, "catalog_discovered": False}, 20)
    with engine.connect() as connection:
        coverage = fortinet_history_coverage(connection)
        assert coverage["latest"]["status"] == "PENDING"
        assert coverage["last_finished"]["confirmed"] == 18
        assert coverage["last_finished"]["gaps"] == 1
        assert coverage["last_finished"]["catalog_total"] == 19
        assert coverage["last_finished"]["discovered_ids"] == 19
        assert coverage["last_finished"]["pending"] == 0
        assert coverage["latest"]["discovered_ids"] == 7
        assert coverage["latest"]["pending"] is None
        assert connection.scalar(select(func.count()).select_from(IngestionRun)) == 2


def test_historical_cvrf_refresh_preserves_preferred_usable_csaf(engine):
    fixture = (ROOT / "tests/fixtures/fortinet-cvrf/synthetic-fg-ir-21-165.xml").read_bytes()
    url = "https://fortiguard.fortinet.com/psirt/cvrf/FG-IR-21-165"

    def revision(day):
        return fixture.replace(b"</cvrf:DocumentTracking>",
                               f"<cvrf:CurrentReleaseDate>{day}T00:00:00</cvrf:CurrentReleaseDate>"
                               "</cvrf:DocumentTracking>".encode())

    assert import_cvrf(engine, revision("2025-01-01"), url)["new_revision"]
    assert import_cvrf(engine, revision("2025-01-02"), url, reconcile=True)["new_revision"]
    assert import_cvrf(engine, revision("2025-01-01"), url,
                       reconcile=True)["retained_reason"] == "OLDER_REVISION"
    csaf = json.loads(RAW)
    csaf["document"]["tracking"].update(id="FG-IR-21-165", current_release_date="2025-01-03T00:00:00")
    csaf_url = "https://filestore.fortinet.com/fortiguard/psirt/csaf_synthetic_fg-ir-21-165.json"
    assert import_csaf(engine, json.dumps(csaf).encode(), csaf_url, reconcile=True)["new_revision"]
    assert import_cvrf(engine, revision("2025-01-04"), url,
                       reconcile=True)["retained_reason"] == "FALLBACK_RETAINED"


def test_repeated_and_changed_import_preserve_revisions(engine):
    first = import_csaf(engine, RAW, SOURCE_URL)
    repeated = import_csaf(engine, RAW, SOURCE_URL)
    assert first["new_revision"] is True
    assert repeated["new_revision"] is False
    changed = json.loads(RAW)
    changed["document"]["tracking"]["current_release_date"] = "2026-11-25T00:00:00"
    changed_raw = json.dumps(changed).encode()
    later = import_csaf(engine, changed_raw, SOURCE_URL)
    assert later["new_revision"] is True
    with engine.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(Advisory)) == 1
        assert connection.scalar(select(func.count()).select_from(AdvisoryRevision)) == 2
        bodies = connection.scalars(select(AdvisoryRevision.raw_evidence)).all()
        assert set(bodies) == {RAW, changed_raw}


def test_invalid_source_never_creates_advisory(engine):
    with pytest.raises(ValueError):
        import_csaf(engine, RAW, SOURCE_URL.replace("filestore.fortinet.com", "evil.example"))
    with engine.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(Advisory)) == 0


def test_failed_revision_insert_rolls_back_advisory(engine):
    def fail_revision(connection, cursor, statement, parameters, context, executemany):
        if "INSERT INTO advisory_revisions" in statement:
            raise RuntimeError("synthetic insert failure")

    event.listen(engine, "before_cursor_execute", fail_revision)
    try:
        with pytest.raises(RuntimeError, match="synthetic"):
            import_csaf(engine, RAW, SOURCE_URL)
    finally:
        event.remove(engine, "before_cursor_execute", fail_revision)
    with engine.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(Advisory)) == 0


def test_database_rejects_revision_update_and_delete(engine):
    import_csaf(engine, RAW, SOURCE_URL)
    for statement in (
        text("UPDATE advisory_revisions SET parse_status = 'PARSE_FAILED'"),
        text("DELETE FROM advisory_revisions"),
    ):
        with pytest.raises(DBAPIError):
            with engine.begin() as connection:
                connection.execute(statement)
    with engine.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(AdvisoryRevision)) == 1


def test_recent_cisco_import_is_bounded_filtered_and_idempotent(engine, tmp_path):
    ios_xe, asa, bad, older = [f"2026/cisco-{name}.json" for name in ("xe", "asa", "bad", "older")]
    paths = (older, bad, asa, ios_xe)
    payloads = {
        PROVIDER_URL: json.dumps({
            "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
            "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"},
        }).encode(),
        INDEX_URL: ("\n".join(paths) + "\n").encode(),
        CHANGES_URL: "".join(f"{path},2026-11-26T00:00:0{i}Z\n"
                             for i, path in enumerate(paths)).encode(),
    }
    for path, family in ((ios_xe, "Cisco IOS XE Software"), (asa, "Cisco ASA Software"),
                         (bad, "Cisco IOS XE Software"), (older, "Cisco IOS XE Software")):
        raw = json.dumps({
            "document": {"csaf_version": "2.0", "tracking": {"id": Path(path).stem, "status": "final"}},
            "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
                "branches": [{"category": "product_family", "name": family}]}]},
        }).encode()
        payloads[BASE_URL + path] = raw
        digest = "0" * 128 if path == bad else hashlib.sha512(raw).hexdigest()
        payloads[BASE_URL + path + ".sha512"] = f"{digest}  {Path(path).name}".encode()

    first = sync_recent_ios_xe(engine, tmp_path, 3, payloads.__getitem__)
    second = sync_recent_ios_xe(engine, tmp_path, 3, payloads.__getitem__)
    assert first["attempted"] == 3 and first["skipped"] == 1
    assert first["failures"] == [{"path": bad, "type": "CiscoChecksumMismatchError"}]
    assert [item["new_revision"] for item in first["imported"]] == [True]
    assert [item["new_revision"] for item in second["imported"]] == [False]
    for url in (PROVIDER_URL, INDEX_URL, CHANGES_URL):
        del payloads[url]
    resumed = sync_recent_ios_xe(engine, tmp_path, 3, payloads.__getitem__, cursor=first["next_cursor"])
    assert resumed["attempted"] == 1 and resumed["next_cursor"] is None
    assert resumed["indexed_count"] == 4 and resumed["failures"] == []
    assert [item["advisory_id"] for item in resumed["imported"]] == ["cisco-older"]
    with engine.connect() as connection:
        advisories = set(connection.scalars(select(AdvisoryRevision.vendor_advisory_id)))
        assert advisories == {"cisco-xe", "cisco-older"}
    snapshot = next((tmp_path / "cisco" / "discovery" / "validated").glob("*.csv"))
    snapshot.write_bytes(snapshot.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="invalid Cisco scan snapshot"):
        sync_recent_ios_xe(engine, tmp_path, 3, payloads.__getitem__, cursor=first["page_cursor"])


def test_cisco_incremental_worker_resumes_failed_and_unscanned_changes(engine, tmp_path):
    paths = {name: f"2026/cisco-{name}.json" for name in ("a", "b", "c")}
    stamps = {paths[name]: f"2026-11-{20 + index}T00:00:00Z"
              for index, name in enumerate(paths)}
    fetched: list[str] = []
    broken: set[str] = set()
    families = {path: "Cisco IOS XE Software" for path in paths.values()}

    def fetch(url):
        if url == PROVIDER_URL:
            return json.dumps({
                "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
                "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"},
            }).encode()
        if url == INDEX_URL:
            return "\n".join(stamps).encode()
        if url == CHANGES_URL:
            return "".join(f"{path},{stamp}\n" for path, stamp in stamps.items()).encode()
        path = url.removeprefix(BASE_URL).removesuffix(".sha512")
        raw = json.dumps({
            "document": {"csaf_version": "2.0", "tracking": {"id": Path(path).stem, "status": "final"},
                         "title": stamps[path]},
            "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
                "branches": [{"category": "product_family", "name": families[path]}]}]},
        }).encode()
        if url.endswith(".sha512"):
            return f"{hashlib.sha512(raw).hexdigest()}  {Path(path).name}".encode()
        fetched.append(path)
        if path in broken:
            raise OSError("synthetic source failure")
        return raw

    initial = sync_cycle(engine, tmp_path, 1, fetch)
    assert initial["initial_window"] == 1 and initial["new_revisions"] == 1
    assert fetched == [paths["c"]]
    fetched.clear()
    assert sync_cycle(engine, tmp_path, 1, fetch)["attempted"] == 0
    assert fetched == []

    for path in stamps:
        stamps[path] = "2026-11-25T00:00:00Z"
    broken.add(paths["a"])
    families[paths["c"]] = "Cisco ASA Software"
    failed = sync_cycle(engine, tmp_path, 1, fetch)
    assert failed["status"] == "FAILED" and failed["pending"] == 3
    next_cycle = sync_cycle(engine, tmp_path, 2, fetch)
    assert fetched == [paths["a"], paths["b"], paths["c"]]
    assert next_cycle["status"] == "PENDING" and next_cycle["pending"] == 1
    assert next_cycle["new_revisions"] == 2

    broken.clear()
    assert sync_cycle(engine, tmp_path, 1, fetch)["status"] == "COMPLETE"
    assert fetched[-1] == paths["a"]
    assert sync_cycle(engine, tmp_path, 1, fetch)["attempted"] == 0
    with pytest.raises(OSError, match="synthetic discovery error"):
        def unavailable(_url):
            raise OSError("synthetic discovery error")

        sync_cycle(engine, tmp_path, 1, unavailable)
    with engine.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(AdvisoryRevision)) == 4
        assert connection.scalar(select(func.count()).select_from(AdvisoryRevision)
                                 .where(AdvisoryRevision.vendor_advisory_id == "cisco-c")) == 2
        events = connection.execute(select(
            IngestionRun.source, IngestionRun.status, IngestionRun.pending_count, IngestionRun.error_type,
        )).all()
        assert all(event.source == "CISCO_IOS_XE" for event in events)
        assert ("CISCO_IOS_XE", "FAILED", None, "OSError") in events
        assert ("CISCO_IOS_XE", "PENDING", 1, None) in events
        assert ("CISCO_IOS_XE", "COMPLETE", 0, None) in events


def test_current_feed_archive_to_database_is_idempotent(engine, tmp_path):
    def fetch(url, kind):
        assert kind == "rss" and url == RSS_URL or kind in {"csaf", "detail"}
        return LIVE_RSS if kind == "rss" else DETAIL_RAW if kind == "detail" else CURRENT_RAW

    first = sync_current_to_db(engine, tmp_path, limit=1, fetch=fetch)
    second = sync_current_to_db(engine, tmp_path, limit=1, fetch=fetch)
    assert first["attempted"] == 1 and first["failures"] == []
    assert first["imported"][0]["new_revision"] is True
    assert second["imported"][0]["new_revision"] is False
    assert first["description_imported"] == 1
    assert second["description_imported"] == 0
    assert first["description_failures"] == second["description_failures"] == []
    with engine.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(Advisory)) == 1
        assert connection.scalar(select(func.count()).select_from(AdvisoryRevision)) == 1
        assert connection.scalar(select(func.count()).select_from(AdvisoryDescription)) == 1
        runs = connection.execute(select(
            IngestionRun.status, IngestionRun.attempted, IngestionRun.imported,
        ).order_by(IngestionRun.completed_at)).mappings().all()
        assert len(runs) == 2
        assert all(run["status"] == "COMPLETE" and run["attempted"] == 1
                   and run["imported"] == 1 for run in runs)
    with pytest.raises(DBAPIError):
        with engine.begin() as connection:
            connection.execute(text("UPDATE advisory_descriptions SET summary = 'changed'"))


@pytest.mark.parametrize("csaf_version", ["2.0", "2.1"])
def test_current_sync_repeats_and_updates_with_compose_ingest_grants(engine, tmp_path, csaf_version):
    from tools.compose_service import SOURCE_GRANTS, provision_role

    role, password = f"beacon_test_ingest_{uuid4().hex}", uuid4().hex
    with engine.begin() as connection:
        provision_role(connection.connection.driver_connection, role, password, SOURCE_GRANTS)
    restricted = create_engine(engine.url.set(username=role, password=password))
    current = CURRENT_RAW
    if csaf_version == "2.1":
        changed = json.loads(current)
        changed["$schema"] = "https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json"
        changed["document"]["csaf_version"] = "2.1"
        for vulnerability in changed["vulnerabilities"]:
            vulnerability["metrics"] = [
                {"products": score["products"], "content": {"cvss_v3": score["cvss_v3"]}}
                for score in vulnerability.pop("scores", []) if "cvss_v3" in score
            ]
        current = json.dumps(changed).encode()

    def fetch(url, kind):
        assert kind == "rss" and url == RSS_URL or kind in {"csaf", "detail"}
        return LIVE_RSS if kind == "rss" else DETAIL_RAW if kind == "detail" else current

    try:
        with restricted.connect() as connection:
            assert not connection.scalar(text("SELECT has_table_privilege('advisories', 'UPDATE')"))
        for new_revision in (True, False, True):
            result = sync_current_to_db(restricted, tmp_path, limit=1, fetch=fetch)
            assert result["status"] == "COMPLETE", result["failures"]
            assert result["imported"][0]["new_revision"] is new_revision
            if not new_revision:
                changed = json.loads(current)
                changed["document"]["title"] = "Synthetic new revision"
                current = json.dumps(changed).encode()
        with engine.connect() as connection:
            assert connection.scalar(select(func.count()).select_from(AdvisoryRevision)) == 2
    finally:
        restricted.dispose()
        with engine.begin() as connection:
            connection.exec_driver_sql(f"DROP OWNED BY {role}")
            connection.exec_driver_sql(f"DROP ROLE {role}")


def test_failed_feed_sync_records_health_without_claiming_coverage(engine, tmp_path):
    def failed_fetch(_url, _kind):
        raise TimeoutError("synthetic source timeout")

    with pytest.raises(TimeoutError):
        sync_current_to_db(engine, tmp_path, limit=1, fetch=failed_fetch)
    with engine.connect() as connection:
        run = connection.execute(select(
            IngestionRun.status, IngestionRun.imported,
            IngestionRun.discovered, IngestionRun.error_type,
        )).mappings().one()
        assert run["status"] == "FAILED"
        assert run["imported"] == 0 and run["discovered"] == 0
        assert run["error_type"] == "TimeoutError"


def test_freshness_check_requires_recent_complete_rss_window(engine, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["check_fortinet_source_freshness"])
    now = datetime.now(UTC)

    def record(completed_at, imported):
        with engine.begin() as connection:
            connection.execute(IngestionRun.__table__.insert().values(
                id=uuid4(), source="FORTINET_CURRENT_RSS", status="COMPLETE",
                discovered=50, attempted=imported, imported=imported,
                failure_count=0, limit_requested=imported, completed_at=completed_at,
            ))

    record(now - timedelta(minutes=1), 3)
    assert check_freshness() == 1
    assert json.loads(capsys.readouterr().out)["status"] == "NO_COMPLETE_SYNC"

    record(now - timedelta(hours=3), 50)
    assert check_freshness() == 1
    assert json.loads(capsys.readouterr().out)["status"] == "STALE"

    record(now - timedelta(hours=1), 50)
    assert check_freshness() == 0
    assert json.loads(capsys.readouterr().out)["status"] == "FRESH"


@pytest.mark.parametrize("failure", ["empty-feed", "truncated-feed", "missing-csaf"])
def test_sync_without_advisory_evidence_preserves_previous_revision(engine, tmp_path, failure):
    def good_fetch(_url, kind):
        return {"rss": LIVE_RSS, "csaf": CURRENT_RAW, "detail": DETAIL_RAW}[kind]

    initial = sync_current_to_db(engine, tmp_path, limit=1, fetch=good_fetch)

    rss_attempts = 0

    def bad_fetch(url, kind):
        nonlocal rss_attempts
        if kind == "rss":
            rss_attempts += 1
        if kind == "rss" and failure == "empty-feed":
            return b"<rss><channel/></rss>"
        if kind == "rss" and failure == "truncated-feed":
            raise ConnectionError("synthetic truncated response")
        if kind == "csaf":
            raise OSError("synthetic export unavailable")
        return good_fetch(url, kind)

    if failure == "empty-feed":
        with pytest.raises(ValueError, match="invalid current RSS"):
            sync_current_to_db(engine, tmp_path, limit=1, fetch=bad_fetch)
        assert b"<rss><channel/></rss>" in {
            path.read_bytes() for path in (tmp_path / "rss" / "rss").glob("*.xml")
        }
    elif failure == "truncated-feed":
        with pytest.raises(ConnectionError, match="synthetic truncated response"):
            sync_current_to_db(engine, tmp_path, limit=1, fetch=bad_fetch)
        assert rss_attempts == 2
    else:
        result = sync_current_to_db(engine, tmp_path, limit=1, fetch=bad_fetch)
        assert result["status"] == "FAILED"
        assert result["imported"] == []

    with engine.connect() as connection:
        run = connection.execute(select(
            IngestionRun.status, IngestionRun.imported, IngestionRun.failure_count,
        ).order_by(IngestionRun.completed_at.desc()).limit(1)).one()
        assert tuple(run) == ("FAILED", 0, 1)
        digest = connection.execute(select(AdvisoryRevision.content_sha256)).scalar_one()
        assert digest == initial["imported"][0]["content_sha256"]


@pytest.fixture
def isolated_migration_engine(monkeypatch):
    """Start at the historical schema in an isolated database, then upgrade forward."""
    from alembic import command
    from alembic.config import Config
    from sqlalchemy.engine import make_url

    url = os.environ.get("BEACON_DATABASE_URL")
    if not url:
        pytest.skip("real PostgreSQL integration database not configured")
    name = "beacon_advisory_migration_" + uuid4().hex
    target_url = make_url(url).set(database=name)
    admin = create_engine(url, isolation_level="AUTOCOMMIT")
    engine = create_engine(target_url)
    try:
        with admin.connect() as connection:
            connection.exec_driver_sql(f'CREATE DATABASE "{name}"')
        monkeypatch.setenv("BEACON_DATABASE_URL", target_url.render_as_string(hide_password=False))
        command.upgrade(Config(str(ROOT / "alembic.ini")), "0028_fortinet_history_health")
        yield engine
    finally:
        engine.dispose()
        with admin.connect() as connection:
            connection.exec_driver_sql(f'DROP DATABASE IF EXISTS "{name}"')
        admin.dispose()


def test_date_migration_backfills_archived_vendor_revisions_and_keeps_evidence_immutable(
    isolated_migration_engine,
):
    engine = isolated_migration_engine
    from alembic import command
    from alembic.config import Config

    fixture = (ROOT / "tests/fixtures/fortinet-cvrf/synthetic-fg-ir-21-165.xml").read_bytes()
    cvrf_url = "https://fortiguard.fortinet.com/psirt/cvrf/FG-IR-21-165"
    cvrf = fixture.replace(b"</cvrf:DocumentTracking>", (
        b"<cvrf:InitialReleaseDate>2021-03-01T00:00:00</cvrf:InitialReleaseDate>"
        b"<cvrf:CurrentReleaseDate>2021-03-02T00:00:00</cvrf:CurrentReleaseDate>"
        b"</cvrf:DocumentTracking>"
    ))
    cisco_path = "2026/cisco-sa-date-test.json"
    cisco = json.dumps({"document": {"csaf_version": "2.0", "tracking": {
        "id": "cisco-sa-date-test", "status": "final",
        "initial_release_date": "malformed",
        "current_release_date": "2026-04-30T23:45:00-07:00",
    }}}).encode()
    # Insert exactly the archived inputs at 0028; a current importer requires
    # later schema and protected authentication migrations cannot be downgraded.
    archived = [
        ("fortinet", "FG-IR-26-247", (
            "https://filestore.fortinet.com/fortiguard/psirt/"
            "csaf_improper-certificate-validation-in-radius-protocol_fg-ir-26-247.json"
        ), CURRENT_RAW),
        ("fortinet", "FG-IR-21-165", cvrf_url, cvrf),
        ("cisco", "cisco-sa-date-test", BASE_URL + cisco_path, cisco),
    ]
    evidence_query = text(
        "SELECT vendor_advisory_id, raw_evidence, content_sha256, imported_at "
        "FROM advisory_revisions ORDER BY vendor_advisory_id"
    )
    with engine.begin() as connection:
        for vendor, advisory_id, url, raw in archived:
            connection.execute(text(
                "INSERT INTO advisories (vendor, vendor_advisory_id) VALUES (:vendor, :id)"
            ), {"vendor": vendor, "id": advisory_id})
            connection.execute(text(
                "INSERT INTO advisory_revisions "
                "(vendor, vendor_advisory_id, content_sha256, source_url, "
                "raw_evidence, parse_status, issues) "
                "VALUES (:vendor, :id, :sha, :url, :raw, 'INCOMPLETE', '[]'::jsonb)"
            ), {"vendor": vendor, "id": advisory_id, "sha": hashlib.sha256(raw).hexdigest(),
                "url": url, "raw": raw})
        before = connection.execute(evidence_query).all()

    config = Config(str(ROOT / "alembic.ini"))
    command.upgrade(config, "head")
    query = select(
        AdvisoryRevision.vendor_advisory_id, AdvisoryRevision.published_date, AdvisoryRevision.updated_date,
    ).order_by(AdvisoryRevision.vendor_advisory_id)
    with engine.connect() as connection:
        assert connection.execute(evidence_query).all() == before
        dates = connection.execute(query).all()
        assert {row[0]: tuple(day.isoformat() if day else None for day in row[1:3])
                for row in dates} == {
            "FG-IR-21-165": ("2021-03-01", "2021-03-02"),
            "FG-IR-26-247": ("2026-11-10", "2026-11-16"),
            "cisco-sa-date-test": (None, "2026-04-30"),
        }
        indexed = connection.execute(text(
            "SELECT vendor_advisory_id FROM advisory_product_scopes ORDER BY vendor_advisory_id"
        )).scalars().all()
        assert indexed == ["FG-IR-21-165", "FG-IR-26-247"]
    with pytest.raises(DBAPIError, match="immutable"):
        with engine.begin() as connection:
            connection.execute(text("UPDATE advisory_revisions SET updated_date = NULL"))


def test_cisco_recent_history_keeps_progress_and_retries_after_newest(engine, tmp_path, monkeypatch):
    from datetime import UTC, datetime

    from tools import run_cisco_source_worker as worker

    year = datetime.now(UTC).year
    paths = [f"{year - delta}/cisco-{name}.json" for delta, name in
             ((5, "old"), (1, "older"), (0, "fresh"), (0, "middle"))]
    old, older, fresh, middle = paths
    changes = dict(zip(paths, [f"{year - 5}-01-01T00:00:00Z", f"{year - 1}-01-01T00:00:00Z",
                               f"{year}-03-01T00:00:00Z", f"{year}-02-01T00:00:00Z"], strict=True))
    monkeypatch.setattr(worker, "discover_cisco", lambda *_args: ({}, changes, ""))
    seen = []

    def scan(_engine, _archive, candidates, _fetch, **_kwargs):
        seen.extend(candidates)
        failed = (fresh in candidates and seen.count(fresh) == 1)
        return [], len(candidates) - int(failed), [{"path": fresh, "type": "OSError"}] if failed else []

    monkeypatch.setattr(worker, "scan_cisco_paths", scan)
    options = dict(supported_families=True, include_history=True, history_years=3)
    first = worker.sync_cycle(engine, tmp_path, 1, **options)
    assert first["pending"] == 3 and first["history_cutoff_year"] == year - 2
    assert worker.sync_cycle(engine, tmp_path, 1, **options)["pending"] == 2
    assert worker.sync_cycle(engine, tmp_path, 1, **options)["pending"] == 1
    assert worker.sync_cycle(engine, tmp_path, 1, **options)["pending"] == 0
    assert seen == [fresh, middle, older, fresh]
    assert worker.sync_cycle(engine, tmp_path, 1, **options)["attempted"] == 0
    with engine.connect() as connection:
        assert last_complete_cisco_sync(connection) is not None


@pytest.mark.parametrize("mode,coverage", [
    ({"backfill": True}, "CISCO_FULL_CATALOG"),
    ({"supported_families": True, "include_history": True}, "CISCO_CATALOG_SYNC"),
])
def test_cisco_full_catalog_backfill_is_restartable_and_independent(
    engine, tmp_path, monkeypatch, mode, coverage,
):
    old = "2017/cisco-old.json"
    recent = "2026/cisco-recent.json"
    paths = (old, recent)
    payloads = {
        PROVIDER_URL: json.dumps({
            "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
            "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"},
        }).encode(),
        INDEX_URL: ("\n".join(paths) + "\n").encode(),
        CHANGES_URL: f"{old},2017-01-01T00:00:00Z\n{recent},2026-11-26T00:00:00Z\n".encode(),
    }
    for path in paths:
        family = ("Cisco Secure Firewall Adaptive Security Appliance (ASA) Software"
                  if path == old else "Cisco IOS XE Software")
        raw = json.dumps({
            "document": {"csaf_version": "2.0", "tracking": {"id": Path(path).stem, "status": "final"}},
            "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
                "branches": [{"category": "product_family", "name": family}]}]},
        }).encode()
        payloads[BASE_URL + path] = raw
        digest = hashlib.sha512(raw).hexdigest()
        payloads[BASE_URL + path + ".sha512"] = f"{digest}  {Path(path).name}".encode()

    initial = sync_cycle(engine, tmp_path, 1, payloads.__getitem__)
    assert initial["new_revisions"] == 1 and initial["pending"] == 0
    checkpoint = tmp_path / "cisco" / "worker-checkpoint.json"
    prior = checkpoint.read_bytes()
    backfill = sync_cycle(engine, tmp_path, 1, payloads.__getitem__, **mode)
    assert backfill["coverage"] == coverage
    assert backfill["pending"] == 1 and backfill["new_revisions"] == 0
    assert checkpoint.read_bytes() == prior
    if mode.get("include_history"):
        with engine.connect() as connection:
            status = latest_source_run(connection, "CISCO_IOS_XE")
        assert status and status["status"] == "PENDING" and status["pending_count"] == 1

    def broken(url):
        if url == BASE_URL + old:
            raise OSError("synthetic transport failure")
        return payloads[url]

    failed = sync_cycle(engine, tmp_path, 1, broken, **mode)
    assert failed["status"] == "FAILED" and failed["pending"] == 1
    assert failed["failures"] == [{"path": old, "type": "OSError"}]
    historical = tmp_path / "cisco" / "worker-supported-backfill-checkpoint-v5.json"
    before = historical.read_bytes()
    replace = os.replace

    def fail_checkpoint_replace(src, dst, *args, **kwargs):
        if dst == historical:
            raise OSError("synthetic checkpoint replace failure")
        return replace(src, dst, *args, **kwargs)

    # The advisory is committed before the atomic checkpoint replace.
    # A failed replace must leave the previous checkpoint and allow replay.
    with monkeypatch.context() as patch:
        patch.setattr("tools.run_cisco_source_worker.os.replace", fail_checkpoint_replace)
        with pytest.raises(OSError, match="synthetic checkpoint replace failure"):
            sync_cycle(engine, tmp_path, 1, payloads.__getitem__, **mode)
    assert historical.read_bytes() == before and checkpoint.read_bytes() == prior
    assert not list(historical.parent.glob(".pending-*"))
    with engine.connect() as connection:
        assert set(connection.scalars(select(AdvisoryRevision.vendor_advisory_id))) == {
            "cisco-old", "cisco-recent",
        }
        run = connection.execute(select(IngestionRun.status, IngestionRun.error_type)
                                 .order_by(IngestionRun.completed_at.desc()).limit(1)).one()
        assert tuple(run) == ("FAILED", "OSError")

    resumed = sync_cycle(engine, tmp_path, 1, payloads.__getitem__, **mode)
    assert resumed["status"] == "COMPLETE" and resumed["new_revisions"] == 0
    assert old in json.loads(historical.read_bytes())["observed"]
    assert resumed["pending"] == 0 and resumed["failures"] == []
    if mode.get("include_history"):
        with engine.connect() as connection:
            status = latest_source_run(connection, "CISCO_IOS_XE")
            assert last_complete_cisco_sync(connection) is not None
        assert status and status["status"] == "COMPLETE" and status["pending_count"] == 0
    assert sync_cycle(engine, tmp_path, 1, payloads.__getitem__, **mode)["attempted"] == 0
    assert checkpoint.read_bytes() == prior
    with engine.connect() as connection:
        assert set(connection.scalars(select(AdvisoryRevision.vendor_advisory_id))) == {
            "cisco-old", "cisco-recent",
        }


def test_cisco_backfill_discovers_supported_families_without_changing_recent_scope(engine, tmp_path):
    families = {
        "2026/cisco-asa.json": "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software",
        "2026/cisco-ftd.json": "Cisco Secure Firewall Threat Defense (FTD) Software",
        "2026/cisco-ios.json": "IOS",
        "2026/cisco-meraki.json": "Cisco Meraki MX Firmware",
        "2026/cisco-meraki-mr.json": "Cisco Meraki MR Wireless Access Points Software",
    }
    payloads = {
        PROVIDER_URL: json.dumps({
            "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
            "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"},
        }).encode(),
        INDEX_URL: ("\n".join(families) + "\n").encode(),
        CHANGES_URL: "".join(f"{path},2026-11-26T00:00:00Z\n" for path in families).encode(),
    }
    for path, family in families.items():
        raw = json.dumps({
            "document": {"csaf_version": "2.0", "tracking": {"id": Path(path).stem, "status": "final"}},
            "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
                "branches": [{"category": "product_family", "name": family}]}]},
        }).encode()
        payloads[BASE_URL + path] = raw
        digest = hashlib.sha512(raw).hexdigest()
        payloads[BASE_URL + path + ".sha512"] = f"{digest}  {Path(path).name}".encode()

    recent = sync_cycle(engine, tmp_path, 5, payloads.__getitem__)
    assert recent["imported"] == 0 and recent["skipped"] == 5
    # The prior narrower checkpoint cannot suppress Meraki MR discovery.
    old_checkpoint = tmp_path / "cisco" / "worker-supported-backfill-checkpoint-v3.json"
    old_checkpoint.write_bytes((tmp_path / "cisco" / "worker-checkpoint.json").read_bytes())
    prior = old_checkpoint.read_bytes()
    backfill = sync_cycle(engine, tmp_path, 5, payloads.__getitem__, backfill=True)
    assert backfill["status"] == "COMPLETE" and backfill["new_revisions"] == 5
    assert backfill["skipped"] == 0
    assert old_checkpoint.read_bytes() == prior
    assert sync_cycle(engine, tmp_path, 4, payloads.__getitem__, backfill=True)["attempted"] == 0
    with engine.connect() as connection:
        assert set(connection.scalars(select(AdvisoryRevision.vendor_advisory_id))) == {
            "cisco-asa", "cisco-ftd", "cisco-ios", "cisco-meraki", "cisco-meraki-mr",
        }
        details = connection.execute(select(IngestionRun.coverage_details).where(
            IngestionRun.coverage_details["coverage"].as_string() == "CISCO_FULL_CATALOG",
        ).limit(1)).scalar_one()
        assert details["coverage"] == "CISCO_FULL_CATALOG"
        assert set(details["families"]) == {
            "Cisco IOS XE Software", "Cisco Identity Services Engine Software",
            "Cisco Wireless LAN Controller (WLC)", *families.values(),
        }


def test_cisco_supported_incremental_replays_legacy_skips_and_imports_new_updates(engine, tmp_path):
    families = {
        "2026/cisco-asa.json": "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software",
        "2026/cisco-ftd.json": "Cisco Secure Firewall Threat Defense (FTD) Software",
        "2026/cisco-ios.json": "IOS",
        "2026/cisco-meraki.json": "Cisco Meraki MX Firmware",
        "2026/cisco-meraki-mr.json": "Cisco Meraki MR Wireless Access Points Software",
    }
    now = datetime.now(UTC)
    recent_stamp = (now - timedelta(days=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
    latest_stamp = now.isoformat(timespec="seconds").replace("+00:00", "Z")
    payloads = {
        PROVIDER_URL: json.dumps({
            "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
            "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"},
        }).encode(),
        INDEX_URL: ("\n".join(families) + "\n").encode(),
        CHANGES_URL: "".join(f"{path},{recent_stamp}\n" for path in families).encode(),
    }
    for path, family in families.items():
        raw = json.dumps({
            "document": {"csaf_version": "2.0", "tracking": {"id": Path(path).stem, "status": "final"}},
            "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
                "branches": [{"category": "product_family", "name": family}]}]},
        }).encode()
        payloads[BASE_URL + path] = raw
        digest = hashlib.sha512(raw).hexdigest()
        payloads[BASE_URL + path + ".sha512"] = f"{digest}  {Path(path).name}".encode()

    old_run = sync_cycle(engine, tmp_path, 5, payloads.__getitem__)
    assert old_run["imported"] == 0 and old_run["skipped"] == 5
    legacy = tmp_path / "cisco" / "worker-checkpoint.json"
    previous = legacy.read_bytes()

    first = sync_cycle(engine, tmp_path, 5, payloads.__getitem__, supported_families=True)
    assert first["new_revisions"] == 5 and first["pending"] == 0
    assert legacy.read_bytes() == previous
    second = sync_cycle(engine, tmp_path, 5, payloads.__getitem__, supported_families=True)
    assert second["attempted"] == 0

    path = "2026/cisco-ftd.json"
    payloads[CHANGES_URL] = payloads[CHANGES_URL].replace(
        f"{path},{recent_stamp}".encode(), f"{path},{latest_stamp}".encode(),
    )
    url = BASE_URL + path
    payloads[url] += b" "
    payloads[url + ".sha512"] = (
        f"{hashlib.sha512(payloads[url]).hexdigest()}  {Path(path).name}".encode()
    )
    updated = sync_cycle(engine, tmp_path, 5, payloads.__getitem__, supported_families=True)
    assert updated["attempted"] == 1 and updated["new_revisions"] == 1


def test_cisco_backfill_prioritizes_updates_and_keeps_checkpoint_progress(engine, tmp_path):
    old_paths = [f"2017/cisco-history-{index}.json" for index in range(6)]
    recent = "2026/cisco-initial.json"
    newest = "2018/cisco-revised.json"
    stamps = {path: "2017-01-01T00:00:00Z" for path in old_paths}
    stamps[recent] = "2026-12-01T00:00:00Z"
    requested = []
    broken = set()

    def fetch(url):
        if url == PROVIDER_URL:
            return json.dumps({
                "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
                "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"},
            }).encode()
        if url == INDEX_URL:
            return ("\n".join(stamps) + "\n").encode()
        if url == CHANGES_URL:
            return "".join(f"{path},{stamp}\n" for path, stamp in stamps.items()).encode()
        path = url.removeprefix(BASE_URL).removesuffix(".sha512")
        raw = json.dumps({
            "document": {
                "csaf_version": "2.0", "tracking": {"id": Path(path).stem, "status": "final"},
                "title": stamps[path],
            },
            "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
                "branches": [{"category": "product_family", "name": "Cisco IOS XE Software"}]}]},
        }).encode()
        if url.endswith(".sha512"):
            return f"{hashlib.sha512(raw).hexdigest()}  {Path(path).name}".encode()
        requested.append(path)
        if path in broken:
            raise OSError("synthetic transport failure")
        return raw

    first = sync_cycle(engine, tmp_path, 2, fetch, backfill=True)
    assert first["pending"] == 5
    assert requested == [recent, old_paths[-1]]
    checkpoint = tmp_path / "cisco" / "worker-supported-backfill-checkpoint-v5.json"
    before = json.loads(checkpoint.read_bytes())
    assert set(before["observed"]) == {recent, old_paths[-1]}
    stamps[newest] = "2026-12-02T00:00:00Z"
    broken.add(newest)
    requested.clear()
    partial = sync_cycle(engine, tmp_path, 2, fetch, backfill=True)
    assert requested == [newest, old_paths[0]]
    assert partial["status"] == "PARTIAL" and partial["pending"] == 5
    assert newest not in json.loads(checkpoint.read_bytes())["observed"]
    requested.clear()
    resumed = sync_cycle(engine, tmp_path, 2, fetch, backfill=True)
    assert requested == [newest, old_paths[1]]
    assert resumed["pending"] == 4
    broken.clear()
    requested.clear()
    recovered = sync_cycle(engine, tmp_path, 2, fetch, backfill=True)
    assert requested == [newest, old_paths[2]]
    assert recovered["pending"] == 2
    assert sync_cycle(engine, tmp_path, 2, fetch, backfill=True)["status"] == "COMPLETE"
    assert sync_cycle(engine, tmp_path, 2, fetch, backfill=True)["attempted"] == 0
    assert json.loads(checkpoint.read_bytes())["observed"] == stamps
    with engine.connect() as connection:
        assert set(connection.scalars(select(AdvisoryRevision.vendor_advisory_id))) == {
            Path(path).stem for path in stamps
        }

def test_cisco_health_monitor_separates_scope_and_rejects_stale_or_partial(engine, monkeypatch, capsys):
    def record(age, *, mode=None, status="COMPLETE", pending=0, failures=0, source="CISCO_IOS_XE"):
        with engine.begin() as connection:
            now = connection.scalar(select(func.now()))
            connection.execute(IngestionRun.__table__.insert().values(
                id=uuid4(), source=source, status=status, discovered=10, attempted=0,
                imported=0, failure_count=failures, pending_count=pending, limit_requested=10,
                completed_at=now - timedelta(seconds=age), coverage_details=mode,
            ))

    def check(scope, expected, code=1):
        monkeypatch.setattr(sys, "argv", ["check_cisco", "--scope", scope, "--max-age-seconds", "60"])
        assert check_cisco_health() == code
        outcome = json.loads(capsys.readouterr().out)
        assert outcome["scope"] == scope and outcome["status"] == expected
        return outcome

    backfill = {"coverage": "CISCO_FULL_CATALOG"}
    check("incremental", "NO_RUN")
    record(180, mode=backfill)
    record(2, source="FORTINET_CURRENT_RSS")
    check("incremental", "NO_RUN")
    check("backfill", "STALE")
    record(8)
    record(5, mode=backfill, status="PENDING", pending=3)
    check("incremental", "FRESH", 0)
    assert check("backfill", "PENDING")["pending"] == 3
    record(3, mode=backfill, status="PARTIAL", pending=1, failures=1)
    assert check("backfill", "DEGRADED")["failure_count"] == 1
    check("incremental", "FRESH", 0)
    record(1, pending=None)
    check("incremental", "INCOMPLETE")
    record(0, mode=backfill)
    check("backfill", "FRESH", 0)


def test_cisco_health_monitor_uses_generic_unavailable_status(monkeypatch, capsys):
    monkeypatch.delenv("BEACON_DATABASE_URL", raising=False)
    monkeypatch.setattr(sys, "argv", ["check_cisco", "--scope", "backfill"])
    assert check_cisco_health() == 2
    assert json.loads(capsys.readouterr().out) == {"scope": "backfill", "status": "UNAVAILABLE"}


def test_reimport_meraki_hardening_indexes_previous_unscoped_revision(engine, monkeypatch):
    from beacon.cisco_db import import_cisco
    from beacon.cisco_product_scope import derive_cisco_scope
    from beacon.product_scope import is_indexed_candidate

    source = ROOT / "tests/fixtures/cisco/synthetic-meraki-ms-hardening.json"
    document = json.loads(source.read_bytes())
    advisory_id = document["document"]["tracking"]["id"]
    name = advisory_id.lower() + ".json"
    path = "2026/" + name
    raw = source.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    checksum = f"{hashlib.sha512(raw).hexdigest()}  {name}".encode()
    with monkeypatch.context() as legacy:
        legacy.setattr("beacon.cisco_db.derive_cisco_scope", lambda *_: None)
        assert import_cisco(engine, raw, checksum, path)["new_revision"] is True
    with engine.connect() as connection:
        assert is_indexed_candidate(connection, "cisco", advisory_id, digest, "asa")
    monkeypatch.setattr("beacon.meraki_ms.REVIEWED_MS_REVISIONS", {(advisory_id, digest): "hardening"})
    assert derive_cisco_scope(advisory_id, raw)
    assert import_cisco(engine, raw, checksum, path)["new_revision"] is False
    with engine.connect() as connection:
        assert not is_indexed_candidate(connection, "cisco", advisory_id, digest, "asa")
        assert not is_indexed_candidate(connection, "cisco", advisory_id, digest, "ftd")
        for family in ("meraki_mr", "meraki_ms", "meraki_mx", "meraki_z", "ios_xe"):
            assert is_indexed_candidate(connection, "cisco", advisory_id, digest, family)
        assert connection.scalar(select(func.count()).select_from(AdvisoryRevision)) == 1


def test_cisco_worker_persists_safe_failure_reason_and_real_retry_interval(engine, tmp_path, monkeypatch):
    from tools import run_cisco_source_worker as worker

    summary = {"status": "FAILED", "indexed_count": 1, "attempted": 1, "imported": 0,
               "failure_count": 1, "pending": 1, "history_cutoff_year": 2026,
               "failures": [{"path": "2026/cisco-sa-synthetic-checksum.json",
                             "type": "CiscoChecksumMismatchError", "message": "secret request"}]}
    monkeypatch.setattr(worker, "_sync_checkpoint", lambda *args, **kwargs: summary)
    worker.sync_cycle(engine, tmp_path, 1, retry_interval_seconds=1800)
    with engine.connect() as connection:
        latest = latest_source_run(connection, "CISCO_IOS_XE")
        assert latest["status"] == "FAILED"
        assert latest["failure_details"] == [{"category": "CHECKSUM_MISMATCH",
                                               "advisory_id": "cisco-sa-synthetic-checksum"}]
        assert latest["retry_interval_seconds"] == 1800
        assert "secret" not in repr(latest)
        assert connection.scalar(select(func.count()).select_from(AdvisoryRevision)) == 0
    summary.update(status="COMPLETE", failure_count=0, pending=0, failures=[])
    worker.sync_cycle(engine, tmp_path, 1, retry_interval_seconds=1800)
    with engine.connect() as connection:
        latest = latest_source_run(connection, "CISCO_IOS_XE")
        assert latest["status"] == "COMPLETE"
        assert "failure_details" not in latest and "retry_interval_seconds" not in latest


def test_fortinet_catalog_error_records_only_safe_reason_on_active_retry(engine):
    report = {
        "outcomes": {"PENDING": 5}, "discovered_ids": 5, "catalog_total": 10,
        "catalog_discovered": False, "catalog_error": "URLError",
        "failures": [], "products": ["FortiOS"], "complete": False,
    }
    record_fortinet_history(engine, report, 20, automatic_retry=True)
    with engine.connect() as connection:
        latest = fortinet_history_coverage(connection)["latest"]
        assert latest["status"] == "FAILED"
        assert latest["failure_details"] == [{"category": "NETWORK_REQUEST"}]
        assert latest["automatic_retry"] is True
    record_fortinet_history(engine, {**report, "catalog_error": None}, 20, automatic_retry=True)
    with engine.connect() as connection:
        latest = fortinet_history_coverage(connection)["latest"]
        assert latest["status"] == "PENDING"
        assert "failure_details" not in latest and "automatic_retry" not in latest

def test_sync_history_real_rows_scope_pagination_and_sanitized_diagnostics(engine):
    from datetime import UTC, datetime

    timestamp = datetime(2026, 12, 31, 10, 0, tzinfo=UTC)
    with engine.begin() as conn:
        def add(source, status, seconds, details=None, error=None):
            identifier = uuid4()
            conn.execute(IngestionRun.__table__.insert().values(
                id=identifier, source=source, status=status, discovered=1, attempted=1,
                imported=0 if status == "FAILED" else 1, failure_count=int(status == "FAILED"),
                pending_count=None, limit_requested=10, completed_at=timestamp+timedelta(seconds=seconds),
                coverage_details=details, error_type=error,
            ))
            return identifier

        first = add("CISCO_IOS_XE", "FAILED", 4, {
            "failure_details": [
                {"category": "CHECKSUM_MISMATCH", "advisory_id": "cisco-sa-safe"},
                {"category": "secret", "advisory_id": "https://secret.test/token"},
            ], "retry_interval_seconds": 1800, "private_path": "/secret",
        })
        second = add("CISCO_IOS_XE", "COMPLETE", 3)
        third = add("FORTINET_HISTORY", "COMPLETE", 2, {"confirmed": 1})
        fourth = add("CVE_LIST_LAB", "PARTIAL", 1, {"vendor": "juniper", "shared_parse_failures": 2})
        fifth = add("MSRC", "COMPLETE", 0, {"month": "INDEX"})
        all_runs = source_run_history(conn, 100, 0)
        assert all_runs["total"] == 5
        assert [row["id"] for row in all_runs["items"]] == [first, second, third, fourth, fifth]
        first_page = source_run_history(conn, 1, 0, vendor="cisco")
        next_page = source_run_history(conn, 1, 1, vendor="cisco")
        assert first_page["total"] == next_page["total"] == 2
        assert first_page["items"][0]["id"] == first
        assert next_page["items"][0]["id"] == second
        assert first_page["items"][0]["imported"] == 0
        assert first_page["items"][0]["pending_count"] is None
        assert first_page["items"][0]["retry_interval_seconds"] == 1800
        assert first_page["items"][0]["failure_details"] == [
            {"category": "CHECKSUM_MISMATCH", "advisory_id": "cisco-sa-safe"},
        ]
        assert "secret" not in repr(all_runs)
        assert source_run_history(conn, 1, 3, vendor="cisco") == {"items": [], "total": 2}
        assert source_run_history(conn, 25, 0, vendor="cvelist")["items"][0]["id"] == fourth
        assert source_run_history(conn, 25, 0, vendor="cisco", archive_only=True) == {"items": [], "total": 0}
        assert source_run_history(conn, 25, 0, vendor="juniper")["items"][0]["shared_parse_failures"] == 2
        assert all_runs["items"][2]["kind"] == "history"
        assert all_runs["items"][4]["kind"] == "index"
        conn.execute(IngestionRun.__table__.delete())
