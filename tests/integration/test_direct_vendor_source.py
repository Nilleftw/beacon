"""Disposable PostgreSQL direct advisory import, correction and pause regression."""

from dataclasses import dataclass
from datetime import UTC, date, datetime
from hashlib import sha256
from os import environ

import httpx
import pytest
from sqlalchemy import create_engine, text
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon import hpe_aruba
from tools.direct_vendor_source import Summary, synchronize

pytestmark = pytest.mark.integration
URL = "https://docs.netgate.com/downloads/pfSense-SA-26_99.webgui.asc"
DOC_ID = "pfSense-SA-26_99.webgui"


@dataclass(frozen=True)
class Document:
    id: str
    url: str
    digest: str
    title: str
    announced: date
    updated: date
    products: frozenset[str]
    cves: tuple[str, ...] = ()


def test_direct_source_pause_selection_and_scope_correction(tenant_context):  # noqa: F811
    source_url = environ.get("BEACON_SOURCE_DATABASE_URL")
    if environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated direct vendor database not configured")
    owner, _, _, _, _, _ = tenant_context
    source = create_engine(source_url)
    today = datetime.now(UTC).date()
    raw = b"initial synthetic direct evidence"
    products = frozenset({"pfsense ce"})
    fetches = []

    def parse(data, url):
        return Document(DOC_ID, url, sha256(data).hexdigest(), "Synthetic direct", today, today, products)

    def discover(_year, _fetch):
        return [Summary(DOC_ID, URL, today, today)]

    def response(request):
        fetches.append(str(request.url))
        return httpx.Response(200, content=raw)

    def run():
        return synchronize(source, "netgate", discover, parse, lambda url: url == URL,
                           force=True, transport=httpx.MockTransport(response))

    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false WHERE vendor='netgate'"))
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0 "
                              "WHERE vendor='netgate'"))
        assert not run() and not fetches
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='netgate'"))
        assert run() and fetches == [URL]
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='netgate'")) == 1
            assert conn.scalar(text("SELECT available FROM cve_selection WHERE vendor='netgate'")) == 1
        assert run()  # exact hash deduplicates
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='netgate'")) == 1
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['pfsense plus'], "
                              "generation=1 WHERE vendor='netgate'"))
        assert run()
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT available FROM cve_selection WHERE vendor='netgate'")) == 0
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='netgate'")) == 1
        # A retained advisory may be corrected even when its new scope is empty
        # or excluded; preserve previous identities so findings are reassessed.
        products = frozenset()
        raw = b"corrected synthetic direct evidence"
        assert run()
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='netgate'")) == 2
            scope = conn.scalar(text("""SELECT products FROM advisory_product_scopes
                                       WHERE vendor='netgate' AND revision_sha256=:sha"""),
                                {"sha": sha256(raw).hexdigest()})
            assert scope == ["pfsense ce"]
        # Reappearing old content is an unresolved conflict, not a rollback of
        # the latest immutable assessment basis.
        raw = b"initial synthetic direct evidence"
        products = frozenset({"pfsense ce"})
        assert run()
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='netgate'")) == 2
            assert conn.scalar(text("""SELECT status FROM ingestion_runs WHERE source='NETGATE_NATIVE'
                                     ORDER BY completed_at DESC,id DESC LIMIT 1""")) == "PARTIAL"
    finally:
        source.dispose()
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false WHERE vendor='netgate'"))
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0 "
                              "WHERE vendor='netgate'"))


def test_direct_source_daily_recheck_when_index_date_is_stale(tenant_context):  # noqa: F811
    from datetime import timedelta

    source_url = environ.get("BEACON_SOURCE_DATABASE_URL")
    if environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated direct vendor database not configured")
    owner, _, _, _, _, _ = tenant_context
    source = create_engine(source_url)
    today = datetime.now(UTC).date()
    yesterday = today - timedelta(days=1)
    raw, updated = b"initial synthetic direct evidence", yesterday
    fetches = []

    def parse(data, url):
        return Document(DOC_ID, url, sha256(data).hexdigest(), "Synthetic direct", yesterday, updated,
                        frozenset({"pfsense ce"}))

    def discover(_year, _fetch):
        # Real publisher can correct a signed document without updating its index.
        return [Summary(DOC_ID, URL, yesterday, yesterday)]

    def response(request):
        fetches.append(str(request.url))
        return httpx.Response(200, content=raw)

    transport = httpx.MockTransport(response)
    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='netgate'"))
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0 "
                              "WHERE vendor='netgate'"))
        assert synchronize(source, "netgate", discover, parse, lambda url: url == URL,
                           force=True, transport=transport)
        assert fetches == [URL]
        # Simulate the next hourly check while the index still advertises the same date.
        raw, updated = b"corrected signed evidence", today
        with owner.begin() as conn:
            conn.execute(text("UPDATE ingestion_runs SET completed_at=now()-interval '2 hours' "
                              "WHERE source='NETGATE_NATIVE'"))
        assert synchronize(source, "netgate", discover, parse, lambda url: url == URL, transport=transport)
        assert fetches == [URL]
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='netgate'")) == 1
            conn.execute(text("""
                UPDATE ingestion_runs SET completed_at=now()-interval '2 hours',
                    coverage_details=jsonb_set(coverage_details,'{last_full_verified_at}',
                        to_jsonb((now()-interval '25 hours')::text))
                WHERE source='NETGATE_NATIVE'
            """))
        assert synchronize(source, "netgate", discover, parse, lambda url: url == URL, transport=transport)
        assert fetches == [URL, URL]
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='netgate'")) == 2
    finally:
        source.dispose()
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false WHERE vendor='netgate'"))


def test_hpe_partial_observations_retry_only_changed_or_transient_documents(tenant_context):  # noqa: F811
    source_url = environ.get("BEACON_SOURCE_DATABASE_URL")
    if environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated direct vendor database not configured")
    owner, _, _, _, _, _ = tenant_context
    source = create_engine(source_url)
    today = datetime.now(UTC).date()
    urls = [f"https://csaf.arubanetworking.hpe.com/{today.year}/hpe_networking_-_hpesbnw0999{i}.json"
            for i in range(3)]
    ids = [f"HPESBNW0999{i}" for i in range(3)]
    markers = ["unchanged-valid:100", "unchanged-malformed:80", "unchanged-transient:60"]
    fetches = []
    transient = True

    def discover(_year, _fetch):
        return [Summary(i, u, today, None, marker) for i, u, marker in zip(ids, urls, markers)]

    def parse(data, url):
        if url == urls[1]:
            raise ValueError("synthetic malformed official record")
        return Document(ids[urls.index(url)], url, sha256(data).hexdigest(), "Synthetic direct",
                        today, today, frozenset({"aos-cx"}))

    def response(request):
        url = str(request.url)
        fetches.append(url)
        return httpx.Response(503 if url == urls[2] and transient else 200, content=url.encode())

    def run():
        return synchronize(source, "hpe", discover, parse, lambda url: url in urls,
                           transport=httpx.MockTransport(response))

    def age():
        with owner.begin() as conn:
            conn.execute(text("UPDATE ingestion_runs SET completed_at=completed_at-interval '2 hours' "
                              "WHERE source='HPE_NATIVE'"))

    try:
        with owner.begin() as conn:
            conn.execute(text("DELETE FROM ingestion_runs WHERE source='HPE_NATIVE'"))
            conn.execute(text("UPDATE cve_selection SET enabled=true,ready=false WHERE vendor='hpe'"))
        assert run() and fetches == urls
        transient = False
        age()
        fetches.clear()
        assert run() and fetches == [urls[2]]
        age()
        fetches.clear()
        assert run() and not fetches
        with owner.begin() as conn:
            status = conn.execute(text("""SELECT status,failure_count,coverage_details FROM ingestion_runs
                WHERE source='HPE_NATIVE' ORDER BY completed_at DESC,id DESC LIMIT 1""")).mappings().one()
            assert status["status"] == "PARTIAL" and status["failure_count"] == 1
            assert status["coverage_details"]["transient_failures"] == 0
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='hpe'")) == 2
        # A directory metadata change causes one refetch; the daily full check
        # refetches all content even if every observation stayed unchanged.
        markers[1] = "changed-malformed:80"
        age()
        fetches.clear()
        assert run() and fetches == [urls[1]]
        with owner.begin() as conn:
            conn.execute(text("""UPDATE ingestion_runs SET coverage_details=jsonb_set(
                coverage_details,'{last_full_checked_at}',to_jsonb((now()-interval '25 hours')::text))
                WHERE source='HPE_NATIVE'"""))
        age()
        fetches.clear()
        assert run() and fetches == urls
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='hpe'")) == 2
            # A parser upgrade must replay previously excluded immutable documents
            # immediately, even when the index observation and last-check time match.
            conn.execute(text("""UPDATE ingestion_runs SET coverage_details=coverage_details-'parser_revision'
                WHERE source='HPE_NATIVE'"""))
        fetches.clear()
        assert run() and fetches == urls
        with owner.begin() as conn:
            revision = conn.scalar(text("""SELECT coverage_details->>'parser_revision'
                FROM ingestion_runs WHERE source='HPE_NATIVE' ORDER BY completed_at DESC,id DESC LIMIT 1"""))
            assert revision == hpe_aruba.MATCHER_REVISION
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor='hpe'")) == 2
        fetches.clear()
        assert not run() and not fetches
    finally:
        source.dispose()
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false WHERE vendor='hpe'"))
