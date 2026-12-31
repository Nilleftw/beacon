"""Verified synthetic Git and direct ingestion; no customer or upstream data."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from hashlib import sha256

import httpx
import pytest
from sqlalchemy import create_engine, text
from test_automatic_cve_archive import record
from test_git_cve_replay import SyntheticGit
from test_tenant_isolation import tenant_context  # noqa: F401

from tools.cvelist_selection import sync_git_pending
from tools.direct_vendor_source import Summary, synchronize

pytestmark = pytest.mark.integration
VENDORS = {
    "juniper": ("Juniper Networks", "Junos OS"),
    "palo_alto": ("Palo Alto Networks", "PAN-OS"),
    "ubiquiti": ("Ubiquiti Inc", "UniFi Access Points"),
    "mikrotik": ("MikroTik", "RouterOS"),
}


def source_engine():
    if (os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1"
            or not os.environ.get("BEACON_SOURCE_DATABASE_URL")):
        pytest.skip("isolated source role unavailable")
    return create_engine(os.environ["BEACON_SOURCE_DATABASE_URL"])


def prepare(owner, vendors):
    with owner.begin() as conn:
        conn.execute(text("""
            UPDATE cve_selection SET enabled=false,ready=false,available=NULL,
                archive_git_commit=NULL,archive_git_cache=NULL,archive_cutoff_year=NULL,
                archive_product_generation=0,archive_current_ids='[]',
                archive_git_parse_failures='[]',archive_git_missing_ids='[]'
        """))
        conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0"))
        conn.execute(text("DELETE FROM ingestion_runs WHERE source IN "
                          "('CVE_LIST_LAB','NETGATE_NATIVE','HPE_NATIVE')"))
        conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor=ANY(:vendors)"),
                     {"vendors": vendors})


def publication_rows(owner):
    with owner.begin() as conn:
        return conn.execute(text("""
            SELECT vendor,vendor_advisory_id,source_kind,published_at
            FROM advisory_live_publications WHERE vendor IN
                ('juniper','palo_alto','ubiquiti','mikrotik','hpe','netgate')
            ORDER BY vendor,vendor_advisory_id
        """)).all()


def test_git_notifications_only_first_verified_new_additions(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    owner, *_ = tenant_context
    source = source_engine()
    prepare(owner, list(VENDORS))
    repo = SyntheticGit(tmp_path)
    now = datetime.now(UTC).replace(microsecond=0)
    year = now.year

    def cve(n):
        return f"CVE-{year}-994{n:03}"

    def raw(cid, vendor, published, updated, *, explicit=True):
        doc = json.loads(record(cid, *VENDORS[vendor], year=year))
        meta = doc["cveMetadata"]
        meta["dateUpdated"] = updated.isoformat()
        if explicit:
            meta["datePublished"] = published.isoformat()
        else:
            del meta["datePublished"]
        return json.dumps(doc).encode()

    def publish(changes, stamp):
        monkeypatch.setenv("GIT_AUTHOR_DATE", stamp.isoformat())
        monkeypatch.setenv("GIT_COMMITTER_DATE", stamp.isoformat())
        return repo.publish(changes)

    try:
        # Even a fresh publication included in an initial baseline is not live.
        prior = now - timedelta(hours=3)
        publish({cve(1): raw(cve(1), "juniper", prior - timedelta(minutes=5), prior)}, prior)
        assert sync_git_pending(source, tmp_path)
        assert publication_rows(owner) == []
        initial = now - timedelta(hours=2)
        update = now - timedelta(hours=1)
        new = {cve(i + 10): raw(cve(i + 10), vendor, initial, update)
               for i, vendor in enumerate(VENDORS)}
        new[cve(1)] = raw(cve(1), "juniper", initial, update)  # correction, not new
        new[cve(2)] = raw(cve(2), "juniper", prior - timedelta(days=1), update)  # delayed backfill
        new[cve(3)] = raw(cve(3), "juniper", initial, update, explicit=False)  # no original date
        publish(new, update)
        assert sync_git_pending(source, tmp_path)
        expected = sorted((vendor, cve(i + 10), "CVE_GIT_DELTA", initial)
                          for i, vendor in enumerate(VENDORS))
        assert publication_rows(owner) == expected
        assert not sync_git_pending(source, tmp_path)
        # Re-enable, policy change and replacement cache are never live sources.
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false WHERE vendor='juniper'"))
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='juniper'"))
            conn.execute(text("UPDATE vendor_product_settings SET generation=1 WHERE vendor='palo_alto'"))
        end = now - timedelta(minutes=20)
        publish({cve(4): raw(cve(4), "juniper", end - timedelta(minutes=1), end),
                 cve(5): raw(cve(5), "palo_alto", end - timedelta(minutes=1), end)}, end)
        assert sync_git_pending(source, tmp_path)
        assert publication_rows(owner) == expected
        end = now - timedelta(minutes=10)
        publish({cve(6): raw(cve(6), "ubiquiti", end - timedelta(minutes=1), end)}, end)
        repo.replace_same_commit()
        assert sync_git_pending(source, tmp_path)
        assert publication_rows(owner) == expected
    finally:
        source.dispose()


@dataclass(frozen=True)
class Document:
    id: str
    url: str
    digest: str
    title: str
    announced: date
    updated: date
    products: frozenset[str]
    published: datetime
    cves: tuple[str, ...] = ()


@pytest.mark.parametrize("vendor,product,kind", [
    ("netgate", "pfsense ce", "NETGATE_CURRENT"),
    ("hpe", "arubaos", "HPE_CURRENT"),
])
def test_direct_new_bulletin_after_verified_discovery_only(tenant_context, vendor, product, kind):  # noqa: F811
    owner, *_ = tenant_context
    source = source_engine()
    prepare(owner, [vendor])
    now = datetime.now(UTC).replace(microsecond=0)
    published = now - timedelta(minutes=30)
    documents = {}
    malformed = set()

    def add(number, when, *, revision=0):
        aid = f"SYNTHETIC-{vendor}-{number}"
        url = f"https://source.example.test/{aid}"
        raw = f"{aid}:{revision}".encode()
        documents[url] = (raw, Document(aid, url, sha256(raw).hexdigest(), "Synthetic",
                                      when.date(), when.date(), frozenset({product}), when))
        return aid

    def discover(_year, _fetch):
        return [Summary(doc.id, url, doc.announced, doc.updated,
                        sha256(raw).hexdigest() if vendor == "hpe" else None)
                for url, (raw, doc) in documents.items()]

    def parse(raw, url):
        assert raw == documents[url][0]
        if documents[url][1].id in malformed:
            raise ValueError("Synthetic deterministic document parse failure")
        return documents[url][1]

    def sync(*, force=False):
        return synchronize(source, vendor, discover, parse, lambda url: url in documents,
                           force=force, transport=httpx.MockTransport(
                               lambda request: httpx.Response(200, content=documents[str(request.url)][0])))

    def advance_boundary():
        with owner.begin() as conn:
            # Synthetic prior acquisition 2 hours ago; activation predates it.
            conn.execute(text("UPDATE cve_selection SET enabled_changed_at=:epoch WHERE vendor=:vendor"),
                         {"epoch": now - timedelta(hours=5), "vendor": vendor})
            conn.execute(text("UPDATE ingestion_runs SET completed_at=:stamp WHERE source=:source"),
                         {"stamp": now - timedelta(hours=2),
                          "source": "HPE_NATIVE" if vendor == "hpe" else "NETGATE_NATIVE"})

    try:
        add(1, published)
        if vendor == "hpe":
            # A stable partial index still proves which IDs were advertised.
            # Known invalid document must not block other verified new bulletins.
            malformed.add(add(20, published))
            previously_advertised = add(21, published)
            malformed.add(previously_advertised)
        assert sync(force=True)
        assert publication_rows(owner) == []
        advance_boundary()
        fresh = add(2, published)
        add(3, now - timedelta(days=2))
        add(1, published, revision=1)
        if vendor == "hpe":
            # Previously advertised, unparseable ID becomes valid; not new.
            malformed.remove(previously_advertised)
            add(21, published, revision=1)
        assert sync()
        rows = publication_rows(owner)
        assert rows == [(vendor, fresh, kind, published if vendor == "hpe" else None)]
        add(4, published)
        assert sync(force=True)
        assert publication_rows(owner) == rows
        advance_boundary()
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false WHERE vendor=:vendor"),
                         {"vendor": vendor})
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor=:vendor"),
                         {"vendor": vendor})
        add(5, published)
        assert sync()
        assert publication_rows(owner) == rows
    finally:
        source.dispose()
