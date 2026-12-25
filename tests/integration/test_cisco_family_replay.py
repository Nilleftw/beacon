"""Replay a previously skipped Cisco family in real PostgreSQL, bounded and idempotent."""
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select

from fortiwatch.cisco_db import import_cisco
from fortiwatch.cisco_discovery import IOS_XE_FAMILY, ISE_FAMILY
from fortiwatch.cisco_source import BASE_URL, CHANGES_URL, INDEX_URL, PROVIDER_URL, archive_cisco
from fortiwatch.db import AdvisoryRevision
from tools.run_cisco_source_worker import sync_cycle

pytestmark = pytest.mark.integration


@pytest.fixture
def engine():
    url = os.environ.get("FORTIWATCH_DATABASE_URL")
    if not url:
        pytest.skip("real PostgreSQL integration database not configured")
    instance = create_engine(url)
    try:
        yield instance
    finally:
        instance.dispose()


def test_scope_upgrade_replays_only_unimported_unchanged_sources(engine, tmp_path: Path):
    year = datetime.now(UTC).year
    paths = {name: f"{year}/cisco-sa-review-{name}.json" for name in ("known", "skipped", "fresh")}
    stamps = {paths[name]: f"{year}-01-0{i}T00:00:00Z"
              for i, name in enumerate(paths, start=1)}
    data = {}
    for name, path in paths.items():
        family = ISE_FAMILY if name == "skipped" else IOS_XE_FAMILY
        identity = path.rsplit("/", 1)[1][:-5]
        raw = json.dumps({
            "document": {"csaf_version": "2.0", "tracking": {"id": identity, "status": "final"}},
                          "product_tree": {"branches": [{"category": "vendor", "name": "Cisco", "branches": [{
                              "category": "product_family", "name": family,
                              "product": {"name": family, "product_id": "synthetic"}}]}]},
            "vulnerabilities": [{"product_status": {"known_affected": ["synthetic"]}}],
        }).encode()
        checksum = f"{hashlib.sha512(raw).hexdigest()}  {identity}.json".encode()
        data[BASE_URL + path] = raw
        data[BASE_URL + path + ".sha512"] = checksum
    data.update({PROVIDER_URL: json.dumps({"canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
                                         "distributions": [{"directory_url": BASE_URL}],
                                         "publisher": {"name": "Cisco PSIRT"}}).encode(),
                 INDEX_URL: ("\n".join(paths.values()) + "\n").encode(),
                 CHANGES_URL: "".join(f"{path},{stamp}\n" for path, stamp in stamps.items()).encode()})
    requested: list[str] = []

    def fetch(url):
        requested.append(url)
        return data[url]

    known, skipped, fresh = (paths[name] for name in ("known", "skipped", "fresh"))
    import_cisco(engine, data[BASE_URL + known], data[BASE_URL + known + ".sha512"], known)
    archive_cisco(tmp_path, skipped, fetch)
    prior = tmp_path / "cisco" / "worker-supported-backfill-checkpoint-v4.json"
    prior.write_text(json.dumps({"observed": {path: stamps[path] for path in (known, skipped)},
                                 "after": skipped}))
    prior_bytes = prior.read_bytes()
    requested.clear()
    for expected in (fresh, None):
        result = sync_cycle(engine, tmp_path, 1, fetch, supported_families=True,
                            include_history=True, history_years=3)
        assert result["attempted"] == result["imported"] == result["new_revisions"] == 1, result
        assert (BASE_URL + fresh in requested) == (expected == fresh)
        assert BASE_URL + skipped not in requested and BASE_URL + known not in requested
        requested.clear()
    final = sync_cycle(engine, tmp_path, 1, fetch, supported_families=True,
                       include_history=True, history_years=3)
    assert final["attempted"] == 0 and final["pending"] == 0
    assert prior.read_bytes() == prior_bytes
    with engine.connect() as conn:
        urls = list(conn.scalars(select(AdvisoryRevision.source_url).where(
            AdvisoryRevision.source_url.in_([BASE_URL + path for path in paths.values()]))))
    assert sorted(urls) == sorted(BASE_URL + path for path in paths.values())
