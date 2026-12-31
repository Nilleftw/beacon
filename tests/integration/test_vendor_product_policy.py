"""Verified evidence retained in a real synthetic PostgreSQL installation."""
import hashlib
import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from test_advisory_import import RAW, SOURCE_URL
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.cisco_discovery import IOS_XE_FAMILY, ISE_FAMILY
from beacon.cisco_source import BASE_URL, CHANGES_URL, INDEX_URL, PROVIDER_URL
from beacon.importer import import_csaf
from beacon.msrc import store
from tools.run_cisco_source_worker import sync_cycle

pytestmark = pytest.mark.integration


def test_native_product_selection_preserves_original_evidence(tenant_context, tmp_path):  # noqa: F811
    owner, _, _, _, _, _ = tenant_context
    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['fortimanager'], "
                              "generation=1 "
                              "WHERE vendor='fortinet'"))
        assert import_csaf(owner, RAW, SOURCE_URL)["product_excluded"]
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL, "
                              "excluded_products=ARRAY['fortios','fortiproxy'] WHERE vendor='fortinet'"))
        assert import_csaf(owner, RAW, SOURCE_URL)["product_excluded"]
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET excluded_products=NULL, "
                              "products=ARRAY['fortiproxy'],generation=2 "
                              "WHERE vendor='fortinet'"))
        assert import_csaf(owner, RAW, SOURCE_URL)["new_revision"]
        with owner.begin() as conn:
            assert bytes(conn.scalar(text("SELECT raw_evidence FROM advisory_revisions"))) == RAW
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['fortimanager'], "
                              "generation=3 "
                              "WHERE vendor='fortinet'"))
        changed = json.loads(RAW)
        changed["document"]["title"] += " (synthetic corrected title)"
        assert import_csaf(owner, json.dumps(changed).encode(), SOURCE_URL)["new_revision"]

        year = datetime.now(UTC).year
        paths = {name: f"{year}/cisco-sa-beacon-{name}.json" for name in ("xe", "ise")}
        data = {}
        for name, path in paths.items():
            family = ISE_FAMILY if name == "ise" else IOS_XE_FAMILY
            aid = path.rsplit("/", 1)[1][:-5]
            raw = json.dumps({
                "document": {"csaf_version": "2.0", "tracking": {"id": aid, "status": "final"}},
                "product_tree": {"branches": [{"category": "vendor", "name": "Cisco", "branches": [{
                    "category": "product_family", "name": family,
                    "product": {"name": family, "product_id": "synthetic"}}]}]},
                "vulnerabilities": [{"product_status": {"known_affected": ["synthetic"]}}],
            }).encode()
            data[BASE_URL + path] = raw
            data[BASE_URL + path + ".sha512"] = f"{hashlib.sha512(raw).hexdigest()}  {aid}.json".encode()
        data[PROVIDER_URL] = json.dumps({"canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
            "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"}}).encode()
        data[INDEX_URL] = ("\n".join(paths.values()) + "\n").encode()
        data[CHANGES_URL] = "".join(f"{path},{year}-01-01T00:00:00Z\n" for path in paths.values()).encode()
        requested = []

        def fetch(url):
            requested.append(url)
            return data[url]

        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['ios_xe'],generation=1 "
                              "WHERE vendor='cisco'"))
        result = sync_cycle(owner, tmp_path, 20, fetch, supported_families=True,
                            include_history=True, history_years=3)
        assert result["imported"] == 1 and result["skipped"] == 1
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['ios_xe','ise'], "
                              "generation=2 "
                              "WHERE vendor='cisco'"))
        requested.clear()
        result = sync_cycle(owner, tmp_path, 20, fetch, supported_families=True,
                            include_history=True, history_years=3)
        assert result["imported"] == 1
        assert BASE_URL + paths["ise"] not in requested  # verified unchanged local archive reused
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisories WHERE vendor='cisco'")) == 2

        def record(cve, ids):
            return {"month": f"{year}-Jan", "cve": cve, "title": "Synthetic Windows advisory",
                    "components": ["Windows Kernel"], "published": f"{year}-01-01T00:00:00Z",
                    "updated": f"{year}-01-01T00:00:00Z", "revision": "1",
                    "products": {pid: {"names": ["synthetic"], "statuses": ["Known Affected"]}
                                 for pid in ids}}

        ms1, ms2 = f"CVE-{year}-999910", f"CVE-{year}-999911"
        records = {ms1: record(ms1, ["11923", "11571"]), ms2: record(ms2, ["11571"])}
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['11923'],generation=1 "
                              "WHERE vendor='microsoft'"))
            assert store(conn, f"{year}-Jan", records, {}) == 1
            evidence = conn.scalar(text("SELECT raw_evidence FROM advisory_revisions "
                                        "WHERE vendor='microsoft' AND vendor_advisory_id=:id"), {"id": ms1})
            assert set(json.loads(evidence)["products"]) == {"11923", "11571"}
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['11571'],generation=2 "
                              "WHERE vendor='microsoft'"))
            assert store(conn, f"{year}-Jan", records, {}) == 1
            assert conn.scalar(text("SELECT count(*) FROM advisories WHERE vendor='microsoft'")) == 2
            ms3 = f"CVE-{year}-999912"
            assert store(conn, f"{year}-Jan", {ms3: record(ms3, ["11571"])}, {}, allow_new=False) == 0
    finally:
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,excluded_products=NULL, "
                              "generation=0"))

def test_fortinet_product_generation_replays_completed_history(tenant_context, tmp_path, monkeypatch):  # noqa:F811
    from beacon.fortinet_history_checkpoint import sync_historical_catalog

    owner, _, _, _, _, _ = tenant_context
    monkeypatch.setattr("beacon.fortinet_history_checkpoint.MIN_REQUEST_INTERVAL", 0)
    advisory_id = "FG-IR-24-535"

    def fetch(url, kind):
        if kind == "catalog":
            return ('<select id="product_filter"><option selected value="FortiOS">FortiOS</option></select>'
                    '<p>Total: <b>1</b></p>'
                    f'<section class="table-body"><b>{advisory_id} title</b></section>').encode()
        if kind == "csaf":
            assert url == SOURCE_URL
            return RAW
        return (f'<table><tr><td>IR Number</td><td>{advisory_id}</td></tr></table>'
                f'<a href="/psirt/csaf/{advisory_id}?csaf_url={SOURCE_URL}">CSAF</a>').encode()

    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['fortimanager'], "
                              "generation=1 WHERE vendor='fortinet'"))
        sync_historical_catalog(owner, tmp_path, 1, fetch, generation=1)
        first = sync_historical_catalog(owner, tmp_path, 1, fetch, generation=1)
        assert first["complete"] and first["outcomes"] == {"PRODUCT_EXCLUDED": 1}
        with owner.begin() as conn:
            assert not conn.scalar(text("SELECT count(*) FROM advisories"))
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['fortios'], "
                              "generation=2 WHERE vendor='fortinet'"))
        sync_historical_catalog(owner, tmp_path, 1, fetch, generation=2)
        second = sync_historical_catalog(owner, tmp_path, 1, fetch, generation=2)
        assert second["complete"] and second["outcomes"] == {"IMPORTED": 1}
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisories")) == 1
    finally:
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,excluded_products=NULL, "
                              "generation=0"))
