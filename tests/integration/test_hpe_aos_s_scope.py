"""HPE exact AOS-S selection, retained scope upgrade and immutable source evidence."""
import hashlib
import importlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon import hpe_aruba
from beacon.source_settings import history_cutoff_year
from tools.direct_vendor_source import import_document

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]


def content(aid, *, mixed=False, qualified=False, wrong_identity=False):
    raw = json.loads((ROOT / "tests/fixtures/direct-vendor/hpe-fix.json").read_bytes())
    raw["document"]["tracking"]["id"] = "HPESBNW09900" if wrong_identity else aid
    now = datetime.now(UTC).isoformat()
    for field in ["initial_release_date", "current_release_date"]:
        raw["document"]["tracking"][field] = now
    root = raw["product_tree"]["branches"][0]
    product = {"name": "HPE Networking AOS-Switch (AOS-S)", "product_id": ">=16.11.0000|<=16.11.0031"}
    if qualified:
        product["product_identification_helper"] = {"model_numbers": ["2530"]}
    s_family = {"name": "AOS-Switch (AOS-S)", "category": "product_name", "branches": [
        {"category": "product_version_range", "name": "vers:semver/>=16.11.0000|<=16.11.0031",
         "product": product},
        {"category": "product_version", "name": "AOS-S 16.11.0032",
         "product": {"name": "HPE Networking AOS-Switch (AOS-S)", "product_id": "16.11.0032"}},
    ]}
    root["branches"] = ([*root["branches"], s_family] if mixed else [s_family])
    vulnerability = {"cve": "CVE-2026-999989", "product_status": {
        "known_affected": [">=16.11.0000|<=16.11.0031"], "fixed": ["16.11.0032"]}}
    raw["vulnerabilities"] = ([*raw["vulnerabilities"], vulnerability] if mixed else [vulnerability])
    url = f"https://csaf.arubanetworking.hpe.com/{datetime.now(UTC).year}/hpe_networking_-_{aid.lower()}.json"
    return json.dumps(raw).encode(), url


def test_aos_s_worker_selection_and_dedup(tenant_context):  # noqa: F811
    from beacon.vendor_products import ProductPolicy, catalog_kind

    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated direct vendor database not configured")
    owner, _, _, _, _, _ = tenant_context
    source = create_engine(source_url)
    aid = "HPESBNW09998"
    raw, url = content(aid)
    doc = hpe_aruba.parse(raw, url)
    assert doc.products == {"aos-s"}
    assert catalog_kind("hpe", "aos-s") == "none"
    assert not ProductPolicy(frozenset({"aos-cx"})).includes("hpe", doc.products)
    assert ProductPolicy(None).includes("hpe", doc.products)
    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='hpe'"))
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['aos-cx'],generation=1 "
                              "WHERE vendor='hpe'"))
            cutoff = history_cutoff_year(conn)
        result = import_document(source, "hpe", doc, raw, cutoff, 1)
        assert (result.saved, result.eligible) == (0, False)
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor_advisory_id=:id"),
                               {"id": aid}) == 0
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['aos-s'],generation=2 "
                              "WHERE vendor='hpe'"))
        for count in (1, 0):
            result = import_document(source, "hpe", doc, raw, cutoff, 2)
            assert (result.saved, result.eligible) == (count, True)
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT products FROM advisory_product_scopes "
                                    "WHERE vendor_advisory_id=:id"),
                               {"id": aid}) == ["aos-s"]
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions WHERE vendor_advisory_id=:id"),
                               {"id": aid}) == 1
    finally:
        source.dispose()
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false WHERE vendor='hpe'"))
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0 "
                              "WHERE vendor='hpe'"))


def test_hpe_scope_upgrade_validated_and_idempotent(monkeypatch):
    raw_url = os.environ.get("BEACON_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not raw_url:
        pytest.skip("isolated catalog lab not configured")
    url = make_url(raw_url)
    database = "beacon_hpe_scope_" + uuid4().hex
    target = url.set(database=database)
    owner = create_engine(url, isolation_level="AUTOCOMMIT")
    engine = create_engine(target)
    try:
        with owner.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{database}"'))
        monkeypatch.setenv("BEACON_DATABASE_URL", target.render_as_string(hide_password=False))
        config = Config(str(ROOT / "alembic.ini"))
        command.upgrade(config, "0126_ubiquiti_catalog_scope")
        valid, bad_digest, bad_identity, unrelated = [f"HPESBNW0999{i}" for i in range(4)]
        with engine.begin() as conn:
            for aid in (valid, bad_digest, bad_identity, unrelated):
                raw, source = content(aid, mixed=True, wrong_identity=aid == bad_identity)
                if aid == unrelated:
                    obj = json.loads(raw)
                    obj["product_tree"]["branches"][0]["branches"].pop()
                    obj["vulnerabilities"].pop()
                    raw = json.dumps(obj).encode()
                digest = "0" * 64 if aid == bad_digest else hashlib.sha256(raw).hexdigest()
                conn.execute(text("INSERT INTO advisories(vendor,vendor_advisory_id) VALUES('hpe',:id)"),
                             {"id": aid})
                conn.execute(text("""INSERT INTO advisory_revisions(vendor,vendor_advisory_id,content_sha256,
                    raw_evidence,source_url,parse_status,issues,published_date,updated_date)
                    VALUES('hpe',:id,:sha,:raw,:url,'INCOMPLETE','[]',current_date,current_date)"""),
                             {"id": aid, "sha": digest, "raw": raw, "url": source})
                conn.execute(text("""INSERT INTO advisory_product_scopes(vendor,vendor_advisory_id,
                    revision_sha256,products,review_reason)
                    VALUES('hpe',:id,:sha,'["aos-cx"]','DIRECT_VENDOR_EVIDENCE')"""),
                             {"id": aid, "sha": digest})
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['aos-cx'],generation=7 "
                              "WHERE vendor='hpe'"))
            source_query = text("SELECT * FROM advisory_revisions ORDER BY vendor_advisory_id")
            before_source = conn.execute(source_query).all()
            selection_query = text("SELECT * FROM vendor_product_settings ORDER BY vendor")
            before_selection = conn.execute(selection_query).all()
        command.upgrade(config, "0127_hpe_aos_s_scope")
        with engine.begin() as conn:
            def scopes():
                return dict(conn.execute(text("SELECT vendor_advisory_id,products "
                                              "FROM advisory_product_scopes")).all())
            expected = {aid: ["aos-cx"] for aid in (bad_digest, bad_identity, unrelated)}
            expected[valid] = ["aos-cx", "aos-s"]
            assert scopes() == expected
            assert before_source == conn.execute(source_query).all()
            assert before_selection == conn.execute(selection_query).all()
            importlib.import_module("migrations.versions.0127_hpe_aos_s_scope").backfill(conn)
            assert scopes() == expected
    finally:
        engine.dispose()
        with owner.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{database}"'))
        owner.dispose()


def test_aos_s_inventory_assessment_and_read_model(tenant_context):  # noqa: F811
    from fastapi.testclient import TestClient

    from beacon.api import ApiSettings, create_app
    from beacon.csv_import import assessment_warnings
    from beacon.findings import list_findings
    from beacon.inventory import AssetInput, create_asset, create_site
    from beacon.jobs import process_one

    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated direct vendor database not configured")
    owner, app, tenant, _, operator, _ = tenant_context
    source = create_engine(source_url)
    aid = "HPESBNW09997"
    raw, url = content(aid, mixed=True)
    doc = hpe_aruba.parse(raw, url)
    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='hpe'"))
            cutoff = history_cutoff_year(conn)
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0 "
                              "WHERE vendor='hpe'"))
        assert import_document(source, "hpe", doc, raw, cutoff, 0).saved == 1
        site = create_site(app, operator, tenant, "Synthetic AOS scope")
        s_asset = AssetInput(site, "legacy-switch.example", "hpe", "AOS-Switch (AOS-S)", "WC.16.11.0031")
        cx_asset = AssetInput(site, "cx-switch.example", "hpe", "aos-cx", "10.13.0003")
        assert not assessment_warnings([(2, s_asset), (3, cx_asset)])
        s_id = create_asset(app, operator, tenant, s_asset)
        cx_id = create_asset(app, operator, tenant, cx_asset)
        for _ in range(2):
            job = process_one(app, operator, tenant)
            assert job and job["status"] == "DONE" and job["match_state"] == "AFFECTED", job
        assert process_one(app, operator, tenant) is None
        rows = {r["asset_id"]: r for r in list_findings(app, operator, tenant)}
        assert rows[s_id]["matched_cves"] == ["CVE-2026-999989"]
        assert rows[cx_id]["matched_cves"] == ["CVE-2026-999990"]
        with TestClient(create_app(ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                                               tenant, operator.id))) as client:
            result = client.get(f"/api/advisories/hpe/{aid}/revisions/{doc.digest}")
            assert result.status_code == 200
            assert result.json()["affected_products"] == ["AOS-CX", "AOS-Switch (AOS-S)"]
            result = client.get("/api/advisories")
            item = next(row for row in result.json()["items"] if row["advisory_id"] == aid)
            assert item["asset_impact"]["affected_assets"] == 2
    finally:
        source.dispose()
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false WHERE vendor='hpe'"))
