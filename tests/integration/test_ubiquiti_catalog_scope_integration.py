"""Disposable PostgreSQL verification of new Ubiquiti catalog-only scopes."""

import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from tools.vendor_catalog_worker import synchronize

pytestmark = pytest.mark.integration


def test_ubiquiti_catalog_model_grant_and_advisory_only_selection():
    owner_url = os.environ.get("BEACON_DATABASE_URL")
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not owner_url or not source_url:
        pytest.skip("isolated catalog owner/source PostgreSQL URLs not configured")
    owner, source = create_engine(owner_url), create_engine(source_url)
    models = [
        {"product": "EdgeRouter", "name": "ER-X", "compatibility_known": True, "release_count": 1,
         "compatibility_source": "https://www.ui.com/download/software/er-x"},
        {"product": "UniFi Protect Cameras", "name": "UVC-G4-PRO", "compatibility_known": True,
         "release_count": 1, "compatibility_source": "https://www.ui.com/download/software/uvc-g4-pro"},
    ]
    catalog = {"vendor": "ubiquiti", "models": models, "releases": [
        {"product": "EdgeRouter", "version": "2.0.9-hotfix.7", "models": ["ER-X"]},
        {"product": "UniFi Protect Cameras", "version": "4.30.0", "models": ["UVC-G4-PRO"]},
    ]}

    def select(products):
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='ubiquiti'"))
            conn.execute(text("""UPDATE vendor_product_settings SET products=:products,
                excluded_products=NULL,generation=generation+1 WHERE vendor='ubiquiti'"""),
                         {"products": products})

    try:
        select(["unifi protect application"])
        assert not synchronize(source, lambda: pytest.fail("Advisory-only selection fetched catalog"),
                               vendor="ubiquiti")
        select(["edgerouter", "unifi protect cameras"])
        assert synchronize(source, lambda: catalog, vendor="ubiquiti")
        with owner.begin() as conn:
            rows = set(conn.execute(text("""SELECT family,name FROM device_models WHERE vendor='ubiquiti'
                                    AND (family='EdgeRouter' OR family='UniFi Protect Cameras')""")).all())
            assert {("EdgeRouter", "ER-X"), ("UniFi Protect Cameras", "UVC-G4-PRO")} <= rows
            retained = conn.scalar(text(
                "SELECT payload FROM vendor_catalog_snapshots WHERE vendor='ubiquiti'"))
        with source.begin() as conn:
            assert not conn.scalar(text(
                "SELECT has_table_privilege(current_user,'public.device_models','INSERT')"))
            assert not conn.scalar(text("SELECT has_table_privilege(current_user,'public.assets','SELECT')"))
        for family, name in [("EdgeRouter", "ER-4"), ("Unverified product", "ER-X"),
                             ("UniFi Protect Cameras", "Bad model name")]:
            with pytest.raises(DBAPIError), source.begin() as conn:
                conn.execute(text(
                    "SELECT seed_public_network_models('ubiquiti',:family,CAST(:names AS jsonb))"),
                             {"family": family, "names": '["' + name + '"]'})
        select(["unifi protect application"])
        assert not synchronize(source, lambda: pytest.fail("Advisory-only selection refreshed prior catalog"),
                               vendor="ubiquiti")
        with owner.begin() as conn:
            assert conn.scalar(text(
                "SELECT payload FROM vendor_catalog_snapshots WHERE vendor='ubiquiti'")) == retained
    finally:
        owner.dispose()
        source.dispose()


def test_ubiquiti_optional_lifecycle_failure_retains_facts_through_actual_worker(monkeypatch):
    monkeypatch.setenv("BEACON_VENDOR_MODULES_ARCHIVE", "1")
    import json

    from beacon import network_lifecycle as life
    from beacon.vendor_catalog import public_network_model_evidence

    owner_url = os.environ.get("BEACON_DATABASE_URL")
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not owner_url or not source_url:
        pytest.skip("isolated catalog owner/source PostgreSQL URLs not configured")
    owner, source = create_engine(owner_url), create_engine(source_url)
    prior = {"vendor": "ubiquiti", "models": [
        {"name": "UAP-Pro", "product": "UniFi Access Points", "vendor_lifecycle": "legacy",
         "support_source": life.UI_LIFECYCLE_URL, "compatibility_known": True, "release_count": 8}],
        "releases": [{"product": "UniFi Access Points", "version": "2.0.0", "models": ["UAP-Pro"]}],
        "sources": [life.source(life.UI_LIFECYCLE_URL, b"prior verified fixture")],
        "unresolved_model_groups": []}
    latest = {"vendor": "ubiquiti", "models": [
        {"name": "UAP-Pro", "product": "UniFi Access Points", "compatibility_known": True,
         "release_count": 1, "compatibility_source": "https://www.ui.com/download/software/uap-pro"}],
        "releases": [{"product": "UniFi Access Points", "version": "3.0.0", "models": ["UAP-Pro"]}],
        "sources": [], "unresolved_model_groups": [], "limitations": [],
        "lifecycle_refresh_state": "failed"}
    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='ubiquiti'"))
            conn.execute(text("""UPDATE vendor_product_settings SET products=ARRAY['unifi access points'],
                excluded_products=NULL,generation=generation+1 WHERE vendor='ubiquiti'"""))
            conn.execute(text("""INSERT INTO vendor_catalog_snapshots(vendor,state,attempted_at,success_at,
                payload,product_generation) VALUES('ubiquiti','success',now()-interval '8 days',now(),
                CAST(:payload AS jsonb),0) ON CONFLICT(vendor) DO UPDATE SET state='success',
                attempted_at=now()-interval '8 days',success_at=now(),payload=EXCLUDED.payload,
                product_generation=0"""), {"payload": json.dumps(prior)})
        assert synchronize(source, lambda: latest, vendor="ubiquiti")
        with owner.begin() as conn:
            state, payload = conn.execute(text(
                "SELECT state,payload FROM vendor_catalog_snapshots WHERE vendor='ubiquiti'")).one()
            assert state == "success" and payload["lifecycle_refresh_state"] == "failed"
            assert payload["releases"] == latest["releases"] and payload["models"][0]["release_count"] == 1
            assert payload["models"][0]["lifecycle_retained"]
            assert payload["models"][0]["vendor_lifecycle"] == "legacy"
            evidence = public_network_model_evidence(conn)[("ubiquiti", "UniFi Access Points", "uap-pro")]
            assert evidence["lifecycle_retained"] and evidence["catalog_state"] == "success"
            conn.execute(text("UPDATE vendor_catalog_snapshots SET attempted_at=now()-interval '8 days' "
                              "WHERE vendor='ubiquiti'"))
        recovered = dict(latest, lifecycle_refresh_state="verified", models=[
            {"name": "UAP-Pro", "product": "UniFi Access Points", "compatibility_known": False,
             "release_count": 0}])
        assert synchronize(source, lambda: recovered, vendor="ubiquiti")
        with owner.begin() as conn:
            evidence = public_network_model_evidence(conn)[("ubiquiti", "UniFi Access Points", "uap-pro")]
            assert "vendor_lifecycle" not in evidence and "lifecycle_retained" not in evidence
    finally:
        owner.dispose()
        source.dispose()
