"""Disposable PostgreSQL catalog grants, opt-in, idempotency, and retained evidence."""

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text

from tools.vendor_catalog_worker import synchronize

pytestmark = pytest.mark.integration


def test_catalog_worker_restricted_and_retains_last_good():
    # Requires an independently migrated, empty disposable project database.
    owner_url = os.environ.get("BEACON_DATABASE_URL")
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not owner_url or not source_url:
        pytest.skip("isolated catalog owner/source PostgreSQL URLs not configured")
    owner, source = create_engine(owner_url), create_engine(source_url)
    catalog = {
        "models": [{"name": "PA-9999", "trains": {"10.2": None}, "compatibility_known": True}],
        "releases": [{"version": "10.2.7-h42", "models": ["PA-9999"]}],
    }
    try:
        with owner.begin() as conn:
            assert not conn.scalar(text("SELECT count(*) FROM vendor_catalog_snapshots"))
            conn.execute(text("UPDATE cve_selection SET enabled=false WHERE vendor='palo_alto'"))
            mid = uuid4()
            conn.execute(
                text("""
                INSERT INTO device_models(vendor,family,id,name,inventory_only)
                VALUES ('palo_alto','PAN-OS',:id,'PA-9999',true)
            """),
                {"id": mid},
            )
            conn.execute(
                text("""
                INSERT INTO device_model_names(vendor,family,model_id,name,inventory_only)
                VALUES ('palo_alto','PAN-OS',:id,'PA-9999',true)
            """),
                {"id": mid},
            )
        with source.begin() as conn:
            assert not conn.scalar(text("SELECT has_table_privilege(current_user,'public.assets','SELECT')"))
            assert not conn.scalar(
                text("SELECT has_table_privilege(current_user,'public.device_models','SELECT')")
            )

        def unexpected():
            pytest.fail("disabled vendor fetched a catalog")

        assert not synchronize(source, unexpected)
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='palo_alto'"))
        assert synchronize(source, lambda: catalog)
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT inventory_only FROM device_models WHERE id=:id"), {"id": mid})
            assert conn.scalar(text("SELECT payload FROM vendor_catalog_snapshots")) == catalog
            conn.execute(text("UPDATE vendor_catalog_snapshots SET attempted_at=now()-interval '25 hours'"))

        def unavailable():
            raise ValueError("synthetic upstream failure")

        assert not synchronize(source, unavailable)
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT state FROM vendor_catalog_snapshots")) == "failed"
            assert conn.scalar(text("SELECT payload FROM vendor_catalog_snapshots")) == catalog
            conn.execute(text("UPDATE vendor_catalog_snapshots SET attempted_at=now()-interval '25 hours'"))
        assert synchronize(source, lambda: catalog)
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM device_models WHERE name='PA-9999'")) == 1
            assert conn.scalar(text("SELECT inventory_only FROM device_models WHERE id=:id"), {"id": mid})
    finally:
        owner.dispose()
        source.dispose()


def test_multivendor_catalog_opt_in_isolated_scope_and_role():
    owner_url = os.environ.get("BEACON_DATABASE_URL")
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not owner_url or not source_url:
        pytest.skip("isolated catalog owner/source PostgreSQL URLs not configured")
    owner, source = create_engine(owner_url), create_engine(source_url)
    catalog = {
        "models": [
            {"name": "SRX300", "product": "Junos OS"},
            {"name": "ACX7020", "product": "Junos OS Evolved"},
        ],
        "releases": [{"version": "26.2R1", "product": "Junos OS", "models": ["SRX300"]}],
    }
    try:
        with owner.begin() as conn:
            conn.execute(
                text("UPDATE cve_selection SET enabled=false WHERE vendor IN ('juniper','ubiquiti')")
            )
        with source.begin() as conn:
            for table in (
                "assets",
                "tenants",
                "device_models",
                "device_model_names",
                "managed_local_accounts",
            ):
                assert not conn.scalar(
                    text("SELECT has_table_privilege(current_user,:table,'SELECT,INSERT,UPDATE,DELETE')"),
                    {"table": "public." + table},
                )

        def unexpected():
            pytest.fail("disabled vendor fetched a catalog")

        assert not synchronize(source, unexpected, vendor="juniper")
        assert not synchronize(source, unexpected, vendor="ubiquiti")
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='juniper'"))
        assert synchronize(source, lambda: catalog, vendor="juniper")
        assert not synchronize(source, unexpected, vendor="ubiquiti")
        with owner.begin() as conn:
            assert (
                conn.scalar(text("SELECT count(*) FROM vendor_catalog_snapshots WHERE vendor='ubiquiti'"))
                == 0
            )
            assert (
                conn.scalar(
                    text(
                        "SELECT count(*) FROM device_models WHERE vendor='juniper' "
                        "AND family='Junos OS' AND name='SRX300'"
                    )
                )
                == 1
            )
            assert (
                conn.scalar(
                    text(
                        "SELECT count(*) FROM device_models WHERE vendor='juniper' "
                        "AND family='Junos OS Evolved' AND name='ACX7020'"
                    )
                )
                == 1
            )
            assert (
                conn.scalar(
                    text(
                        "SELECT count(*) FROM device_models WHERE vendor='juniper' "
                        "AND family='Junos OS' AND name='ACX7020'"
                    )
                )
                == 0
            )
            conn.execute(
                text(
                    "UPDATE vendor_catalog_snapshots SET attempted_at=now()-interval '25 hours' "
                    "WHERE vendor='juniper'"
                )
            )

        def unavailable():
            raise ValueError("synthetic upstream failure")

        assert not synchronize(source, unavailable, vendor="juniper")
        with owner.begin() as conn:
            assert (
                conn.scalar(text("SELECT payload FROM vendor_catalog_snapshots WHERE vendor='juniper'"))
                == catalog
            )
            assert (
                conn.scalar(text("SELECT state FROM vendor_catalog_snapshots WHERE vendor='juniper'"))
                == "failed"
            )
    finally:
        owner.dispose()
        source.dispose()


def test_module_pause_and_resume_retains_evidence(tmp_path):
    import json
    from zipfile import ZipFile

    from tools.cvelist_selection import sync_pending

    owner_url = os.environ.get("BEACON_DATABASE_URL")
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not owner_url or not source_url:
        pytest.skip("isolated catalog owner/source PostgreSQL URLs not configured")
    owner, source = create_engine(owner_url), create_engine(source_url)
    archive = tmp_path / "cves.zip"
    ids = ("CVE-2026-989991", "CVE-2026-989992")
    with ZipFile(archive, "w") as archive_file:
        for cve, vendor, product in zip(
            ids, ("Palo Alto Networks", "Juniper Networks"), ("PAN-OS", "Junos OS")
        ):
            record = {
                "dataType": "CVE_RECORD",
                "dataVersion": "5.2",
                "cveMetadata": {
                    "cveId": cve,
                    "state": "PUBLISHED",
                    "datePublished": "2026-12-01T10:00:00Z",
                    "dateUpdated": "2026-12-01T10:00:00Z",
                },
                "containers": {
                    "cna": {
                        "title": "Synthetic module test",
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
            archive_file.writestr(f"cves/2026/989xxx/{cve}.json", json.dumps(record))
    try:
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
        assert sync_pending(source, tmp_path / "missing.zip") is False
        with owner.begin() as conn:
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='palo_alto'"))
        assert sync_pending(source, archive)
        with owner.begin() as conn:
            assert conn.execute(text("SELECT vendor,vendor_advisory_id FROM advisories")).all() == [
                ("palo_alto", ids[0])
            ]
            assert conn.scalar(text("SELECT ready FROM cve_selection WHERE vendor='palo_alto'"))
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false WHERE vendor='palo_alto'"))
        assert sync_pending(source, tmp_path / "missing.zip") is False
        with owner.begin() as conn:
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 1
            conn.execute(
                text("UPDATE cve_selection SET enabled=true WHERE vendor IN ('palo_alto','juniper')")
            )
        assert sync_pending(source, archive)
        with owner.begin() as conn:
            assert set(conn.execute(text("SELECT vendor,vendor_advisory_id FROM advisories")).all()) == {
                ("palo_alto", ids[0]),
                ("juniper", ids[1]),
            }
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 2
            conn.execute(text("UPDATE vendor_catalog_snapshots SET attempted_at=now()-interval '25 hours'"))
            previous = conn.scalar(
                text("SELECT payload FROM vendor_catalog_snapshots WHERE vendor='palo_alto'")
            )

        def pause_in_retrieval():
            with owner.begin() as conn:
                conn.execute(
                    text("UPDATE cve_selection SET enabled=false,ready=false WHERE vendor='palo_alto'")
                )
            return {"models": [{"name": "PA-9998"}], "releases": []}

        assert not synchronize(source, pause_in_retrieval)
        with owner.begin() as conn:
            state, payload = conn.execute(
                text("SELECT state,payload FROM vendor_catalog_snapshots WHERE vendor='palo_alto'")
            ).one()
            assert state == "paused"
            assert payload == previous
            assert conn.scalar(text("SELECT count(*) FROM advisory_revisions")) == 2
            conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='palo_alto'"))
        assert synchronize(source, lambda: {"models": [{"name": "PA-9998"}], "releases": []})
    finally:
        owner.dispose()
        source.dispose()
