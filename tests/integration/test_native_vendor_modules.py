"""Use an isolated PostgreSQL installation only; native feed requests are synthetic."""

import json
import os
import sys
from unittest.mock import Mock
from uuid import uuid4
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, insert, text
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.api import ProductionApiSettings
from beacon.db import Advisory, AdvisoryRevision, ManagedLocalAccount, MspGrant
from beacon.local_auth import LocalAuthSettings, hash_password
from beacon.production import create_production_app
from beacon.sessions import CSRF_COOKIE_NAME
from beacon.vendor_modules import ARCHIVE, NATIVE, PUBLIC, native_enabled, projected_enabled, publish
from tools import (
    run_cisco_source_worker,
    run_fortinet_history_worker,
    run_fortinet_source_worker,
    run_msrc_source_worker,
)
from tools.cvelist_lab import check_db
from tools.cvelist_selection import sync_pending

pytestmark = pytest.mark.integration
ORIGIN = "https://native-modules.example.test"
PASSWORD = "synthetic-native-module-password"


def test_native_worker_entrypoints_pause_and_resume(monkeypatch, tmp_path):
    owner_url = os.environ.get("BEACON_DATABASE_URL")
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not owner_url or not source_url:
        pytest.skip("isolated catalog lab not configured")
    owner, source = create_engine(owner_url), create_engine(source_url)
    try:
        with source.begin() as conn:
            assert not conn.scalar(
                text(
                    "SELECT has_table_privilege(current_user,'public.native_vendor_modules',"
                    "'UPDATE,INSERT,DELETE')"
                )
            )
        with owner.begin() as conn:
            conn.execute(text("UPDATE native_vendor_modules SET enabled=false"))
        current = Mock(
            return_value={
                "status": "COMPLETE",
                "feed_sha256": "synthetic",
                "discovered": 0,
                "attempted": 0,
                "imported": [],
                "failures": [],
            }
        )
        history = Mock(return_value={"complete": True, "catalog_error": None, "failures": []})
        cisco = Mock(return_value={"failure_count": 0})
        lifecycle = Mock()
        meraki_lifecycle = Mock()
        msrc = Mock(return_value=True)
        for worker, flag, method, call in (
            (run_fortinet_source_worker, "BEACON_ENABLE_SOURCE_WORKER", "sync_current_to_db", current),
            (run_fortinet_history_worker, "BEACON_ENABLE_HISTORY_WORKER", "sync_historical_catalog", history),
            (run_cisco_source_worker, "BEACON_ENABLE_CISCO_WORKER", "sync_cycle", cisco),
        ):
            monkeypatch.setenv(flag, "1")
            monkeypatch.setattr(worker, "engine_from_env", lambda: source)
            monkeypatch.setattr(worker, method, call)
        monkeypatch.setattr(run_fortinet_history_worker, "record_fortinet_history", Mock())
        monkeypatch.setattr(run_cisco_source_worker, "refresh_asa_lifecycle", lifecycle)
        monkeypatch.setattr(run_cisco_source_worker, "refresh_meraki_lifecycle", meraki_lifecycle)
        monkeypatch.setattr(run_msrc_source_worker, "consume", msrc)
        monkeypatch.setattr(run_msrc_source_worker, "automatic_cycle", Mock())
        for enabled in (False, True):
            if enabled:
                with owner.begin() as conn:
                    conn.execute(text("UPDATE native_vendor_modules SET enabled=true"))
                    conn.execute(text("UPDATE source_history_settings SET years=1"))
            for worker, opts in (
                (run_fortinet_source_worker, []),
                (run_fortinet_history_worker, []),
                (run_cisco_source_worker, ["--supported-families", "--include-history"]),
            ):
                monkeypatch.setattr(sys, "argv", ["worker", str(tmp_path), "--once", *opts])
                assert worker.main() == 0
            assert run_msrc_source_worker.step(source) is enabled
            for call in (current, history, cisco, lifecycle, meraki_lifecycle, msrc):
                assert call.call_count == int(enabled)
        from datetime import UTC, datetime
        assert history.call_args.kwargs["cutoff"].year == datetime.now(UTC).year
        assert cisco.call_args.kwargs["history_years"] == 1
        # ASA lifecycle uses the authoritative product selection and explicit
        # offline availability, independently of prior retained lifecycle rows.
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['ios_xe'] "
                              "WHERE vendor='cisco'"))
        monkeypatch.setattr(sys, "argv", ["worker", str(tmp_path), "--once",
                                        "--supported-families", "--include-history"])
        assert run_cisco_source_worker.main() == 0
        assert lifecycle.call_count == 1
        assert meraki_lifecycle.call_count == 1
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['meraki_mr'] "
                              "WHERE vendor='cisco'"))
        assert run_cisco_source_worker.main() == 0
        assert meraki_lifecycle.call_count == 2
        assert meraki_lifecycle.call_args.args[0] == frozenset({"meraki_mr"})
        assert lifecycle.call_count == 1
        with owner.begin() as conn:
            conn.execute(text("UPDATE vendor_product_settings SET products=ARRAY['asa'] "
                              "WHERE vendor='cisco'"))
        monkeypatch.setenv("BEACON_VENDOR_MODULES_NATIVE_AVAILABLE", "0")
        assert run_cisco_source_worker.main() == 0
        assert lifecycle.call_count == 1
        assert meraki_lifecycle.call_count == 2
    finally:
        with owner.begin() as conn:
            conn.execute(text("UPDATE native_vendor_modules SET enabled=true"))
            conn.execute(text("UPDATE source_history_settings SET years=NULL"))
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0"))
        source.dispose()
        owner.dispose()


def test_hybrid_nine_modules_authenticated_and_native_evidence_retained(
    tenant_context, monkeypatch, tmp_path,  # noqa: F811
):
    source_url = os.environ.get("BEACON_SOURCE_DATABASE_URL")
    if os.environ.get("BEACON_TEST_PUBLIC_CATALOG") != "1" or not source_url:
        pytest.skip("isolated catalog lab not configured")
    owner, _, tenant, other_tenant, operator, _ = tenant_context
    source = create_engine(source_url)
    member = uuid4()
    member_name = f"synthetic-view-{member.hex}"
    config = LocalAuthSettings(
        ORIGIN,
        "synthetic-native-module-session-key",
        "operator-native-modules",
        hash_password(PASSWORD),
        operator.id,
        tenant,
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], config, True)
    monkeypatch.setenv("BEACON_VENDOR_MODULES_ARCHIVE", "1")
    monkeypatch.delenv("BEACON_CVE_LIST_LAB", raising=False)
    monkeypatch.setenv("BEACON_RUNTIME_VENDOR_MODULES_DIR", str(tmp_path))
    try:
        with owner.begin() as conn:
            conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
            from datetime import UTC, datetime

            from beacon.db import Asset, Site

            site = uuid4()
            conn.execute(insert(Site).values(tenant_id=other_tenant, id=site, name="Synthetic product site"))
            for hostname, product in (("synthetic-excluded.example", "ios_xe"),
                                      ("synthetic-unrecognized.example", "unknown future product")):
                conn.execute(insert(Asset).values(tenant_id=other_tenant, id=uuid4(), site_id=site,
                    hostname=hostname, vendor="cisco", product=product, version="1.0",
                    last_verified_at=datetime.now(UTC)))
            conn.execute(
                insert(ManagedLocalAccount).values(
                    principal_id=member,
                    username=member_name,
                    password_hash=config.password_hash,
                    roles=["viewer"],
                )
            )
            conn.execute(text("UPDATE native_vendor_modules SET enabled=true"))
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
            for vendor in sorted(NATIVE):
                conn.execute(insert(Advisory).values(vendor=vendor, vendor_advisory_id=f"synthetic-{vendor}"))
                conn.execute(
                    insert(AdvisoryRevision).values(
                        vendor=vendor,
                        vendor_advisory_id=f"synthetic-{vendor}",
                        content_sha256="a" * 64,
                        source_url=f"https://example.test/{vendor}",
                        raw_evidence=b"synthetic",
                        parse_status="INCOMPLETE",
                        issues=[],
                    )
                )

        def browser() -> TestClient:
            return TestClient(create_production_app(settings), base_url=ORIGIN)

        def signin(client, username):
            result = client.post(
                "/auth/local/login",
                headers={"Origin": ORIGIN},
                json={"username": username, "password": PASSWORD},
            )
            assert result.status_code == 204
            return {"Origin": ORIGIN, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}

        path = "/api/vendor-modules"
        with browser() as admin, browser() as viewer, browser() as unsigned:
            admin_csrf = signin(admin, config.username)
            viewer_csrf = signin(viewer, member_name)
            assert unsigned.get(path).status_code == 403
            rows = admin.get(path).json()["items"]
            assert {r["vendor"] for r in rows} == NATIVE | PUBLIC
            assert all(r["enabled"] and r["retained"] == 1 for r in rows if r["source_kind"] == "native")
            assert not viewer.get(path).json()["can_manage"]
            products_by_vendor = {
                row["vendor"]: {entry["id"]: entry for entry in row["products"]} for row in rows
            }
            assert products_by_vendor["cisco"]["asa"]["catalog_kind"] == "firmware"
            assert products_by_vendor["cisco"]["ios_xe"]["catalog_kind"] == "firmware"
            assert products_by_vendor["cisco"]["ios"]["catalog"] is False
            assert products_by_vendor["ubiquiti"]["unifi network application"]["catalog_kind"] == "software"
            assert all(not entry["catalog"] for entry in products_by_vendor["microsoft"].values())
            assert products_by_vendor["hpe"]["aos-cx"]["catalog"] is False
            assert products_by_vendor["mikrotik"]["routeros"]["catalog_kind"] == "firmware"
            assert products_by_vendor["netgate"]["pfsense ce"]["catalog_kind"] == "software"
            direct = [row for row in rows if row["source_kind"] == "direct"]
            assert {row["vendor"] for row in direct} == {"hpe", "netgate"}
            assert all(not row["ready"] and not row["enabled"] for row in direct)
            assert admin.put(path + "/netgate/products", headers=admin_csrf,
                             json={"products": ["pfsense plus"]}).status_code == 200
            assert admin.put(path + "/netgate/products", headers=admin_csrf,
                             json={"products": None}).status_code == 200
            product_path = path + "/cisco/products"
            # Saving an unchanged All selection no longer opts in or increments the cursor.
            assert admin.put(product_path, headers=admin_csrf, json={"products": None}).status_code == 200
            cisco = next(row for row in admin.get(path).json()["items"] if row["vendor"] == "cisco")
            assert cisco["product_generation"] == 0
            assert viewer.put(product_path, headers=viewer_csrf,
                              json={"products": ["asa"]}).status_code == 403
            assert admin.put(product_path, json={"products": ["asa"]}).status_code == 403
            assert admin.put(product_path, headers=admin_csrf, json={"products": ["fake"]}).status_code == 422
            assert admin.put(product_path, headers=admin_csrf, json={"products": ["asa"]}).json() == {
                "selected_products": ["asa"]}
            selection = next(row for row in admin.get(path).json()["items"] if row["vendor"] == "cisco")
            assert selection["selected_products"] == ["asa"] and selection["product_generation"] == 1
            assert selection["excluded_inventory"] == selection["unrecognized_inventory"] == 1
            view_row = next(row for row in viewer.get(path).json()["items"] if row["vendor"] == "cisco")
            assert view_row["excluded_inventory"] == view_row["unrecognized_inventory"] == 0
            detailed = admin.get("/api/context?source_details=true").json()["source_details_by_vendor"]
            assert set(detailed) == NATIVE | PUBLIC | {"cvelist"}
            assert admin.put(product_path, headers=admin_csrf, json={"products": None}).status_code == 200

            history_path = "/api/sources/history"
            assert unsigned.get(history_path).status_code == 403
            assert not viewer.get(history_path).json()["can_manage"]
            assert viewer.put(history_path + "/1", headers=viewer_csrf).status_code == 403
            assert admin.put(history_path + "/1").status_code == 403
            assert admin.put(history_path + "/0", headers=admin_csrf).status_code == 422
            assert admin.put(history_path + "/1", headers=admin_csrf).json()["years"] == 1
            assert viewer.get(history_path).json()["years"] == 1
            assert admin.get("/api/context").json()["fortinet_history_years"] == 1
            with source.begin() as conn:
                assert conn.scalar(text("SELECT years FROM source_history_settings")) == 1
                assert not conn.scalar(text(
                    "SELECT has_column_privilege(current_user,'source_history_settings','years','UPDATE')"
                ))
            assert admin.get("/api/sources/msrc").json()["automatic_enabled"]

            for vendor in sorted(NATIVE | PUBLIC):
                assert viewer.put(f"{path}/{vendor}/disabled", headers=viewer_csrf).status_code == 403
                assert admin.put(f"{path}/{vendor}/disabled").status_code == 403
                assert admin.put(f"{path}/{vendor}/disabled", headers=admin_csrf).json() == {"enabled": False}
            assert admin.put(f"{path}/extreme/enabled", headers=admin_csrf).status_code == 404
            rows = admin.get(path).json()["items"]
            assert all(not row["enabled"] for row in rows)
            health = admin.get("/api/context").json()["source_health_by_vendor"]
            assert not health["fortinet"]["module_enabled"] and not health["cisco"]["module_enabled"]
            assert health["cvelist"]["enabled_modules"] == 0
            assert admin.get("/api/sources/msrc").json()["module_paused"]
            assert not admin.get("/api/sources/msrc").json()["automatic_enabled"]
            assert admin.post("/api/sources/msrc?month=2026-01", headers=admin_csrf).status_code == 409
            assert all(not native_enabled(source, vendor) for vendor in NATIVE)
            publish(owner, tmp_path)
            assert all(not projected_enabled(vendor) for vendor in NATIVE)
            assert sync_pending(source, tmp_path / "unavailable.zip", allowed=ARCHIVE) is False
            # Re-enable one new vendor. Even an old lab selection for Fortinet
            # is ignored by the hybrid importer, and native bytes stay intact.
            with owner.begin() as conn:
                conn.execute(text("UPDATE cve_selection SET enabled=true WHERE vendor='fortinet'"))
            cve_ids = ("CVE-2026-989980", "CVE-2026-989981")
            archive = tmp_path / "cves.zip"
            with ZipFile(archive, "w") as archive_file:
                for cve, vendor, product in zip(
                    cve_ids, ("Palo Alto Networks", "Fortinet"), ("PAN-OS", "FortiOS")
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
                                "title": "Synthetic hybrid module test",
                                "affected": [
                                    {
                                        "vendor": vendor,
                                        "product": product,
                                        "versions": [
                                            {"version": "0", "lessThan": "1.0", "status": "affected"}
                                        ],
                                    }
                                ],
                            }
                        },
                    }
                    archive_file.writestr(f"cves/2026/989xxx/{cve}.json", json.dumps(record))
            assert admin.put(f"{path}/palo_alto/enabled", headers=admin_csrf).json() == {"enabled": True}
            assert check_db(source, vendors=ARCHIVE, collect_existing=False) == set()
            assert sync_pending(source, archive, allowed=ARCHIVE)
            assert admin.put(f"{path}/fortinet/enabled", headers=admin_csrf).json() == {"enabled": True}
            assert native_enabled(source, "fortinet") and projected_enabled("fortinet")
            from beacon.vendor_modules import projected_product_enabled, projected_product_generation
            from tools.run_fortios_catalog import poll

            assert projected_product_generation("fortinet", "fortimanager") == 0
            assert projected_product_generation("cisco", "asa") is None
            refresh = Mock()
            worker_dir = tmp_path / "fortimanager"
            worker_dir.mkdir()
            (worker_dir / "state.json").write_text(json.dumps({"enabled": False, "operator_override": False}))
            def stop(_seconds):
                raise StopIteration

            with pytest.raises(StopIteration):
                poll(worker_dir, refresh, sleep=stop, clock=lambda: 100,
                     enabled_by_default=False,
                     module_enabled=lambda: projected_product_enabled("fortinet", "fortimanager"),
                     product_generation=lambda: projected_product_generation("fortinet", "fortimanager"))
            refresh.assert_called_once()
            assert json.loads((worker_dir / "state.json").read_text())["operator_override"] is False
            # An idempotent enable request must not increment generation again.
            assert admin.put(f"{path}/fortinet/enabled", headers=admin_csrf).json() == {"enabled": True}
            assert projected_product_generation("fortinet", "fortimanager") == 0
            with owner.begin() as conn:
                retained = conn.execute(
                    text("SELECT vendor,vendor_advisory_id,raw_evidence FROM advisory_revisions")
                ).all()
                assert {(v, i) for v, i, _ in retained} == {(v, f"synthetic-{v}") for v in NATIVE} | {
                    ("palo_alto", cve_ids[0])
                }
                assert all(bytes(raw) == b"synthetic" for vendor, _, raw in retained if vendor in NATIVE)
                actions = conn.execute(text(
                    "SELECT action FROM audit_events WHERE action LIKE 'VENDOR_MODULE_%'"
                )).scalars().all()
                assert actions.count("VENDOR_MODULE_ENABLED") == 2
                assert actions.count("VENDOR_MODULE_DISABLED") == 3
                assert conn.scalar(text(
                    "SELECT count(*) FROM audit_events WHERE action='ADVISORY_HISTORY_CHANGED'"
                )) == 1
    finally:
        with owner.begin() as conn:
            conn.execute(text("UPDATE native_vendor_modules SET enabled=true"))
            conn.execute(text("UPDATE cve_selection SET enabled=false,ready=false"))
            conn.execute(text("UPDATE source_history_settings SET years=NULL"))
            conn.execute(text("UPDATE vendor_product_settings SET products=NULL,generation=0"))
        source.dispose()
