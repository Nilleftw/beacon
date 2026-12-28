"""MSRC catalog/checkpoint regression using real, disposable PostgreSQL."""
# Imported fixture is resolved by pytest via parameter names.
# ruff: noqa: F811

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text, update
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.db import Asset
from beacon.findings import list_findings
from beacon.inventory import AssetInput, create_asset, create_site
from beacon.jobs import process_one, reconcile_tenant
from beacon.workflow import WorkflowChange, WorkflowConflict, change_workflow

pytestmark = pytest.mark.integration


def test_msrc_catalog_correction_rechecks_fixed_findings_and_never_treats_stale_as_safe(tenant_context):
    from beacon.advisory_status import CatalogIndices, advisory_status
    from beacon.inventory import list_asset_page
    from beacon.msrc import log, store

    owner, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    cve = "CVE-2025-99998"
    month = "2025-Mar"
    product = "11923"
    record = {
        "month": month, "cve": cve, "title": "Synthetic Windows kernel advisory",
        "components": ["Windows Kernel"], "published": "2025-03-11T00:00:00",
        "updated": "2025-03-11T00:00:00", "revision": "1",
        "products": {product: {
            "names": ["Windows Server 2022"], "statuses": ["Known Affected"],
            "severity": ["Important"], "scores": [],
            "fixes": [{"Description": "9999999", "FixedBuild": "10.0.20348.200",
                       "SubType": "Security Update", "URL": None}],
        }},
    }
    releases = {"20348.100": ("2025-02-11", "KB9999998"), "20348.200": ("2025-03-11", "KB9999999")}
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM ingestion_runs WHERE source = 'MSRC'"))
        assert store(conn, month, {cve: record}, releases) == 1
    # Display normalization is independent of the immutable MSRC document ID.
    import json
    import os

    from fastapi.testclient import TestClient

    from beacon.api import ApiSettings, create_app

    settings = ApiSettings(
        "development", True, os.environ["BEACON_APP_DATABASE_URL"], tenant_a, principal_a.id,
    )
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/advisories", params={"area": "servers"})
        assert response.status_code == 200
        item = next(row for row in response.json()["items"] if row["advisory_id"] == cve)
        assert item["vendor_summary"] == "MSRC 2025-03 · Windows Kernel"
    with owner.connect() as conn:
        raw = conn.scalar(text(
            "SELECT raw_evidence FROM advisory_revisions WHERE vendor='microsoft' AND vendor_advisory_id=:id"
        ), {"id": cve})
        assert json.loads(raw)["month"] == month

    site = create_site(app, principal_a, tenant_a, "Synthetic Windows Lab")
    fixed_id = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "fixed.example", "microsoft", product, "20348.200", "x64 LTSC", "Standard",
    ))
    old_id = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "affected.example", "microsoft", product, "20348.100", "x64 LTSC", "Standard",
    ))
    site_b = create_site(app, principal_b, tenant_b, "Synthetic other tenant")
    other_id = create_asset(app, principal_b, tenant_b, AssetInput(
        site_b, "other.example", "microsoft", product, "20348.200", "x64 LTSC", "Standard",
    ))
    for customer, principal, count in ((tenant_a, principal_a, 2), (tenant_b, principal_b, 1)):
        for _ in range(count):
            assert process_one(app, principal, customer)["status"] == "DONE"

    def findings(principal=principal_a, tenant=tenant_a):
        return {r["asset_id"]: r for r in list_findings(app, principal, tenant, servers=True)}

    initial = findings()
    assert initial[fixed_id]["match_state"] == "NOT_AFFECTED"
    assert initial[fixed_id]["fixed_build"] == "20348.200"
    assert not initial[fixed_id]["evaluation_stale"]
    assert initial[old_id]["match_state"] == "AFFECTED"
    assert set(initial) == {fixed_id, old_id}
    assert set(findings(principal_b, tenant_b)) == {other_id}
    assert list_findings(app, viewer_a, tenant_a, servers=False) == []

    # No advisory revision change, just a new release unrelated to either assessment.
    with owner.begin() as conn:
        assert store(conn, month, {cve: record},
                     {**releases, "20348.300": ("2025-04-08", "KB1000000")}) == 0
    assert all(not row["evaluation_stale"] for row in findings().values())
    assert reconcile_tenant(app, principal_a, tenant_a) == 0

    # Microsoft corrects the documented KB; neither prior positive nor prior fixed
    # verdict is current until reassessment. No change to the primary CVRF document.
    corrected = {**releases, "20348.200": ("2025-03-11", "KB1000001")}
    with owner.begin() as conn:
        assert store(conn, month, {cve: record}, corrected) == 0
    stale = findings()
    assert all(row["evaluation_stale"] for row in stale.values())
    assert "fixed_build" not in stale[fixed_id]
    assert stale[fixed_id]["workflow_state"] == "RECHECK_PENDING"
    assert stale[fixed_id]["latest_revision_sha256"] == initial[fixed_id]["latest_revision_sha256"]
    assert findings(principal_b, tenant_b)[other_id]["evaluation_stale"]
    page = list_asset_page(app, principal_a, tenant_a, servers=True)
    assert all(asset["assessment"]["pending_recheck"] == 1 for asset in page["items"])
    summary = advisory_status(app, principal_a, None, CatalogIndices(), servers=True)
    assert summary["items"][0]["pending_recheck"] == 2
    old = initial[old_id]
    with pytest.raises(WorkflowConflict):
        change_workflow(app, principal_a, tenant_a, old_id, "microsoft", cve, WorkflowChange(
            "RESOLVED", "Obsolete evidence", None, old["latest_revision_sha256"],
            old["latest_asset_fingerprint"],
        ))
    assert reconcile_tenant(app, principal_a, tenant_a) == 2
    for _ in range(2):
        assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    final = findings()
    assert all(row["match_state"] == "UNKNOWN" for row in final.values())
    assert all(not row["evaluation_stale"] for row in final.values())
    with owner.begin() as conn:
        # A failed monthly refresh is retained and does not invent a safe verdict.
        log(conn, month, 0, 0, error="SyntheticFailure")
    assert all(row["evaluation_stale"] for row in findings().values())
    with owner.begin() as conn:
        store(conn, month, {cve: record}, releases)
        conn.execute(update(Asset).where(Asset.id == fixed_id).values(
            last_verified_at=datetime.now(UTC) - timedelta(days=8),
        ))
    assert reconcile_tenant(app, principal_a, tenant_a) == 2
    for _ in range(2):
        assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    assert findings()[fixed_id]["evaluation_stale"]
    assert findings()[fixed_id]["windows_stale_reason"] == "Verify current installed build"
    assert not findings()[old_id]["evaluation_stale"]


def test_msrc_automatic_checkpoint_restart_failure_isolation_and_fresh_history(tenant_context, monkeypatch):
    from beacon import msrc

    owner, app, _, _, _, _ = tenant_context
    now = datetime.now(UTC)
    month = now.strftime("%Y-%b")
    previous = (now.replace(day=1) - timedelta(days=1)).strftime("%Y-%b")
    old_cve = "CVE-2025-99993"
    new_cve = "CVE-2025-99994"
    index = {month: "2025-03-11T00:00:00+00:00", previous: "2025-02-11T00:00:00+00:00"}
    rows = {"20348.100": ("2025-01-11", "KB9999998"), "20348.200": ("2025-02-11", "KB9999999")}
    seen = []
    calls = []

    def synthetic_record(selected, cve, stamp):
        return {
            "month": selected, "cve": cve, "title": "Synthetic Windows advisory",
            "components": ["Windows Kernel"], "published": stamp, "updated": stamp, "revision": "1",
            "products": {"11923": {
                "names": ["Windows Server 2022"], "statuses": ["Known Affected"],
                "severity": ["Important"], "scores": [], "fixes": [],
            }},
        }

    def discover(engine):
        calls.append("index")
        with engine.begin() as conn:
            msrc.log(conn, "INDEX", len(index), 0, rows, index=dict(index))
        return dict(index), rows

    def sync(engine, selected, found, releases, *, live_publication=False, allow_new=True):
        seen.append(selected)
        assert selected in found
        if selected == month and seen.count(month) == 1:
            with engine.begin() as conn:
                msrc.log(conn, month, 0, 0, error="SyntheticFailure")
            raise ValueError("Synthetic")
        cve = new_cve if selected == month else old_cve
        with engine.begin() as conn:
            return msrc.store(
                conn, selected, {cve: synthetic_record(selected, cve, found[selected])}, releases,
                live_publication=live_publication, allow_new=allow_new,
            )

    monkeypatch.setattr(msrc, "discover", discover)
    monkeypatch.setattr(msrc, "sync_discovered", sync)
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM ingestion_runs WHERE source='MSRC'"))
        conn.execute(text("UPDATE native_vendor_modules SET enabled=false WHERE vendor='microsoft'"))
    try:
        # Newly installed: disabled, not even an index request.
        assert not msrc.automatic_cycle(owner)
        assert calls == []
        with owner.begin() as conn:
            conn.execute(text("UPDATE native_vendor_modules SET enabled=true WHERE vendor='microsoft'"))
        assert msrc.automatic_cycle(owner)  # Current month failed.
        assert msrc.automatic_cycle(owner)  # Restart reads persisted index; moves to previous month.
        assert seen == [month, previous]
        assert calls == ["index"]
        with app.begin() as conn:
            assert msrc.fresh_cves(conn) == {old_cve}
            assert msrc.coverage_status(conn) == (1, 2)
        assert not msrc.automatic_cycle(owner)
        # A parser upgrade refreshes a still-fresh index exactly once.
        with owner.begin() as conn:
            conn.execute(text("UPDATE ingestion_runs SET coverage_details=coverage_details"
                              "-'catalog_revision' "
                              "WHERE source='MSRC' AND coverage_details->>'month'='INDEX'"))
        assert not msrc.automatic_cycle(owner)
        assert calls == ["index", "index"]
        assert not msrc.automatic_cycle(owner)
        assert calls == ["index", "index"]
        # Month itself is old, but the current index confirms exact revision.
        with owner.begin() as conn:
            conn.execute(text(
                "UPDATE ingestion_runs SET completed_at=now()-interval '30 days' "
                "WHERE source='MSRC' AND coverage_details->>'month'=:month"
            ), {"month": previous})
        with app.begin() as conn:
            assert msrc.fresh_cves(conn) == {old_cve}
        # Index announces a revision: prior evidence is stale immediately, even before download.
        index[previous] = "2025-03-12T00:00:00+00:00"
        with owner.begin() as conn:
            msrc.log(conn, "INDEX", len(index), 0, rows, index=index)
        with app.begin() as conn:
            assert msrc.fresh_cves(conn) == set()
        assert msrc.automatic_cycle(owner)
        assert seen == [month, previous, previous]
        with app.begin() as conn:
            assert msrc.fresh_cves(conn) == {old_cve}
        # An index failure makes coverage unverified rather than silently fixed; retain checkpoints.
        with owner.begin() as conn:
            msrc.log(conn, "INDEX", 0, 0, error="SyntheticIndexFailure")
        with app.begin() as conn:
            assert msrc.fresh_cves(conn) == set()
        assert not msrc.automatic_cycle(owner)
        assert calls == ["index", "index"]
    finally:
        with owner.begin() as conn:
            conn.execute(text("UPDATE native_vendor_modules SET enabled=false WHERE vendor='microsoft'"))


def test_msrc_manual_queue_lease_and_crash_recovery(tenant_context, monkeypatch):
    from tools import run_msrc_source_worker as worker

    owner, app, _, _, _, _ = tenant_context
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM msrc_requests"))
        conn.execute(text("UPDATE native_vendor_modules SET enabled=true WHERE vendor='microsoft'"))
        conn.execute(text(
            "INSERT INTO msrc_requests(month, lease_id, lease_until) "
            "VALUES ('2025-Mar', gen_random_uuid(), now() - interval '1 minute')"
        ))
    seen = []

    def sync(engine, month):
        with engine.begin() as conn:
            active = conn.scalar(text("SELECT lease_until > now() FROM msrc_requests"))
            assert active
            assert not worker.consume(engine)
            seen.append(month)
        raise ValueError("Synthetic rejection")

    monkeypatch.setattr(worker, "sync", sync)
    assert worker.step(owner, auto=False)
    assert seen == ["2025-Mar"]
    assert not worker.step(owner, auto=False)
    with app.begin() as conn:
        assert conn.scalar(text("SELECT count(*) FROM msrc_requests")) == 0


def test_msrc_document_revision_does_not_replace_unchanged_cve_and_cross_month_is_safe(tenant_context):
    from beacon.msrc import store

    owner, app, tenant, _, principal, _ = tenant_context
    cve = "CVE-2025-99992"
    record = {
        "month": "2025-Mar", "cve": cve, "title": "Synthetic Windows advisory",
        "components": ["Windows Kernel"], "published": "2025-03-11T00:00:00Z",
        "updated": "2025-03-11T00:00:00Z", "revision": "1", "vulnerability_revision": True,
        "document_updated": "2025-03-11T00:00:00Z",
        "products": {"11923": {
            "names": ["Windows Server 2022"], "statuses": ["Known Affected"],
            "severity": ["Important"], "scores": [],
            "fixes": [{"Description": "9999999", "FixedBuild": "10.0.20348.200",
                       "SubType": "Security Update", "URL": None}],
        }},
    }
    releases = {"20348.200": ("2025-03-11", "KB9999999")}
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM ingestion_runs WHERE source = 'MSRC'"))
        assert store(conn, record["month"], {cve: record}, releases) == 1
        updated = {**record, "document_updated": "2025-04-08T00:00:00Z"}
        assert store(conn, record["month"], {cve: updated}, releases) == 0
    site = create_site(app, principal, tenant, "Synthetic Windows Lab", "LAB001")
    asset = create_asset(app, principal, tenant, AssetInput(
        site, "fixed.example", "microsoft", "11923", "20348.200", "x64 LTSC", "Standard",
    ))
    assert process_one(app, principal, tenant)["status"] == "DONE"
    assert list_findings(app, principal, tenant, servers=True)[0]["match_state"] == "NOT_AFFECTED"
    # Preserve the ambiguous CVE and import unrelated entries, instead of
    # rejecting all CVEs or choosing one month's evidence as the winner.
    other_month = {**record, "month": "2025-Apr", "document_updated": "2025-04-08T00:00:00Z"}
    unrelated = {**other_month, "cve": "CVE-2025-99991"}
    with owner.begin() as conn:
        assert store(conn, "2025-Apr", {cve: other_month, unrelated["cve"]: unrelated}, releases) == 2
    assert list_findings(app, principal, tenant, servers=True)[0]["evaluation_stale"]
    assert reconcile_tenant(app, principal, tenant) == 2
    for _ in range(2):
        assert process_one(app, principal, tenant)["status"] == "DONE"
    outcomes = {r["vendor_advisory_id"]: r for r in list_findings(app, principal, tenant, servers=True)}
    assert outcomes[cve]["match_state"] == "UNKNOWN"
    assert outcomes[unrelated["cve"]]["match_state"] == "NOT_AFFECTED"
    assert outcomes[cve]["asset_id"] == asset


def test_windows_status_groups_only_equivalent_evidence(tenant_context):
    import json
    from pathlib import Path

    from beacon.advisory_status import CatalogIndices, advisory_status
    from beacon.kev import KEV_URL
    from beacon.kev_db import import_kev
    from beacon.msrc import store
    from beacon.server_updates import server_updates

    owner, app, tenant, other_tenant, principal, (_, viewer) = tenant_context
    unknown, affected, fixed = ("CVE-2025-91001", "CVE-2025-91002", "CVE-2025-91003")
    releases = {"20348.100": ("2025-02-11", "KB9999998"), "20348.200": ("2025-03-11", "KB9999999")}

    def record(cve):
        build = "20348.100" if cve == fixed else "20348.200"
        return {
            "month": "2025-Mar", "cve": cve, "title": "Synthetic Windows advisory",
            "components": ["Windows TCP/IP" if cve == unknown else "Windows Kernel"],
            "published": "2025-03-11T00:00:00", "updated": "2025-03-11T00:00:00", "revision": "1",
            "products": {"11923": {
                "names": ["Windows Server 2022"], "statuses": ["Known Affected"],
                "severity": ["Important"], "scores": [],
                "fixes": [{"Description": releases[build][1][2:], "FixedBuild": "10.0." + build,
                           "SubType": "Security Update", "URL": None}],
            }},
        }

    with owner.begin() as conn:
        conn.execute(text("DELETE FROM ingestion_runs WHERE source = 'MSRC'"))
        store(conn, "2025-Mar", {key: record(key) for key in (unknown, affected, fixed)}, releases)
    site = create_site(app, principal, tenant, "Synthetic Windows Lab", "LAB001")
    assets = [create_asset(app, principal, tenant, AssetInput(
        site, f"server-{i}.example", "microsoft", "11923", "20348.100", "x64 LTSC", "Standard",
    )) for i in range(4)]
    for _ in range(12):
        assert process_one(app, principal, tenant)["status"] == "DONE"

    def status(team=None):
        rows = advisory_status(app, principal, team, CatalogIndices(), servers=True)["items"]
        return {row["advisory_id"]: row for row in rows}

    catalog = json.loads((Path(__file__).parents[1] / "fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = affected
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    before = status()
    assert before[unknown]["unresolved_assets"] == 4
    assert before[fixed]["verified_fixed_assets"] == 4
    assert before[affected]["open_decisions"] == 4
    assert status("Other team") == {}

    queue = server_updates(app, viewer, 2, 0, team=None)
    assert queue["total"] == 4
    assert {row["kb"] for row in queue["items"]} == {"KB9999999"}
    assert {row["site_code"] for row in queue["items"]} == {"LAB001"}
    assert server_updates(app, viewer, 2, 0, team=None, search="lab001")["total"] == 4
    assert all(row["affected"] == row["needs_review"] == 1 for row in queue["items"])
    assert server_updates(app, viewer, 2, 0, team="Other team")["total"] == 0
    assert server_updates(app, viewer, 2, 0, team=None, search="kB9999999")["total"] == 4
    assert server_updates(app, viewer, 2, 0, team=None, search="server-2")["total"] == 1
    members = server_updates(
        app, viewer, 1, 0, team=None, fixed_workspace=tenant,
        asset_id=assets[0], selected=("KB9999999", "20348.200"),
    )
    assert members["total"] == 2
    assert members["items"][0]["cve"] == unknown
    assert members["items"][0]["status"] == "needs_review"
    next_member = server_updates(
        app, viewer, 1, 1, team=None, fixed_workspace=tenant,
        asset_id=assets[0], selected=("KB9999999", "20348.200"),
    )["items"][0]
    assert next_member["cve"] == affected
    assert next_member["status"] == "affected"
    import os

    from fastapi.testclient import TestClient

    from beacon.api import ApiSettings, create_app

    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"], tenant, viewer.id)
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/server-updates").status_code == 404
        response = client.get("/api/server-updates", params={"area": "servers", "limit": 1})
        assert response.status_code == 200 and response.json()["total"] == 4
        detail = {
            "area": "servers", "workspace_id": str(tenant), "asset_id": str(assets[0]),
            "kb": "KB9999999", "fixed_build": "20348.200", "limit": 1,
        }
        response = client.get("/api/server-updates", params=detail)
        assert response.status_code == 200 and response.json()["items"][0]["cve"] == unknown
        assert client.get("/api/server-updates", params={**detail, "kb": "KB9999998"}).status_code == 404
        response = client.get("/api/server-updates", params={**detail, "workspace_id": str(other_tenant)})
        assert response.status_code == 403
    with pytest.raises(PermissionError):
        server_updates(app, viewer, 1, 0, team=None, fixed_workspace=other_tenant,
                       asset_id=assets[0], selected=("KB9999999", "20348.200"))
    entry = next(r for r in list_findings(app, principal, tenant, servers=True)
                 if r["asset_id"] == assets[0] and r["vendor_advisory_id"] == affected)
    change_workflow(app, principal, tenant, assets[0], "microsoft", affected, WorkflowChange(
        "RESOLVED", "Synthetic closure", None, entry["latest_revision_sha256"],
        entry["latest_asset_fingerprint"],
    ))
    with owner.begin() as conn:
        for index, days in ((2, -8), (3, 1)):
            conn.execute(update(Asset).where(Asset.id == assets[index]).values(
                last_verified_at=datetime.now(UTC) + timedelta(days=days),
            ))
        conn.execute(text("DELETE FROM advisory_product_scopes WHERE vendor_advisory_id=:id"),
                     {"id": unknown})
    after = status()
    assert all(row["pending_recheck"] == 2 for row in after.values())
    assert after[affected]["open_kev_cves"] == [affected]
    assert after[unknown]["open_kev_cves"] == []
    assert after[unknown]["unresolved_assets"] == 2
    assert after[fixed]["verified_fixed_assets"] == 2
    assert after[affected]["open_decisions"] == after[affected]["completed_decisions"] == 1
    after_groups = server_updates(app, viewer, 10, 0, team=None)["items"]
    assert len(after_groups) == 4
    assert sorted(row["reassessment_pending"] for row in after_groups) == [0, 0, 3, 3]
    assert {row["asset_id"] for row in after_groups if row["kb"] is None} == set(assets[2:])
    assert next(row for row in after_groups if row["asset_id"] == assets[0])["affected"] == 0
    # Current revision scope supersedes the product index on the assessed revision.
    revised = record(unknown)
    revised["products"] = {"11924": revised["products"]["11923"]}
    with owner.begin() as conn:
        store(conn, "2025-Mar", {unknown: revised}, releases)
    assert unknown not in status()


def test_windows_catalog_large_pages_are_bounded_and_impact_free(tenant_context):
    import os

    from fastapi.testclient import TestClient

    from beacon.api import ApiSettings, create_app
    from beacon.msrc import store

    owner, _, tenant, _, principal, _ = tenant_context
    keys = [f"CVE-2025-{10000 + n}" for n in range(501)]
    docs = {key: {
        "month": "2025-Mar", "cve": key, "title": key, "components": ["Windows Kernel"],
        "published": "2025-03-11T00:00:00", "updated": "2025-03-11T00:00:00", "revision": "1",
        "products": {"11923": {"names": ["Windows Server 2022"], "statuses": ["Known Affected"],
                               "severity": ["Important"], "scores": [], "fixes": []}},
    } for key in reversed(keys)}
    with owner.begin() as conn:
        store(conn, "2025-Mar", docs, {})
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant, principal.id)
    with TestClient(create_app(settings)) as client:
        path = "/api/advisories?area=servers&include_asset_impact=false"
        first = client.get(path + "&limit=500").json()
        last = client.get(path + "&limit=500&offset=500").json()
        assert first["has_more"] and not last["has_more"]
        assert [row["advisory_id"] for row in first["items"] + last["items"]] == keys
        assert all("raw_evidence" not in row and "asset_impact" not in row for row in first["items"])
        assert client.get(path + "&limit=501").status_code == 422
        assert client.get("/api/advisories?area=servers&limit=51").status_code == 422
        assert client.get("/api/advisories?include_asset_impact=false&limit=51").status_code == 422


def test_windows_matcher_upgrade_requeues_in_pages_and_preserves_history(tenant_context, monkeypatch):
    from beacon import jobs, windows
    from beacon.advisory_status import CatalogIndices, advisory_status
    from beacon.msrc import store

    owner, app, tenant, _, principal, _ = tenant_context
    cve = "CVE-2025-99997"
    fix = {"Description": "9999999", "FixedBuild": "10.0.20348.200",
           "SubType": "Security Update", "URL": None}
    record = {
        "month": "2025-Mar", "cve": cve, "title": "Synthetic optional role",
        "components": ["Role: DNS Server"], "published": "2025-03-11T00:00:00",
        "updated": "2025-03-11T00:00:00", "revision": "1",
        "products": {"11923": {
            "names": ["Windows Server 2022"], "statuses": ["Known Affected"],
            "severity": ["Important"], "scores": [], "fixes": [fix, fix],
        }},
    }
    releases = {"20348.100": ("2025-02-11", "KB9999998"), "20348.200": ("2025-03-11", "KB9999999")}
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM ingestion_runs WHERE source = 'MSRC'"))
        store(conn, "2025-Mar", {cve: record}, releases)
    site = create_site(app, principal, tenant, "Synthetic upgrade")
    for i in range(4):
        create_asset(app, principal, tenant, AssetInput(
            site, f"server{i}.example", "microsoft", "11923", f"20348.{100 if i % 2 else 200}",
            "x64 LTSC", "Standard",
        ))

    def rows():
        return list_findings(app, principal, tenant, servers=True)

    def drain():
        for _ in range(4):
            assert process_one(app, principal, tenant)["status"] == "DONE"

    with monkeypatch.context() as prior:
        prior.setattr(windows, "MATCHER_REVISION", "windows-ltsc-v2")
        prior.setattr(windows, "OS_PATCH_TAGS", windows.COMPONENTS)
        drain()
        assert [row["match_state"] for row in rows()] == ["UNKNOWN"] * 4
    assert all(row["evaluation_stale"] and row["workflow_state"] == "RECHECK_PENDING" for row in rows())
    monkeypatch.setattr(jobs, "RECONCILIATION_PAGE_SIZE", 2)
    queued, cursor = jobs.reconcile_tenant_page(app, principal, tenant)
    assert queued == 2 and cursor
    assert jobs.reconcile_tenant_page(app, principal, tenant, cursor) == (2, None)
    assert reconcile_tenant(app, principal, tenant) == 0
    drain()
    current = rows()
    assert sorted(row["match_state"] for row in current) == ["NOT_AFFECTED"] * 2 + ["UNKNOWN"] * 2
    assert all(not row["evaluation_stale"] and row["fix_kb"] == "KB9999999" for row in current)
    summary = advisory_status(app, principal, None, CatalogIndices(), servers=True)["items"][0]
    assert summary["verified_fixed_assets"] == 2 and summary["pending_recheck"] == 0
    from beacon.internal_advisory_report import internal_advisory_report

    report = internal_advisory_report(app, principal, "microsoft", cve)
    assert sorted(row["assessment"] for row in report["rows"]) == (
        ["Not confirmed"] * 2 + ["Patch covered"] * 2
    )
    assert {row["fix"] for row in report["rows"]} == {"KB9999999 (build 20348.200)"}
    assert reconcile_tenant(app, principal, tenant) == 0
    with owner.begin() as conn:
        assert conn.scalar(text("SELECT count(*) FROM evaluation_history")) == 8
        assert conn.scalar(text("SELECT count(*) FROM advisory_live_publications")) == 0
        assert conn.scalar(text("SELECT count(*) FROM notification_outbox")) == 0
        store(conn, "2025-Mar", {cve: record}, {**releases, "20348.200": ("2025-03-11", "KB1000000")})
    assert all(row["evaluation_stale"] and "fix_kb" not in row for row in rows())
    assert reconcile_tenant(app, principal, tenant) == 4
    drain()
    assert all(row["match_state"] == "UNKNOWN" and "fix_kb" not in row for row in rows())


def test_msrc_oob_and_winre_fix_groups_remain_separate(tenant_context):
    from beacon.msrc import log, store
    from beacon.server_updates import server_updates

    owner, app, tenant, _, principal, (_, viewer) = tenant_context
    oob, winre = "CVE-2026-99001", "CVE-2026-99002"
    records = {}
    for cve, tag, kb, build in (
        (oob, "Microsoft Internet Information Services", "5143584", "20348.6019"),
        (winre, "Windows BitLocker", "5046399", "20348.2751"),
    ):
        records[cve] = {
            "month": "2026-Dec", "cve": cve, "title": "Synthetic Windows advisory",
            "components": [tag], "published": "2026-12-10T00:00:00",
            "updated": "2026-12-10T00:00:00", "revision": "1",
            "products": {"11923": {
                "names": ["Windows Server 2022"], "statuses": ["Known Affected"],
                "severity": ["Important"], "scores": [],
                "fixes": [{"Description": kb, "FixedBuild": "10.0." + build,
                           "SubType": "Security Update", "URL": "https://support.microsoft.com/help/" + kb}],
            }},
        }
    releases = {"20348.6016": ("2026-12-08", "KB5133464")}
    with owner.begin() as conn:
        conn.execute(text("DELETE FROM ingestion_runs WHERE source = 'MSRC'"))
        store(conn, "2026-Dec", records, releases)
    site = create_site(app, principal, tenant, "Synthetic Windows Lab", "LAB001")
    asset = create_asset(app, principal, tenant, AssetInput(
        site, "server.example", "microsoft", "11923", "20348.6016", "x64 LTSC", "Standard",
    ))
    for _ in range(2):
        assert process_one(app, principal, tenant)["status"] == "DONE"
    before = {r["vendor_advisory_id"]: r for r in list_findings(app, principal, tenant, servers=True)}
    assert before[oob]["match_state"] == "UNKNOWN" and not before[oob].get("fix_kb")
    assert before[winre]["match_state"] == "UNKNOWN" and not before[winre].get("fixed_build")
    assert before[winre]["component_fix"] == {
        "kind": "winre", "kb": "KB5046399", "fixed_build": "20348.2751",
    }
    releases["20348.6019"] = ("2026-12-10", "KB5143584")
    with owner.begin() as conn:
        log(conn, "2026-Dec", 2, 0, releases, cves=[oob, winre])
    assert reconcile_tenant(app, principal, tenant) == 2
    for _ in range(2):
        assert process_one(app, principal, tenant)["status"] == "DONE"
    after = {r["vendor_advisory_id"]: r for r in list_findings(app, principal, tenant, servers=True)}
    assert after[oob]["fix_kb"] == "KB5143584"
    assert after[oob]["fixed_build"] == "20348.6019"
    assert after[oob]["match_state"] == after[winre]["match_state"] == "UNKNOWN"
    groups = {r["kb"]: r for r in server_updates(app, viewer, 10, 0, team=None)["items"]}
    assert groups["KB5143584"]["fix_kind"] == "os"
    assert groups["KB5046399"]["fix_kind"] == "winre"
    assert groups["KB5046399"]["needs_review"] == 1
    assert server_updates(app, viewer, 10, 0, team=None, fixed_workspace=tenant,
                          asset_id=asset, selected=("KB5046399", "20348.2751"))["items"][0]["cve"] == winre
