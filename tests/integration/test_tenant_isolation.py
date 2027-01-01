"""Two synthetic tenants prove server scope and composite relationship isolation."""

import hashlib
import hmac
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, func, insert, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError

from beacon import cmdb_import, csv_import, jobs
from beacon.api import ApiSettings, ProductionApiSettings, create_app
from beacon.audit import list_audit
from beacon.auth_api import AuthApiSettings, create_auth_app
from beacon.auth_claims import EntraIdentity
from beacon.auth_config import OidcSettings
from beacon.cisco_db import BACKFILL_FAMILIES, import_cisco, scan_cisco_paths, sync_recent_ios_xe
from beacon.cisco_source import BASE_URL, CHANGES_URL, INDEX_URL, PROVIDER_URL
from beacon.cmdb_import import CSVStateConflict, commit_cmdb_csv, preview_cmdb_csv
from beacon.csv_import import CSVImportError, commit_asset_csv, preview_asset_csv
from beacon.db import (
    AdvisoryRevision,
    Asset,
    AssetObservation,
    AuditEvent,
    AuthSession,
    EpssScore,
    EpssSnapshot,
    EvaluationHistory,
    EvaluationJob,
    Finding,
    IngestionRun,
    KevEntry,
    KevSnapshot,
    MspGrant,
    NotificationOutbox,
    PrincipalGrant,
    Site,
    Tenant,
    WorkflowEvent,
)
from beacon.epss import epss_url
from beacon.epss_db import import_epss
from beacon.export import export_findings
from beacon.findings import evaluate_asset, finding_overview, list_findings
from beacon.fortinet_history import backfill_historical
from beacon.fortinet_history_checkpoint import sync_historical_catalog
from beacon.importer import import_advisory_description, import_csaf
from beacon.inventory import (
    AssetConflict,
    AssetInput,
    TrustedPrincipal,
    create_asset,
    create_site,
    get_asset,
    get_asset_detail,
    list_assets,
    list_sites,
    update_asset_version,
)
from beacon.jobs import process_one, reconcile_tenant, reconcile_tenant_page
from beacon.kev import KEV_URL
from beacon.kev_db import import_kev
from beacon.local_auth import LocalAuthSettings, LocalObserver, LocalOperator, hash_password
from beacon.matching import NO_FORTIOS_STATUS_REASON, Applicability
from beacon.notifications import list_notifications, process_notification_one
from beacon.production import create_production_app
from beacon.production_guard import EXPECTED_MIGRATION, verify_production_database
from beacon.sessions import (
    COOKIE_NAME,
    begin_oauth,
    cleanup_expired_sessions,
    complete_login,
    consume_oauth,
    create_session,
    revoke_session,
    session_identity,
    verify_csrf,
)
from beacon.webhook import WebhookDestination, deliver_webhook
from beacon.workflow import WorkflowChange, WorkflowConflict, change_workflow, list_workflow_events
from tools.run_prod_worker import process_cycle

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]
CSAF_RAW = (ROOT / "tests/fixtures/live-csaf/fg-ir-26-247.csaf.json").read_bytes()
CSAF_URL = (
    "https://filestore.fortinet.com/fortiguard/psirt/"
    "csaf_improper-certificate-validation-in-radius-protocol_fg-ir-26-247.json"
)


@pytest.fixture
def tenant_context():
    owner_url = os.environ.get("BEACON_DATABASE_URL")
    app_url = os.environ.get("BEACON_APP_DATABASE_URL")
    if not owner_url or not app_url:
        pytest.skip("real PostgreSQL owner and non-owner app roles not configured")
    owner = create_engine(owner_url)
    app = create_engine(app_url)
    tenant_a, tenant_b = uuid4(), uuid4()
    principal_a, principal_b, viewer_a = uuid4(), uuid4(), uuid4()
    with owner.begin() as connection:
        connection.execute(text(
            "TRUNCATE auth_sessions, local_login_attempts, local_login_rate_windows, "
            "evaluation_history, findings, assets, sites, "
            "principal_grants, tenants, "
            "kev_entries, kev_snapshots, epss_scores, epss_snapshots, "
            "advisory_descriptions, advisory_revisions, advisories CASCADE"
        ))
        connection.execute(insert(Tenant), [
            {"id": tenant_a, "name": "Synthetic Customer A"},
            {"id": tenant_b, "name": "Synthetic Customer B"},
        ])
        connection.execute(insert(PrincipalGrant), [
            {"tenant_id": tenant_a, "principal_id": principal_a, "role": "admin"},
            {"tenant_id": tenant_b, "principal_id": principal_b, "role": "admin"},
            {"tenant_id": tenant_a, "principal_id": viewer_a, "role": "viewer"},
        ])
    try:
        yield owner, app, tenant_a, tenant_b, TrustedPrincipal(principal_a), (
            TrustedPrincipal(principal_b), TrustedPrincipal(viewer_a)
        )
    finally:
        app.dispose()
        owner.dispose()


def test_grant_checks_and_rls_hide_other_customer(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    site_a = create_site(app, principal_a, tenant_a, "Synthetic Site A")
    asset_id = create_asset(app, principal_a, tenant_a, AssetInput(
        site_a, "fw-a.example", "fortinet", "fortimanager", "7.4.9"
    ))
    own = list_assets(app, principal_a, tenant_a)
    assert len(own) == 1 and own[0]["tenant_id"] == tenant_a
    assert list_assets(app, viewer_a, tenant_a)[0]["hostname"] == "fw-a.example"
    assert list_assets(app, principal_b, tenant_b) == []
    assert get_asset(app, principal_a, tenant_a, asset_id)["hostname"] == "fw-a.example"
    assert get_asset(app, principal_b, tenant_b, asset_id) is None
    with pytest.raises(PermissionError):
        list_assets(app, principal_a, tenant_b)
    with pytest.raises(PermissionError):
        create_site(app, viewer_a, tenant_a, "Denied")
    with app.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(Asset)) == 0
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(Asset)) >= 1


def test_explicit_global_msp_grant_can_scope_multiple_customers(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    global_admin, global_analyst = TrustedPrincipal(uuid4()), TrustedPrincipal(uuid4())
    with owner.begin() as connection:
        connection.execute(insert(MspGrant), [
            {"principal_id": global_admin.id, "role": "admin"},
            {"principal_id": global_analyst.id, "role": "analyst"},
        ])
    site_a = create_site(app, global_admin, tenant_a, "Synthetic MSP Site A")
    site_b = create_site(app, global_analyst, tenant_b, "Synthetic MSP Site B")
    assert list_assets(app, global_admin, tenant_a) == []
    assert list_assets(app, global_admin, tenant_b) == []
    assert len(list_sites(app, global_admin, tenant_a)) == 1
    assert len(list_sites(app, global_analyst, tenant_b)) == 1
    assert site_a != site_b
    with pytest.raises(PermissionError):
        list_sites(app, principal_a, tenant_b)
    with pytest.raises(PermissionError):
        list_sites(app, principal_b, tenant_a)
    with pytest.raises(PermissionError):
        create_site(app, viewer_a, tenant_a, "Denied global access")
    with app.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(Site)) == 0


def test_msp_site_overview_counts_and_grants(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    site_a = create_site(app, principal_a, tenant_a, "Shared site name")
    site_b = create_site(app, principal_b, tenant_b, "Shared site name")
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site_a, "confirmed.example", "fortinet", "fortimanager", "7.4.9",
    ))
    create_asset(app, principal_a, tenant_a, AssetInput(
        site_a, "pending.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    config = ApiSettings(
        "development", True, os.environ["BEACON_APP_DATABASE_URL"], tenant_a, principal_a.id,
    )
    with TestClient(create_app(config)) as client:
        site, = client.get("/api/msp/overview").json()["items"]
        assert site == {
            "workspace_id": str(tenant_a), "workspace": "Synthetic Customer A",
            "site_id": str(site_a), "site": "Shared site name", "assets": 2,
            "affected_assets": 1, "open_findings": 1, "uncertain_assets": 1,
        }
        assert client.get("/api/msp/overview", params={"search": "Customer B"}).json()["items"] == []
        assert client.get("/api/msp/overview", params={"search": "\x00"}).status_code == 422
        assert client.get("/api/sites", params={"workspace_id": tenant_b}).status_code == 403
        established, = list_findings(app, principal_a, tenant_a)
        change_workflow(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247",
                        WorkflowChange("RESOLVED", "Synthetic decision", None,
                                       established["latest_revision_sha256"],
                                       established["latest_asset_fingerprint"], None, None))
        site, = client.get("/api/msp/overview").json()["items"]
        assert site["affected_assets"] == 1 and site["open_findings"] == 0
        affected = client.get("/api/findings/overview", params={
            "workspace_id": tenant_a, "site_id": site_a,
            "group_by": "asset", "include_unresolved": "false",
        }).json()
        assert affected["total_groups"] == 1
        assert [row["hostname"] for row in affected["assets"]] == ["confirmed.example"]
        assert affected["assets"][0]["completed_decisions"] == 1
        handled = client.get(
            "/api/findings/overview", params={"site_id": site_a, "decision": "COMPLETE"}
        ).json()
        assert handled["handled_advisories"] == handled["total_groups"] == 1
        assert handled["items"][0]["completed_decisions"] == 1
        opened = client.get("/api/findings/overview", params={
            "workspace_id": tenant_a, "site_id": site_a, "decision": "OPEN",
        }).json()
        assert opened["total_groups"] == opened["open_affected_findings"] == 0
        opened_devices = client.get("/api/findings", params={
            "workspace_id": tenant_a, "site_id": site_a, "decision": "OPEN",
            "vendor": "fortinet", "advisory_id": "FG-IR-26-247",
        })
        assert opened_devices.status_code == 200 and opened_devices.json()["items"] == []
        assert client.get("/api/findings/overview", params={
            "workspace_id": tenant_b, "site_id": site_b, "group_by": "asset",
        }).status_code == 403
        revision = json.loads(CSAF_RAW)
        revision["document"]["title"] = "Synthetic changed title"
        import_csaf(owner, json.dumps(revision).encode(), CSAF_URL)
        site, = client.get("/api/msp/overview").json()["items"]
        assert site["affected_assets"] == 0 and site["open_findings"] == 0 and site["uncertain_assets"] == 2
        with owner.begin() as conn:
            conn.execute(insert(MspGrant).values(principal_id=principal_a.id, role="admin"))
        first = client.get("/api/msp/overview", params={"limit": 1}).json()
        assert first["items"][0]["site_id"] == str(site_a) and first["has_more"]
        second = client.get("/api/msp/overview", params={"limit": 1, "offset": 1}).json()
        assert second["items"][0]["site_id"] == str(site_b) and not second["has_more"]
        selected = client.get("/api/sites", params={"workspace_id": tenant_b, "selected_site_id": site_b})
        assert selected.json()["items"] == [{"id": str(site_b), "name": "Shared site name"}]
    with app.begin() as conn:
        assert conn.scalar(select(func.count()).select_from(Site)) == 0
        conn.execute(select(func.set_config("beacon.directory_principal_id", str(principal_b.id), True)))
        assert conn.scalars(select(Site.id)).all() == [site_b]
        assert conn.scalar(select(func.count()).select_from(Asset)) == 0


def test_site_filter_stays_inside_authorized_tenant(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    revision = import_csaf(owner, CSAF_RAW, CSAF_URL)
    detail = (ROOT / "tests/fixtures/fortinet-detail/fg-ir-26-247-summary.html").read_bytes()
    assert import_advisory_description(
        owner, "FG-IR-26-247", revision["content_sha256"], detail,
        "https://fortiguard.fortinet.com/psirt/FG-IR-26-247",
    )
    site_a = create_site(app, principal_a, tenant_a, "Synthetic Filter Site")
    asset_a = create_asset(app, principal_a, tenant_a, AssetInput(
        site_a, "filtered.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset_a, "fortinet", "FG-IR-26-247")
    site_b = uuid4()
    with owner.begin() as connection:
        connection.execute(insert(Site).values(tenant_id=tenant_b, id=site_b,
                                               name="Synthetic Other Filter Site"))
    assert len(list_assets(app, principal_a, tenant_a, site_id=site_a)) == 1
    assert list_assets(app, principal_a, tenant_a, site_id=site_a)[0]["assessment"] == {
        "affected": 1, "unknown": 0, "pending_recheck": 0,
    }
    scoped_findings = list_findings(app, principal_a, tenant_a, site_id=site_a)
    assert len(scoped_findings) == 1
    overview = finding_overview(app, principal_a, tenant_a, site_id=site_a)
    assert overview["affected_advisories"] == 1
    assert overview["affected_assets"] == 1
    assert overview["items"][0]["advisory_id"] == "FG-IR-26-247"
    assert overview["items"][0]["affected_assets"] == 1
    assert overview["items"][0]["matched_severity"] == "HIGH"
    assert overview["items"][0]["advisory_severity"] == "HIGH"
    assert overview["items"][0]["cves"] == ["CVE-2026-126232"]
    assert "FortiManager" in overview["items"][0]["affected_products"]
    assert overview["items"][0]["descriptions"][0]["cve"] == "CVE-2026-126232"
    assert overview["items"][0]["component"] == "API"
    assert finding_overview(app, principal_a, tenant_a, site_id=site_b)["items"] == []
    assert scoped_findings[0]["advisory_title"] == "Synthetic RADIUS certificate validation example"
    assert scoped_findings[0]["matched_cves"] == ["CVE-2026-126232"]
    assert scoped_findings[0]["source_descriptions"][0]["cve"] == "CVE-2026-126232"
    assert scoped_findings[0]["source_descriptions"][0]["source_pointer"] == (
        "/vulnerabilities/2/references/0")
    assert scoped_findings[0]["matched_impacts"] == ["Improper access control"]
    assert scoped_findings[0]["advisory_description"]["text"].startswith(
        "Synthetic certificate validation example")
    assert scoped_findings[0]["advisory_description"]["component"] == "API"
    assert "raw_evidence" not in scoped_findings[0]["advisory_description"]
    assert scoped_findings[0]["matched_cvss_scores"] == [{
        "cve": "CVE-2026-126232", "severity": "HIGH", "cvss_version": "3.1",
        "source_pointer": "/vulnerabilities/2/scores/0",
    }]
    assert len(list_findings(app, principal_a, tenant_a, vendor="fortinet",
                             product="fortimanager", match_state="AFFECTED")) == 1
    assert list_findings(app, principal_a, tenant_a, product="fortios") == []
    assert list_findings(app, principal_a, tenant_a, match_state="NOT_AFFECTED") == []
    with pytest.raises(ValueError):
        list_findings(app, principal_a, tenant_a, match_state="SAFE")
    assert list_assets(app, principal_a, tenant_a, site_id=site_b) == []
    assert list_findings(app, principal_a, tenant_a, site_id=site_b) == []
    assert b"filtered.example" in export_findings(app, principal_a, tenant_a, site_id=site_a)
    assert b"filtered.example" not in export_findings(app, principal_a, tenant_a, site_id=site_b)
    assert list_findings(app, principal_b, tenant_b, site_id=site_a) == []
    assert list_findings(app, principal_b, tenant_b, asset_id=asset_a) == []
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        assert len(client.get(f"/api/findings?site_id={site_a}").json()["items"]) == 1
        assert len(client.get(f"/api/findings?asset_id={asset_a}").json()["items"]) == 1
        assert len(client.get("/api/findings?advisory_id=FG-IR-26-247").json()["items"]) == 1
        assert client.get("/api/findings?advisory_id=other").json()["items"] == []
        overview_response = client.get(f"/api/findings/overview?site_id={site_a}")
        assert overview_response.status_code == 200
        assert overview_response.json()["items"][0]["affected_assets"] == 1
        assert client.get(f"/api/findings/overview?site_id={site_b}").json()["items"] == []
        catalog = client.get(f"/api/advisories?site_id={site_a}").json()["items"][0]
        assert "FortiAnalyzer" in catalog["affected_products"]
        assert "FortiManager" in catalog["affected_products"]
        assert catalog["advisory_severity"] == "HIGH"
        assert catalog["affected_products"] == overview["items"][0]["affected_products"]
        assert catalog["advisory_severity"] == overview["items"][0]["advisory_severity"]
        assert catalog["asset_impact"]["affected_assets"] == 1
        assert catalog["asset_impact"]["site_impact"] == [{
            "site_id": str(site_a), "site_name": "Synthetic Filter Site",
            "affected_assets": 1, "uncertain_assets": 0, "open_devices": 1,
        }]
        foreign_site_catalog = client.get(f"/api/advisories?site_id={site_b}").json()["items"][0]
        assert foreign_site_catalog["advisory_id"] == "FG-IR-26-247"
        assert foreign_site_catalog["asset_impact"] is None
        assert client.get(f"/api/findings?asset_id={uuid4()}").json()["items"] == []
        finding = client.get(f"/api/findings?site_id={site_a}").json()["items"][0]
        revision_path = (f"/api/advisories/fortinet/FG-IR-26-247/revisions/"
                         f"{finding['latest_revision_sha256']}")
        revision = client.get(revision_path)
        assert revision.status_code == 200
        assert revision.json()["parse_status"] == "INCOMPLETE"
        assert revision.json()["current_parser"]["issue_count"] == 8
        assert revision.json()["title"] == "Synthetic RADIUS certificate validation example"
        assert revision.json()["cves"] == ["CVE-2026-126232"]
        assert revision.json()["imported_issue_count"] == 8
        remedies = revision.json()["fortinet_remediations"]["items"]
        assert any(item["vulnerability_index"] == 2
                   and item["product_ids"] == ["FortiManager"] for item in remedies)
        assert "raw_evidence" not in revision.json()
        assert client.get(revision_path + "0").status_code == 404
        assert client.get(f"/api/findings?site_id={site_b}").json()["items"] == []
        filtered = client.get(
            "/api/findings?vendor=fortinet&product=fortimanager&match_state=AFFECTED"
        )
        assert filtered.json()["items"]
        assert client.get("/api/findings?match_state=NOT_AFFECTED").json()["items"] == []
        assert client.get("/api/findings?match_state=SAFE").status_code == 422
        page = client.get(f"/api/assets?site_id={site_b}").json()
        assert page["items"] == []
        assert page["total"] == 0
        page = client.get(f"/api/assets?site_id={site_a}&offset=1").json()
        assert page["items"] == []
        assert page["total"] == 1
        assert b"filtered.example" not in client.get(
            f"/api/findings/export.csv?site_id={site_b}").content
    denied = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_a, principal_b.id)
    with TestClient(create_app(denied)) as client:
        assert client.get(revision_path).status_code == 403
        assert client.get("/api/findings/overview").status_code == 403


def test_cross_tenant_site_reference_cannot_be_inserted(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, _ = tenant_context
    site_b = uuid4()
    with owner.begin() as connection:
        connection.execute(insert(Site).values(tenant_id=tenant_b, id=site_b, name="Synthetic Site B"))
    with pytest.raises(DBAPIError):
        create_asset(app, principal_a, tenant_a, AssetInput(
            site_b, "cross.example", "fortinet", "fortimanager", "7.4.9"
        ))
    assert list_assets(app, principal_a, tenant_a) == []


def test_rls_denies_direct_write_without_scope(tenant_context):
    _owner, app, tenant_a, _tenant_b, _principal_a, _others = tenant_context
    with pytest.raises(DBAPIError):
        with app.begin() as connection:
            connection.execute(insert(Site).values(tenant_id=tenant_a, id=uuid4(), name="No scope"))


def test_pagination_is_bounded(tenant_context):
    _owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    with pytest.raises(ValueError):
        list_assets(app, principal_a, tenant_a, limit=101)
    with pytest.raises(ValueError):
        list_assets(app, principal_a, tenant_a, offset=-1)


def csv_rows(site_id, *hostnames):
    header = "site_id,hostname,vendor,product,version,platform,edition,model\n"
    return (header + "".join(
        f"{site_id},{hostname},fortinet,fortimanager,7.4.9,,,\n" for hostname in hostnames
    )).encode()


def csv_named_rows(site_name, *hostnames):
    header = "site_name,hostname,vendor,product,version,platform,edition,model\n"
    return (header + "".join(
        f"{site_name},{hostname},fortinet,fortimanager,7.4.9,,,\n" for hostname in hostnames
    )).encode()


def test_cmdb_inventory_names_allow_underscores_and_round_trip(tenant_context):
    from beacon.inventory import edit_asset_identity

    _owner, app, tenant, _other, principal, _others = tenant_context
    site = create_site(app, principal, tenant, "Synthetic CMDB lab")
    original, edited, hyphen = "edge01_lab-vrf.example.test", "edge01_lab-vrf2.example.test", "edge-02"
    raw = csv_rows(site, original, hyphen)
    preview = preview_asset_csv(app, principal, tenant, raw)
    assert not preview.problems
    assert commit_asset_csv(app, principal, tenant, raw, preview.sha256)
    rows = {row["hostname"]: row for row in list_assets(app, principal, tenant)}
    assert set(rows) == {original, hyphen}
    asset = rows[original]["id"]
    edit_asset_identity(app, principal, tenant, asset, original, site, edited, site)
    assert get_asset(app, principal, tenant, asset)["hostname"] == edited
    repeat = preview_asset_csv(app, principal, tenant, csv_rows(site, edited, hyphen))
    assert [problem.code for problem in repeat.problems] == ["DUPLICATE_EXISTING", "DUPLICATE_EXISTING"]
    assert len(list_assets(app, principal, tenant)) == 2
    invalid = preview_asset_csv(app, principal, tenant, csv_rows(site, "edge 03", "edge/03", "edge..test"))
    assert len(invalid.problems) == 3


def test_csv_site_names_resolve_only_within_tenant(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, _others = tenant_context
    site_a = create_site(app, principal_a, tenant_a, "Shared CMDB Site")
    site_b = uuid4()
    with owner.begin() as connection:
        connection.execute(insert(Site).values(
            tenant_id=tenant_b, id=site_b, name="Shared CMDB Site"
        ))
        connection.execute(insert(Site).values(
            tenant_id=tenant_b, id=uuid4(), name="Other Tenant Site"
        ))
    raw = csv_named_rows("Shared CMDB Site", "manager.example")
    preview = preview_asset_csv(app, principal_a, tenant_a, raw)
    assert preview.problems == () and preview.rows[0].site_id == site_a
    assert commit_asset_csv(app, principal_a, tenant_a, raw, preview.sha256)
    assert list_assets(app, principal_a, tenant_a)[0]["site_id"] == site_a
    denied = csv_named_rows("Other Tenant Site", "other.example")
    result = preview_asset_csv(app, principal_a, tenant_a, denied)
    assert [problem.code for problem in result.problems] == ["UNKNOWN_SITE"]
    with pytest.raises(CSVImportError):
        commit_asset_csv(app, principal_a, tenant_a, denied, result.sha256)
    case_changed = csv_named_rows("shared CMDB Site", "case.example")
    assert [problem.code for problem in preview_asset_csv(
        app, principal_a, tenant_a, case_changed,
    ).problems] == ["UNKNOWN_SITE"]


def test_cmdb_reconcile_accepts_site_names(tenant_context):
    _owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    site = create_site(app, principal_a, tenant_a, "Named CMDB Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "existing.example", "fortinet", "fortimanager", "7.4.9",
    ))
    raw = (csv_named_rows("Named CMDB Site", "new.example") +
           b"Named CMDB Site,existing.example,fortinet,fortimanager,7.4.10,,,\n")
    preview = preview_cmdb_csv(app, principal_a, tenant_a, raw)
    assert preview.problems == ()
    assert (len(preview.creates), len(preview.updates)) == (1, 1)
    assert commit_cmdb_csv(app, principal_a, tenant_a, raw, preview.sha256,
                           preview.state_sha256)["updated_count"] == 1
    assert get_asset(app, principal_a, tenant_a, asset)["version"] == "7.4.10"


def test_synthetic_fortinet_matrix_import_rechecks_only_verified_switch_builds(
    tenant_context, monkeypatch,
):
    from beacon.matching import FORTISWITCH_VERIFIED_BUILDS, VERIFIED_INSTALLED_RELEASES

    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer) = tenant_context
    site = create_site(app, principal_a, tenant_a, "Synthetic Fortinet Validation")
    raw = (ROOT / "tests/fixtures/fortinet-matrix/cmdb.csv").read_bytes()
    source = json.loads(CSAF_RAW)
    entry = source["vulnerabilities"][0]
    entry["product_status"] = {"known_affected": ["FortiSwitch 7.4 all versions"]}
    entry["notes"] = [{"category": "summary", "text": "Synthetic software scope"}]
    source["vulnerabilities"] = [entry]
    import_csaf(owner, json.dumps(source).encode(), CSAF_URL)

    with monkeypatch.context() as patch:
        for build in tuple(FORTISWITCH_VERIFIED_BUILDS):
            patch.delitem(FORTISWITCH_VERIFIED_BUILDS, build)
            patch.delitem(VERIFIED_INSTALLED_RELEASES, ("fortiswitch", build))
        preview = preview_cmdb_csv(app, principal_a, tenant_a, raw)
        assert not preview.problems and len(preview.creates) == 12
        assert commit_cmdb_csv(app, principal_a, tenant_a, raw, preview.sha256,
                               preview.state_sha256)["imported_count"] == 12
        for _ in range(4):  # Only the four FortiSwitch/FortiSwitchOS candidates are queued.
            assert process_one(app, principal_a, tenant_a)["match_state"] == "UNKNOWN"
        assert process_one(app, principal_a, tenant_a) is None
        assert reconcile_tenant(app, principal_a, tenant_a) == 0

    preview = preview_cmdb_csv(app, principal_a, tenant_a, raw)
    assert preview.unchanged_count == 12
    assert [(warning.row, warning.code) for warning in preview.warnings] == [
        (7, "UNSUPPORTED_VERSION_FORMAT"), (12, "UNSUPPORTED_SOFTWARE_FAMILY"),
    ]
    rows = list_findings(app, principal_a, tenant_a, site_id=site)
    assert {row["hostname"] for row in rows if row["evaluation_stale"]} == {
        "switch-access.example", "switch-dist.example",
    }
    assert reconcile_tenant(app, principal_a, tenant_a) == 2
    for _ in range(2):
        result = process_one(app, principal_a, tenant_a)
        assert result["match_state"] == "AFFECTED"
    rows = list_findings(app, principal_a, tenant_a, site_id=site, match_state="AFFECTED")
    assert {r["version"] for r in rows} == {"v7.4.7-build0914", "v7.4.8-build0929"}
    assert all(r["evidence_pointers"] and r["exposure_state"] == "UNKNOWN" for r in rows)
    assert list_findings(app, principal_b, tenant_b, site_id=site) == []


def test_csv_preview_and_atomic_commit(tenant_context):
    _owner, app, tenant_a, _tenant_b, principal_a, (_principal_b, viewer_a) = tenant_context
    site = create_site(app, principal_a, tenant_a, "Synthetic CSV Site")
    raw = csv_rows(site, "one.example", "two.example")
    preview = preview_asset_csv(app, principal_a, tenant_a, raw)
    assert preview.row_count == 2 and preview.problems == ()
    with pytest.raises(ValueError, match="changed"):
        commit_asset_csv(app, principal_a, tenant_a, raw + b"\n", preview.sha256)
    inserted = commit_asset_csv(app, principal_a, tenant_a, raw, preview.sha256)
    assert len(inserted) == 2
    assert {item["hostname"] for item in list_assets(app, principal_a, tenant_a)} == {
        "one.example", "two.example"
    }
    repeated = preview_asset_csv(app, principal_a, tenant_a, raw)
    assert {problem.code for problem in repeated.problems} == {"DUPLICATE_EXISTING"}
    with pytest.raises(CSVImportError):
        commit_asset_csv(app, principal_a, tenant_a, raw, preview.sha256)
    with pytest.raises(PermissionError):
        preview_asset_csv(app, viewer_a, tenant_a, raw)


def test_cmdb_reconcile_creates_updates_and_rejects_stale_preview(tenant_context):
    _owner, app, tenant_a, _tenant_b, principal_a, (_principal_b, viewer_a) = tenant_context
    site = create_site(app, principal_a, tenant_a, "Synthetic CMDB Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "existing.example", "fortinet", "fortimanager", "7.4.9",
    ))
    raw = (csv_rows(site, "new.example") +
           f"{site},existing.example,fortinet,fortimanager,7.4.10,,,\n".encode())
    preview = preview_cmdb_csv(app, principal_a, tenant_a, raw)
    assert (len(preview.creates), len(preview.updates), preview.unchanged_count) == (1, 1, 0)
    result = commit_cmdb_csv(app, principal_a, tenant_a, raw,
                             preview.sha256, preview.state_sha256)
    assert result == {"imported_count": 1, "updated_count": 1, "unchanged_count": 0}
    assert get_asset(app, principal_a, tenant_a, asset)["version"] == "7.4.10"
    observations = get_asset_detail(app, principal_a, tenant_a, asset)["observations"]
    assert [(item["old_version"], item["new_version"]) for item in observations] == [
        ("7.4.9", "7.4.10")
    ]
    assert len(list_assets(app, principal_a, tenant_a)) == 2
    repeated = preview_cmdb_csv(app, principal_a, tenant_a, raw)
    assert (len(repeated.creates), len(repeated.updates), repeated.unchanged_count) == (0, 0, 2)
    assert commit_cmdb_csv(app, principal_a, tenant_a, raw, repeated.sha256,
                           repeated.state_sha256)["unchanged_count"] == 2
    assert len(get_asset_detail(app, principal_a, tenant_a, asset)["observations"]) == 1

    with pytest.raises(PermissionError):
        preview_cmdb_csv(app, viewer_a, tenant_a, raw)
    stale = preview_cmdb_csv(app, principal_a, tenant_a, raw)
    update_asset_version(app, principal_a, tenant_a, asset, "7.4.10", "7.4.11")
    update_asset_version(app, principal_a, tenant_a, asset, "7.4.11", "7.4.10")
    with pytest.raises(CSVStateConflict):
        commit_cmdb_csv(app, principal_a, tenant_a, raw,
                        stale.sha256, stale.state_sha256)
    assert get_asset(app, principal_a, tenant_a, asset)["version"] == "7.4.10"


def test_import_preview_warns_about_software_fields_without_blocking_inventory(tenant_context):
    _owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    create_site(app, principal_a, tenant_a, "Synthetic import site")
    raw = (
        b"site_name,hostname,vendor,product,version,platform,edition,model\n"
        b"Synthetic import site,sw-a.example,cisco,C9200L,17.03.04,ios_xe,,\n"
        b"Synthetic import site,sw-b.example,cisco,ios_xe,17.03.04,,,C9200L\n"
        b"Synthetic import site,sw-c.example,cisco,ios_xe,17.6.4.56,,,C9200L\n"
    )
    preview = preview_asset_csv(app, principal_a, tenant_a, raw)
    reconcile = preview_cmdb_csv(app, principal_a, tenant_a, raw)
    assert preview.problems == reconcile.problems == ()
    assert [(warning.row, warning.code) for warning in preview.warnings] == [
        (2, "SOFTWARE_FAMILY_IN_PLATFORM"), (4, "UNSUPPORTED_VERSION_FORMAT"),
    ]
    assert reconcile.warnings == preview.warnings
    assert len(commit_asset_csv(app, principal_a, tenant_a, raw, preview.sha256)) == 3


def test_cmdb_explicit_column_correction_preserves_asset_and_queues_recheck(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic correction")
    asset_id = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "correction.example", "fortinet", "Firmware appliance", "7.4.9", platform="fortimanager",
    ))
    assert process_one(app, principal_a, tenant_a) is None
    # Retain a historical row from the pre-index worker; it is not shown for the wrong product.
    assert evaluate_asset(app, principal_a, tenant_a, asset_id, "fortinet", "FG-IR-26-247")[
        "match_state"
    ] == "UNKNOWN"
    assert list_findings(app, principal_a, tenant_a) == []
    raw = (
        b"site_name,hostname,vendor,product,version,platform,edition,model\n"
        b"Synthetic correction,correction.example,fortinet,fortimanager,7.4.9,,,Firmware appliance\n"
    )
    normal = preview_cmdb_csv(app, principal_a, tenant_a, raw)
    assert normal.problems[0].code == "IDENTITY_MISMATCH"
    rejected = preview_cmdb_csv(app, principal_a, tenant_a, raw.replace(b"7.4.9", b"7.4.10"),
                                correct_columns=True)
    assert rejected.problems[0].code == "IDENTITY_MISMATCH"
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    url = "/api/assets/import/reconcile"
    with TestClient(create_app(settings)) as client:
        preview = client.post(url + "/preview?correct_columns=true", content=raw).json()
        assert preview["corrected_count"] == 1 and preview["problems"] == []
        assert preview["changes"][0]["action"] == "CORRECT_SOFTWARE"
        headers = {"X-Preview-SHA256": preview["sha256"], "X-Preview-State-SHA256": preview["state_sha256"]}
        assert client.post(url + "/commit", content=raw, headers=headers).status_code == 409
        result = client.post(url + "/commit?correct_columns=true", content=raw, headers=headers)
        assert result.status_code == 200 and result.json()["corrected_count"] == 1
    current = get_asset(app, principal_a, tenant_a, asset_id)
    assert current is not None
    assert (current["product"], current["platform"], current["model"], current["version"]) == (
        "fortimanager", None, "Firmware appliance", "7.4.9",
    )
    assert get_asset(app, principal_b, tenant_b, asset_id) is None
    assert list_findings(app, principal_a, tenant_a)[0]["evaluation_stale"]
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    finding = list_findings(app, principal_a, tenant_a)[0]
    assert finding["match_state"] == "AFFECTED" and not finding["evaluation_stale"]
    assert any(audit["action"] == "ASSET_SOFTWARE_CORRECTED" and audit["object_id"] == asset_id
               for audit in list_audit(app, principal_a, tenant_a))


def test_cmdb_reconcile_rejects_identity_drift_atomically(tenant_context):
    _owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    site = create_site(app, principal_a, tenant_a, "Synthetic CMDB Identity Site")
    create_asset(app, principal_a, tenant_a, AssetInput(
        site, "existing.example", "fortinet", "fortimanager", "7.4.9",
    ))
    raw = (csv_rows(site, "new.example") +
           f"{site},existing.example,fortinet,fortios,7.4.10,,,\n".encode())
    preview = preview_cmdb_csv(app, principal_a, tenant_a, raw)
    assert [problem.code for problem in preview.problems] == ["IDENTITY_MISMATCH"]
    with pytest.raises(CSVImportError):
        commit_cmdb_csv(app, principal_a, tenant_a, raw,
                        preview.sha256, preview.state_sha256)
    assert [item["hostname"] for item in list_assets(app, principal_a, tenant_a)] == [
        "existing.example"
    ]


def test_cmdb_reconcile_api_requires_scope_and_preview_state(tenant_context):
    _owner, app, tenant_a, tenant_b, principal_a, _others = tenant_context
    site = create_site(app, principal_a, tenant_a, "Synthetic CMDB API Site")
    raw = csv_rows(site, "api-cmdb.example")
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        preview = client.post("/api/assets/import/reconcile/preview", content=raw)
        assert preview.status_code == 200
        assert preview.json()["create_count"] == 1
        assert preview.json()["update_count"] == 0
        assert preview.json()["changes"] == [{"action": "CREATE", "site_id": str(site),
            "hostname": "api-cmdb.example", "old_version": None, "new_version": "7.4.9"}]
        assert client.post("/api/assets/import/reconcile/commit", content=raw,
                           headers={"X-Preview-SHA256": preview.json()["sha256"]}).status_code == 422
        headers = {"X-Preview-SHA256": preview.json()["sha256"],
                   "X-Preview-State-SHA256": preview.json()["state_sha256"]}
        committed = client.post("/api/assets/import/reconcile/commit", content=raw,
                                headers=headers)
        assert committed.status_code == 200
        assert committed.json() == {"imported_count": 1, "updated_count": 0,
                                    "unchanged_count": 0}
        assert client.post("/api/assets/import/reconcile/commit", content=raw,
                           headers=headers).status_code == 409
    denied = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_b, principal_a.id)
    with TestClient(create_app(denied)) as client:
        assert client.post("/api/assets/import/reconcile/preview", content=raw).status_code == 403


def test_csv_rejects_cross_tenant_site_and_all_or_none(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, _others = tenant_context
    site_a = create_site(app, principal_a, tenant_a, "Synthetic Valid Site")
    site_b = uuid4()
    with owner.begin() as connection:
        connection.execute(insert(Site).values(tenant_id=tenant_b, id=site_b, name="Synthetic Other Site"))
    raw = (csv_rows(site_a, "valid.example") + csv_rows(site_b, "other.example").split(b"\n", 1)[1])
    preview = preview_asset_csv(app, principal_a, tenant_a, raw)
    assert preview.row_count == 2
    assert [problem.code for problem in preview.problems] == ["UNKNOWN_SITE"]
    with pytest.raises(CSVImportError):
        commit_asset_csv(app, principal_a, tenant_a, raw, preview.sha256)
    assert list_assets(app, principal_a, tenant_a) == []


def test_csv_duplicate_and_formula_like_rows_are_rejected(tenant_context):
    _owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    site = create_site(app, principal_a, tenant_a, "Synthetic Validation Site")
    raw = csv_rows(site, "same.example", "same.example", "=formula.example")
    preview = preview_asset_csv(app, principal_a, tenant_a, raw)
    assert {problem.code for problem in preview.problems} == {
        "DUPLICATE_IN_FILE", "FORMULA_LIKE_VALUE"
    }
    with pytest.raises(CSVImportError):
        commit_asset_csv(app, principal_a, tenant_a, raw, preview.sha256)
    assert list_assets(app, principal_a, tenant_a) == []


def test_dev_csv_api_preview_commit_is_atomic_and_tenant_scoped(tenant_context):
    _owner, app, tenant_a, tenant_b, principal_a, _others = tenant_context
    site = create_site(app, principal_a, tenant_a, "Synthetic API CSV Site")
    raw = csv_rows(site, "csv-api.example")
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/sites").json()["items"][0]["id"] == str(site)
        preview = client.post("/api/assets/import/preview", content=raw)
        assert preview.status_code == 200
        assert preview.json()["valid_count"] == 1
        assert preview.json()["problems"] == []
        missing = client.post("/api/assets/import/commit", content=raw)
        assert missing.status_code == 422
        headers = {"X-Preview-SHA256": preview.json()["sha256"]}
        changed = client.post("/api/assets/import/commit", content=raw + b"\n", headers=headers)
        assert changed.status_code == 409
        assert client.get("/api/assets").json()["items"] == []
        committed = client.post("/api/assets/import/commit", content=raw, headers=headers)
        assert committed.status_code == 200 and committed.json()["imported_count"] == 1
        repeated = client.post("/api/assets/import/commit", content=raw, headers=headers)
        assert repeated.status_code == 409
        oversized = client.post("/api/assets/import/preview", content=b"x" * 1_000_001)
        assert oversized.status_code == 413
    denied = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_b, principal_a.id)
    with TestClient(create_app(denied)) as client:
        assert client.get("/api/sites").status_code == 403
        assert client.post("/api/assets/import/preview", content=raw).status_code == 403


def test_single_customer_csv_requires_new_preview_after_destination_changes(tenant_context):
    owner, app, tenant, _, principal, _ = tenant_context
    old_site = create_site(app, principal, tenant, "Main office")
    new_site = create_site(app, principal, tenant, "Annex")
    data = csv_named_rows("Main office", "csv-site-check.example")
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant, principal.id)
    preview_url, commit_url = "/api/assets/import/preview", "/api/assets/import/commit"
    with TestClient(create_app(settings)) as browser:
        preview = browser.post(preview_url, content=data).json()
        assert preview["valid_count"] == 1
        with owner.begin() as conn:
            conn.execute(update(Site).where(Site.id == old_site).values(name="Old main"))
            conn.execute(update(Site).where(Site.id == new_site).values(name="Main office"))
        stale = browser.post(commit_url, content=data, headers={"X-Preview-SHA256": preview["sha256"]})
        assert stale.status_code == 409
        assert stale.json()["detail"]["code"] == "CSV_STATE_CHANGED"
        assert not list_assets(app, principal, tenant)
        refreshed = browser.post(preview_url, content=data).json()
        assert refreshed["valid_count"] == 1 and refreshed["sha256"] != preview["sha256"]
        result = browser.post(commit_url, content=data, headers={"X-Preview-SHA256": refreshed["sha256"]})
        assert result.status_code == 200 and result.json()["imported_count"] == 1
        assert list_assets(app, principal, tenant)[0]["site_id"] == new_site
        by_id = csv_rows(old_site, "csv-retired-check.example")
        active = browser.post(preview_url, content=by_id).json()
        assert active["valid_count"] == 1
        with owner.begin() as conn:
            conn.execute(update(Site).where(Site.id == old_site).values(retired_at=datetime.now(UTC)))
        retired = browser.post(commit_url, content=by_id, headers={"X-Preview-SHA256": active["sha256"]})
        assert retired.status_code == 409
        assert browser.post(preview_url, content=by_id).json()["problems"] == [
            {"row": 2, "code": "SITE_DECOMMISSIONED"},
        ]
        assert len(list_assets(app, principal, tenant)) == 1


def test_manual_site_and_asset_api_is_tenant_scoped_and_queues_evaluation(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (_principal_b, viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    other_site = uuid4()
    with owner.begin() as connection:
        connection.execute(insert(Site).values(tenant_id=tenant_b, id=other_site,
                                               name="Synthetic Other Manual Site"))
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        site = client.post("/api/sites", json={"name": "Synthetic Manual Site"})
        assert site.status_code == 201
        site_id = site.json()["id"]
        body = {"site_id": site_id, "hostname": "manual.example", "vendor": "fortinet",
                "product": "fortimanager", "version": "7.4.9"}
        created = client.post("/api/assets", json=body)
        assert created.status_code == 201
        assert client.get("/api/assets").json()["items"][0]["hostname"] == "manual.example"
        assert client.post("/api/assets", json=body).status_code == 409
        assert client.post("/api/assets", json={**body, "site_id": str(other_site),
                                                 "hostname": "cross.example"}).status_code == 409
        assert client.post("/api/sites", json={"name": "Synthetic Manual Site"}).status_code == 409
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(Asset).where(
            Asset.hostname == "cross.example",
        )) == 0
        assert connection.scalar(select(func.count()).select_from(EvaluationJob).where(
            EvaluationJob.asset_id == UUID(created.json()["id"]),
        )) == 1
    assert {entry["action"] for entry in list_audit(app, principal_a, tenant_a)} == {
        "SITE_CREATED", "ASSET_CREATED",
    }
    viewer = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_a, viewer_a.id)
    with TestClient(create_app(viewer)) as client:
        assert client.post("/api/sites", json={"name": "Denied"}).status_code == 403
        assert client.post("/api/assets", json=body).status_code == 403


def test_production_worker_cycle_is_tenant_scoped(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    verify_production_database(app)
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Production Worker Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "prod-worker.example", "fortinet", "fortimanager", "7.4.9",
    ))
    assert process_cycle(app, principal_b, tenant_b, reconcile=True) is None
    result = process_cycle(app, principal_a, tenant_a, reconcile=True)
    assert result is not None and result["status"] == "DONE"
    assert list_findings(app, principal_a, tenant_a)[0]["asset_id"] == asset
    assert list_findings(app, principal_b, tenant_b) == []


@pytest.mark.parametrize("reconcile_csv", [False, True])
def test_csv_and_reconciliation_continue_past_queue_budgets(tenant_context, monkeypatch, reconcile_csv):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    monkeypatch.setattr(jobs, "INITIAL_ADVISORIES_PER_ASSET", 1)
    monkeypatch.setattr(jobs, "RECONCILIATION_PAGE_SIZE", 2)
    monkeypatch.setattr(cmdb_import, "INITIAL_CSV_JOBS", 1)
    monkeypatch.setattr(csv_import, "INITIAL_CSV_JOBS", 1)
    for advisory_id in ("FG-IR-26-247", "FG-IR-26-248", "FG-IR-26-249"):
        import_csaf(owner, CSAF_RAW.replace(b"FG-IR-26-247", advisory_id.encode()),
                    CSAF_URL.replace("fg-ir-26-247", advisory_id.lower()))
    site = create_site(app, principal_a, tenant_a, "Synthetic Batch Site")
    create_asset(app, principal_a, tenant_a, AssetInput(
        site, "manual-batch.example", "fortinet", "fortimanager", "7.4.9",
    ))
    raw = csv_rows(site, "batch-a.example", "batch-b.example")
    if reconcile_csv:
        preview = preview_cmdb_csv(app, principal_a, tenant_a, raw)
        committed = commit_cmdb_csv(app, principal_a, tenant_a, raw, preview.sha256, preview.state_sha256)
        assert committed["imported_count"] == 2
    else:
        preview = preview_asset_csv(app, principal_a, tenant_a, raw)
        assert len(commit_asset_csv(app, principal_a, tenant_a, raw, preview.sha256)) == 2
    assert process_one(app, principal_b, tenant_b) is None
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(EvaluationJob)) == 2

    queued, cursor = reconcile_tenant_page(app, principal_a, tenant_a)
    assert cursor is not None
    for _ in range(4):
        if cursor is None:
            break
        increment, cursor = reconcile_tenant_page(app, principal_a, tenant_a, cursor)
        queued += increment
    assert cursor is None and queued == 7
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    assets = list_assets(app, principal_a, tenant_a)
    assert [asset["assessment"]["unassessed"] for asset in assets] == [3, 3, 3]
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    assert sum(asset["assessment"]["unassessed"] for asset in list_assets(app, principal_a, tenant_a)) == 8
    for _ in range(8):
        assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    assert process_one(app, principal_a, tenant_a) is None
    assert len(list_findings(app, principal_a, tenant_a)) == 9
    assert all("unassessed" not in asset["assessment"] for asset in list_assets(app, principal_a, tenant_a))
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    assert list_findings(app, principal_b, tenant_b) == []


def test_finding_cve_is_limited_to_matched_vulnerability(tenant_context):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    changed = json.loads(CSAF_RAW)
    changed["vulnerabilities"][0]["cve"] = "CVE-2026-999999"
    import_csaf(owner, json.dumps(changed).encode(), CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic CVE Scope Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "cve-scope.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    finding = list_findings(app, principal_a, tenant_a)[0]
    assert finding["match_state"] == "AFFECTED"
    assert finding["matched_cves"] == ["CVE-2026-126232"]
    assert [item["cve"] for item in finding["source_descriptions"]] == ["CVE-2026-126232"]


def test_cmdb_fortios_ga_build_is_preserved_and_matched(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    changed = json.loads(CSAF_RAW)
    target = changed["vulnerabilities"][0]
    target["product_status"] = {"known_affected": ["FortiOS >=7.6.0|<=7.6.7"]}
    target["notes"] = [{"category": "summary", "text": "Synthetic affected version"}]
    import_csaf(owner, json.dumps(changed).encode(), CSAF_URL)
    create_site(app, principal_a, tenant_a, "Synthetic Build Site")
    raw = (b"site_name,hostname,vendor,product,version,platform,edition,model\n"
           b"Synthetic Build Site,synthetic-vm.example,fortinet,fortios,"
           b"v7.6.6.M-build3652,,,FGTVM\n")
    preview = preview_asset_csv(app, principal_a, tenant_a, raw)
    assert preview.problems == ()
    (asset_id,) = commit_asset_csv(app, principal_a, tenant_a, raw, preview.sha256)
    assert get_asset(app, principal_a, tenant_a, asset_id)["version"] == "v7.6.6.M-build3652"
    evaluate_asset(app, principal_a, tenant_a, asset_id, "fortinet", "FG-IR-26-247")
    assert list_findings(app, principal_a, tenant_a, asset_id=asset_id)[0]["match_state"] == "AFFECTED"
    assert list_findings(app, principal_b, tenant_b) == []


def test_product_index_routes_jobs_and_records_source_review_once(tenant_context):
    from beacon.product_scope import current_scope_review

    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer) = tenant_context
    source = json.loads(CSAF_RAW)
    source["document"]["title"] = "Synthetic FortiOS product scope"
    entry = source["vulnerabilities"][0]
    entry["product_status"] = {"known_affected": ["FortiOS 7.4 all versions"]}
    entry["notes"] = [{"category": "summary", "text": "Synthetic FortiOS software scope"}]
    source["vulnerabilities"] = [entry]
    import_csaf(owner, json.dumps(source).encode(), CSAF_URL)
    missing = json.loads(json.dumps(source))
    missing["document"]["tracking"]["id"] = "FG-IR-26-299"
    del missing["vulnerabilities"]
    url = "https://filestore.fortinet.com/fortiguard/psirt/csaf_synthetic_fg-ir-26-299.json"
    import_csaf(owner, json.dumps(missing).encode(), url)
    site = create_site(app, principal_a, tenant_a, "Product scope pipeline")
    for hostname, product, version in (
        ("gate.example", "fortios", "7.4.9"),
        ("gate-unknown.example", "fortios", "unreadable"),
        ("manager.example", "fortimanager", "7.4.9"),
        ("switch.example", "fortiswitchos", "7.4.7"),
    ):
        create_asset(app, principal_a, tenant_a, AssetInput(site, hostname, "fortinet", product, version))
    with owner.connect() as c:
        assert c.execute(select(EvaluationJob.vendor_advisory_id)).scalars().all() == [
            "FG-IR-26-247", "FG-IR-26-247",
        ]
    assert {process_one(app, principal_a, tenant_a)["match_state"] for _ in range(2)} == {
        "AFFECTED", "UNKNOWN",
    }
    assert process_one(app, principal_a, tenant_a) is None
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    assert list_findings(app, principal_b, tenant_b) == []
    with app.connect() as c:
        assert current_scope_review(c) == {"total": 1, "items": [
            {"advisory_id": "FG-IR-26-299", "reason": "NO_PRODUCT_EVIDENCE"},
        ]}
    entry["product_status"]["known_affected"].append("FortiSwitch 7.4 all versions")
    import_csaf(owner, json.dumps(source).encode(), CSAF_URL)
    assert reconcile_tenant(app, principal_a, tenant_a) == 3
    assert {process_one(app, principal_a, tenant_a)["match_state"] for _ in range(3)} == {
        "AFFECTED", "UNKNOWN",
    }
    affected = list_findings(app, principal_a, tenant_a, match_state="AFFECTED")
    assert {row["product"] for row in affected} == {"fortiswitchos", "fortios"}
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/sources/fortinet/review?limit=1")
        assert response.status_code == 200 and response.json()["total"] == 1
        assert response.json()["items"][0]["advisory_id"] == "FG-IR-26-299"
        assert client.get("/api/sources/fortinet/review?offset=1").json()["items"] == []


def test_unrelated_product_is_not_counted_or_exported_but_reappears_for_a_new_revision(tenant_context):
    from beacon.matching import OUTSIDE_PRODUCT_SCOPE_PREFIX

    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer) = tenant_context
    source = json.loads(CSAF_RAW)
    entry = source["vulnerabilities"][0]
    source["document"]["title"] = "Synthetic FortiOS assessment"
    entry["product_status"] = {"known_affected": ["FortiOS 7.4 all versions"]}
    entry["notes"] = [{"category": "summary", "text": "Synthetic FortiOS issue"}]
    source["vulnerabilities"] = [entry]
    import_csaf(owner, json.dumps(source).encode(), CSAF_URL)

    site = create_site(app, principal_a, tenant_a, "Scope validation")
    manager = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "scope-manager.example", "fortinet", "fortimanager", "7.4.9",
    ))
    good = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "scope-gate.example", "fortinet", "fortios", "7.4.9",
    ))
    unclear = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "scope-gate-unknown.example", "fortinet", "fortios", "unreadable",
    ))
    for asset in (manager, good, unclear):
        result = evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
        if asset == manager:
            assert result["match_state"] == "UNKNOWN"
            assert result["reason"] == OUTSIDE_PRODUCT_SCOPE_PREFIX + "fortimanager"
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(EvaluationHistory).where(
            EvaluationHistory.asset_id == manager,
        )) == 1
    assert {row["asset_id"] for row in list_findings(app, principal_a, tenant_a)} == {good, unclear}
    assert list_findings(app, principal_b, tenant_b) == []
    summary = finding_overview(app, principal_a, tenant_a, site_id=site)
    assert summary["affected_assets"] == summary["unresolved_assessments"] == 1
    assert summary["not_affected_assessments"] == 0
    assert summary["items"][0]["unresolved_assets"] == 1
    assert b"scope-manager.example" not in export_findings(app, principal_a, tenant_a, site_id=site)
    assert b"scope-gate-unknown.example" in export_findings(app, principal_a, tenant_a, site_id=site)
    manager_row = next(row for row in list_assets(app, principal_a, tenant_a) if row["id"] == manager)
    assert manager_row["assessment"] == {"affected": 0, "unknown": 0, "pending_recheck": 0}

    entry["product_status"]["known_affected"].append("FortiManager 7.4 all versions")
    import_csaf(owner, json.dumps(source).encode(), CSAF_URL)
    pending, = list_findings(app, principal_a, tenant_a, asset_id=manager)
    assert pending["evaluation_stale"] is True
    assert evaluate_asset(app, principal_a, tenant_a, manager, "fortinet", "FG-IR-26-247")[
        "match_state"
    ] == "AFFECTED"
    current, = list_findings(app, principal_a, tenant_a, asset_id=manager)
    assert current["match_state"] == "AFFECTED" and not current["evaluation_stale"]


def test_overview_groups_devices_and_separates_pending_from_affected(tenant_context):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Overview Site")
    affected = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "overview-affected.example", "fortinet", "fortimanager", "7.4.9",
    ))
    unknown = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "overview-unknown.example", "fortinet", "fortimanager", "unreadable",
    ))
    for asset in (affected, unknown):
        evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    summary = finding_overview(app, principal_a, tenant_a, site_id=site)
    assert summary["affected_advisories"] == summary["affected_assets"] == 1
    assert summary["unresolved_assessments"] == 1
    assert summary["items"][0]["affected_assets"] == 1
    assert summary["items"][0]["matched_severity"] == "HIGH"
    assert summary["items"][0]["unresolved_assets"] == 1
    update_asset_version(app, principal_a, tenant_a, affected, "7.4.9", "7.4.12")
    pending = finding_overview(app, principal_a, tenant_a, site_id=site)
    assert pending["affected_advisories"] == 0
    assert pending["affected_assets"] == 0
    assert pending["unresolved_assessments"] == 2
    assert pending["items"] == []
    expanded = finding_overview(app, principal_a, tenant_a, site_id=site,
                                include_unresolved=True)
    assert expanded["items"][0]["pending_recheck"] == 1
    assert expanded["items"][0]["matched_severity"] is None
    assert expanded["items"][0]["unresolved_assets"] == 1
    with owner.begin() as connection:
        connection.execute(Finding.__table__.update().where(
            Finding.tenant_id == tenant_a, Finding.asset_id == unknown,
        ).values(reason=NO_FORTIOS_STATUS_REASON))
    separated = finding_overview(app, principal_a, tenant_a, site_id=site,
                                 include_unresolved=True)
    assert separated["unresolved_assessments"] == 1
    assert separated["no_product_status_assessments"] == 1
    assert separated["items"][0]["no_product_status_assets"] == 1
    assert_status_parity(app, principal_a, tenant_a)
    unknown_asset = next(item for item in list_assets(app, principal_a, tenant_a) if item["id"] == unknown)
    assert unknown_asset["assessment"]["no_product_status"] == 1
    with owner.begin() as connection:
        connection.execute(Finding.__table__.update().where(
            Finding.tenant_id == tenant_a, Finding.asset_id == unknown,
        ).values(match_state="NOT_AFFECTED", reason="synthetic explicit vendor exclusion"))
    excluded = finding_overview(app, principal_a, tenant_a, site_id=site,
                                include_unresolved=True)
    assert excluded["not_affected_assessments"] == 1
    assert excluded["unresolved_assessments"] == 1
    assert excluded["items"][0]["not_affected_assets"] == 1
    assert len(list_findings(app, principal_a, tenant_a, match_state="NOT_AFFECTED")) == 1
    assert b"NOT_AFFECTED" in export_findings(
        app, principal_a, tenant_a, match_state="NOT_AFFECTED")


def test_overview_search_and_severity_precede_pagination(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    critical = json.loads(CSAF_RAW)
    critical["document"]["tracking"]["id"] = "FG-IR-26-248"
    critical["document"]["title"] = "Synthetic critical advisory"
    for vulnerability in critical["vulnerabilities"]:
        vulnerability["cve"] = "CVE-2026-999999"
        for score in vulnerability.get("scores", []):
            score["cvss_v3"]["baseSeverity"] = "CRITICAL"
            score["cvss_v3"]["baseScore"] = 9.8
        for reference in vulnerability.get("references", []):
            reference["url"] = "https://fortiguard.fortinet.com/psirt/FG-IR-26-248"
    import_csaf(owner, json.dumps(critical).encode(),
                CSAF_URL.replace("fg-ir-26-247", "fg-ir-26-248"))
    site = create_site(app, principal_a, tenant_a, "Synthetic Priority Site")
    first = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "priority-one.example", "fortinet", "fortimanager", "7.4.9"))
    second = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "priority-two.example", "fortinet", "fortimanager", "7.4.9"))
    for asset in (first, second):
        evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    evaluate_asset(app, principal_a, tenant_a, first, "fortinet", "FG-IR-26-248")
    first_page = finding_overview(app, principal_a, tenant_a, limit=1)
    assert first_page["total_groups"] == 2
    assert first_page["items"][0]["advisory_id"] == "FG-IR-26-248"
    assert first_page["items"][0]["matched_severity"] == "CRITICAL"
    assert first_page["items"][0]["affected_assets"] == 1
    high = finding_overview(app, principal_a, tenant_a, search="fg-ir-26-247",
                            severity="HIGH", limit=1)
    assert high["total_groups"] == 1
    assert high["items"][0]["advisory_id"] == "FG-IR-26-247"
    assert finding_overview(app, principal_a, tenant_a,
                            search="CVE-2026-999999")["items"][0]["advisory_id"] == "FG-IR-26-248"
    assert finding_overview(app, principal_a, tenant_a, severity="UNRATED")["items"] == []
    assert finding_overview(app, principal_b, tenant_b, search="priority")["items"] == []
    # Sorting and pagination must operate over the whole authorized queue.
    by_impact = finding_overview(app, principal_a, tenant_a, sort="affected", limit=1)
    assert by_impact["items"][0]["advisory_id"] == "FG-IR-26-247"
    by_open = finding_overview(app, principal_a, tenant_a, sort="open", direction="asc", limit=1)
    assert by_open["items"][0]["advisory_id"] == "FG-IR-26-248"
    by_asset = finding_overview(app, principal_a, tenant_a, group_by="asset", sort="open", limit=1)
    assert by_asset["total_groups"] == 2
    assert by_asset["assets"][0]["asset_id"] == str(first)
    assert by_asset["assets"][0]["open_decisions"] == 2
    assert by_asset["assets"][0]["severity_counts"]["CRITICAL"] == 1
    assert by_asset["assets"][0]["severity_counts"]["HIGH"] == 1
    assert by_asset["assets"][0]["severity_counts"]["UNRATED"] == 0
    assert by_asset["product_options"] == [{"vendor": "fortinet", "product": "fortimanager"}]
    second_page = finding_overview(app, principal_a, tenant_a, group_by="asset",
                                   sort="open", limit=1, offset=1)
    assert second_page["assets"][0]["asset_id"] == str(second)
    assert finding_overview(app, principal_a, tenant_a, group_by="asset",
                            search="priority-two")["assets"][0]["asset_id"] == str(second)
    assert finding_overview(app, principal_a, tenant_a, group_by="asset",
                            severity="CRITICAL")["total_groups"] == 1
    assert finding_overview(app, principal_a, tenant_a, asset_id=second)["total_groups"] == 1
    assert finding_overview(app, principal_a, tenant_a, decision="COMPLETE")["items"] == []
    assert finding_overview(app, principal_b, tenant_b, group_by="asset")["assets"] == []
    assert finding_overview(app, principal_b, tenant_b, asset_id=first)["items"] == []
    update_asset_version(app, principal_a, tenant_a, first, "7.4.9", "7.4.12")
    uncertain = finding_overview(app, principal_a, tenant_a, group_by="asset", uncertain_only=True)
    assert uncertain["total_groups"] == 1
    assert uncertain["assets"][0]["asset_id"] == str(first)
    assert uncertain["assets"][0]["uncertain_assessments"] == 2
    assert uncertain["assets"][0]["affected_findings"] == 0
    assert sum(uncertain["assets"][0]["severity_counts"].values()) == 0
    with pytest.raises(ValueError):
        finding_overview(app, principal_a, tenant_a, search=" ")
    with pytest.raises(ValueError):
        finding_overview(app, principal_a, tenant_a, severity="BOGUS")


def test_overview_site_impact_counts_current_and_uncertain_within_tenant(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    north = create_site(app, principal_a, tenant_a, "Synthetic North")
    south = create_site(app, principal_a, tenant_a, "Synthetic South")
    foreign = create_site(app, principal_b, tenant_b, "Synthetic Foreign")
    north_asset = create_asset(app, principal_a, tenant_a, AssetInput(
        north, "north.example", "fortinet", "fortimanager", "7.4.9"))
    south_asset = create_asset(app, principal_a, tenant_a, AssetInput(
        south, "south.example", "fortinet", "fortimanager", "7.4.9"))
    uncertain = create_asset(app, principal_a, tenant_a, AssetInput(
        south, "uncertain.example", "fortinet", "fortimanager", "unreadable"))
    foreign_asset = create_asset(app, principal_b, tenant_b, AssetInput(
        foreign, "foreign.example", "fortinet", "fortimanager", "7.4.9"))
    for asset, tenant, principal in ((north_asset, tenant_a, principal_a),
                                     (south_asset, tenant_a, principal_a),
                                     (uncertain, tenant_a, principal_a),
                                     (foreign_asset, tenant_b, principal_b)):
        evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
    first = finding_overview(app, principal_a, tenant_a)["items"][0]
    other = finding_overview(app, principal_b, tenant_b)["items"][0]
    assert [row["site_name"] for row in other["site_impact"]] == ["Synthetic Foreign"]
    assert first["open_decisions"] == 2 and other["open_decisions"] == 1
    assert {row["product"] for row in first["affected_version_groups"]} >= {"FortiManager"}
    impact = first["site_impact"]
    assert impact == [
        {"site_id": str(south), "site_name": "Synthetic South",
         "affected_assets": 1, "uncertain_assets": 1, "open_devices": 1},
        {"site_id": str(north), "site_name": "Synthetic North",
         "affected_assets": 1, "uncertain_assets": 0, "open_devices": 1},
    ]
    update_asset_version(app, principal_a, tenant_a, south_asset, "7.4.9", "7.4.12")
    impact = finding_overview(app, principal_a, tenant_a)["items"][0]["site_impact"]
    assert impact[1]["site_name"] == "Synthetic South"
    assert impact[1]["affected_assets"] == 0
    assert impact[1]["uncertain_assets"] == 2
    assert impact[1]["open_devices"] == 0
    scoped = finding_overview(app, principal_a, tenant_a, site_id=north)
    assert scoped["items"][0]["site_impact"] == [{
        "site_id": str(north), "site_name": "Synthetic North",
        "affected_assets": 1, "uncertain_assets": 0, "open_devices": 1,
    }]
    assert finding_overview(app, principal_a, tenant_a, site_id=foreign)["items"] == []
    multiselect = finding_overview(app, principal_a, tenant_a,
                                   site_ids=(north, foreign), vendors=("cisco", "fortinet"), limit=1)
    assert multiselect["items"] == scoped["items"]
    assert finding_overview(app, principal_a, tenant_a, site_ids=(north,), vendors=("cisco",))["items"] == []
    device_rows = list_findings(app, principal_a, tenant_a, site_ids=(north, foreign), limit=1)
    assert [row["asset_id"] for row in device_rows] == [north_asset]



def test_kev_badge_requires_exact_affected_cve(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = "CVE-2026-126232"
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic KEV Site")
    affected = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "kev-affected.example", "fortinet", "fortimanager", "7.4.9",
    ))
    unknown = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "kev-unknown.example", "fortinet", "fortimanager", "unreadable",
    ))
    evaluate_asset(app, principal_a, tenant_a, affected, "fortinet", "FG-IR-26-247")
    evaluate_asset(app, principal_a, tenant_a, unknown, "fortinet", "FG-IR-26-247")
    findings = {row["asset_id"]: row for row in list_findings(app, principal_a, tenant_a)}
    assert [entry["cve"] for entry in findings[affected]["matched_kev"]] == ["CVE-2026-126232"]
    assert findings[unknown]["matched_kev"] == []
    assert list_findings(app, principal_b, tenant_b) == []


def assert_status_parity(app, principal, tenant, team=None):
    from beacon.advisory_status import CatalogIndices, advisory_status

    legacy = finding_overview(app, principal, tenant, include_unresolved=True, team_scope=team)
    expected = {(r["vendor"], r["advisory_id"]): r for r in legacy["items"]}
    result = advisory_status(app, principal, team, CatalogIndices())
    assert result["kev_catalog_released_at"] == legacy["kev_catalog_released_at"]
    assert len(result["items"]) == len(expected)
    for row in result["items"]:
        previous = expected[row["vendor"], row["advisory_id"]]
        assert row == {field: previous.get(field, []) for field in row}


@pytest.mark.parametrize("size", [43, 100])
def test_compact_advisory_scope(tenant_context, size):
    from time import perf_counter

    from sqlalchemy import event

    from beacon.advisory_status import CatalogIndices, advisory_status

    owner, app, a, b, local, (foreign, viewer) = tenant_context
    operator, technician = TrustedPrincipal(uuid4()), TrustedPrincipal(uuid4())
    tenants = [a, b, *[uuid4() for _ in range(size - 2)]]
    with owner.begin() as conn:
        conn.execute(insert(Tenant), [{"id": t, "name": f"Synthetic {i}"} for i, t in enumerate(tenants[2:])])
        conn.execute(insert(MspGrant), [{"principal_id": operator.id, "role": "admin"},
                                        {"principal_id": technician.id, "role": "analyst"}])
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = "CVE-2026-126232"
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    for tenant in tenants:
        site = create_site(app, operator, tenant, "Synthetic")
        device = create_asset(app, operator, tenant, AssetInput(
            site, "gateway.example", "fortinet", "fortimanager", "7.4.9",
        ))
        evaluate_asset(app, operator, tenant, device, "fortinet", "FG-IR-26-247")
    limited = TrustedPrincipal(uuid4())
    with owner.begin() as conn:
        conn.execute(insert(PrincipalGrant), dict(principal_id=limited.id, tenant_id=a, role="analyst"))
    for principal in (local, viewer, limited):
        assert_status_parity(app, principal, a)
    assert_status_parity(app, foreign, b)
    indices = CatalogIndices()
    cold = advisory_status(app, technician, None, indices)
    assert cold["items"][0]["open_decisions"] == size
    assert cold["items"][0]["open_kev_cves"] == ["CVE-2026-126232"]
    statements = []

    @event.listens_for(app, "before_cursor_execute")
    def count_reads(conn, cursor, statement, params, context, many):
        statements.append(statement)

    start = perf_counter()
    assert advisory_status(app, operator, None, indices) == cold
    print("synthetic status", size, round((perf_counter() - start) * 1000), "ms", len(statements), "SQL")
    assert not any("raw_evidence" in sql for sql in statements)
    config = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"], a, viewer.id)
    with TestClient(create_app(config)) as client:
        path = "/api/msp/advisory-status"
        assert client.get(path, params={"workspace_id": b}).status_code == 403
        assert client.get(path, params={"team_scope": " "}).status_code == 422
        assert client.get(path, headers={"X-Beacon-Tenant": str(b)}).status_code == 403
        original = client.get("/api/advisories").json()["items"][0]
        assert original.pop("asset_impact")["affected_assets"] == 1
        assert client.get("/api/advisories?include_asset_impact=false").json()["items"] == [original]
        assert client.get(path).json()["items"][0]["affected_assets"] == 1
        with owner.begin() as conn:
            conn.execute(update(Asset).where(Asset.tenant_id == a).values(version="7.4.10"))
        changed = client.get(path).json()["items"][0]
        assert changed["pending_recheck"] == 1 and not changed["open_kev_cves"]
        with owner.begin() as conn:
            conn.execute(delete(PrincipalGrant).where(PrincipalGrant.principal_id == viewer.id))
        assert client.get(path).json()["items"] == []


def test_operational_summary_deduplicates_and_prioritizes_only_open_matched_kev(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    non_kev = CSAF_RAW.replace(b"FG-IR-26-247", b"FG-IR-26-999").replace(
        b"fg-ir-26-247", b"fg-ir-26-999",
    ).replace(b"CVE-2026-126232", b"CVE-2026-900003").replace(b'"HIGH"', b'"CRITICAL"')
    import_csaf(owner, non_kev, CSAF_URL.replace("26-247", "26-999"))
    north = create_site(app, principal_a, tenant_a, "Synthetic North KEV")
    south = create_site(app, principal_a, tenant_a, "Synthetic South KEV")
    foreign = create_site(app, principal_b, tenant_b, "Synthetic Foreign KEV")
    assets = [
        create_asset(app, principal_a, tenant_a, AssetInput(site, host, "fortinet", "fortimanager", version))
        for site, host, version in ((north, "a.example", "7.4.9"), (south, "b.example", "7.4.9"),
                                    (north, "unknown.example", "unreadable"))
    ]
    for asset in assets:
        for advisory in ("FG-IR-26-247", "FG-IR-26-999"):
            evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", advisory)
    assert finding_overview(app, principal_a, tenant_a)["kev_open_advisories"] is None
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = "CVE-2026-126232"
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    overview = finding_overview(app, principal_a, tenant_a, limit=1, decision="OPEN", sort="priority")
    assert [overview[key] for key in ("open_advisories", "open_assets", "open_sites",
                                      "uncertain_advisories", "catalog_advisories", "kev_open_advisories"
                                      )] == [2, 2, 2, 2, 2, 1]
    first, = overview["items"]
    assert first["advisory_id"] == "FG-IR-26-247" and first["open_kev_cves"] == ["CVE-2026-126232"]
    assert_status_parity(app, principal_a, tenant_a)
    foreign_scope = finding_overview(app, principal_a, tenant_a, site_id=foreign)
    assert foreign_scope["open_sites"] == foreign_scope["kev_open_advisories"] == 0
    south_scope = finding_overview(app, principal_a, tenant_a, site_id=south)
    assert south_scope["open_sites"] == south_scope["open_assets"] == 1
    assert [item["asset_id"] for item in list_findings(
        app, principal_a, tenant_a, site_id=north, limit=1, uncertain_only=True,
    )] == [assets[2]]

    finding, = list_findings(app, principal_a, tenant_a, asset_id=assets[0], advisory_id="FG-IR-26-247")
    change_workflow(app, principal_a, tenant_a, assets[0], "fortinet", "FG-IR-26-247",
                    WorkflowChange("RESOLVED", "Maintenance complete", None,
                                   finding["latest_revision_sha256"], finding["latest_asset_fingerprint"]))
    update_asset_version(app, principal_a, tenant_a, assets[1], "7.4.9", "7.4.10")
    updated = finding_overview(app, principal_a, tenant_a, decision="OPEN", sort="priority")
    assert updated["kev_open_advisories"] == 0
    assert_status_parity(app, principal_a, tenant_a)
    assert [row["advisory_id"] for row in updated["items"]] == ["FG-IR-26-999"]
    recheck, = list_findings(app, principal_a, tenant_a, site_id=south,
                             advisory_id="FG-IR-26-247", uncertain_only=True)
    assert recheck["asset_id"] == assets[1] and recheck["evaluation_stale"] is True


def test_version_edit_preserves_observation_and_rechecks_finding(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Version Edit Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "version-edit.example", "fortinet", "fortimanager", "7.4.9",
    ))
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    assert list_findings(app, principal_a, tenant_a)[0]["match_state"] == "AFFECTED"
    assert list_assets(app, principal_a, tenant_a)[0]["assessment"] == {
        "affected": 1, "unknown": 0, "pending_recheck": 0,
    }
    changed = update_asset_version(app, principal_a, tenant_a, asset,
                                   "7.4.9", "7.4.9 build6002")
    assert changed["changed"] is True
    detail = get_asset_detail(app, principal_a, tenant_a, asset)
    assert detail is not None and len(detail["observations"]) == 1
    assert detail["observations"][0]["source"] == "MANUAL"
    assert get_asset_detail(app, principal_b, tenant_b, asset) is None
    assert list_findings(app, principal_a, tenant_a)[0]["evaluation_stale"] is True
    assert list_assets(app, principal_a, tenant_a)[0]["assessment"] == {
        "affected": 0, "unknown": 0, "pending_recheck": 1,
    }
    assert b"evaluation_stale" in export_findings(app, principal_a, tenant_a)
    with pytest.raises(AssetConflict):
        update_asset_version(app, principal_a, tenant_a, asset, "7.4.9", "7.4.10")
    with pytest.raises(PermissionError):
        update_asset_version(app, viewer_a, tenant_a, asset, "7.4.9 build6002", "7.4.10")
    with pytest.raises(LookupError):
        update_asset_version(app, principal_b, tenant_b, asset, "7.4.9", "7.4.10")
    with owner.begin() as connection:
        connection.execute(EvaluationJob.__table__.update().where(
            EvaluationJob.tenant_id == tenant_a, EvaluationJob.asset_id == asset,
        ).values(status="DONE"))
    assert reconcile_tenant(app, principal_a, tenant_a) == 1
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    finding = list_findings(app, principal_a, tenant_a)[0]
    assert finding["match_state"] == "UNKNOWN" and finding["evaluation_stale"] is False
    assert finding["matched_cves"] == []
    assert finding["matched_cvss_scores"] == []
    assert list_assets(app, principal_a, tenant_a)[0]["assessment"] == {
        "affected": 0, "unknown": 1, "pending_recheck": 0,
    }
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(AssetObservation)) == 1
        assert connection.scalar(select(func.count()).select_from(EvaluationHistory)) == 2
    with pytest.raises(DBAPIError):
        with owner.begin() as connection:
            connection.execute(AssetObservation.__table__.update().values(new_version="changed"))
    assert "ASSET_VERSION_CHANGED" in {entry["action"] for entry in list_audit(app, principal_a, tenant_a)}
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        observations = client.get(f"/api/assets/{asset}").json()["observations"]
        assert observations[0]["new_version"] == "7.4.9 build6002"
        assert client.patch(f"/api/assets/{asset}/version", json={
            "expected_version": "7.4.9", "new_version": "7.4.10",
        }).status_code == 409


def test_affected_finding_reopens_after_version_returns(tenant_context):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Reopen Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "reopen.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    update_asset_version(app, principal_a, tenant_a, asset, "7.4.9", "7.4.9 build6002")
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    update_asset_version(app, principal_a, tenant_a, asset, "7.4.9 build6002", "7.4.9")
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    with app.begin() as connection:
        connection.execute(select(func.set_config("beacon.tenant_id", str(tenant_a), True)))
        events = connection.scalars(select(NotificationOutbox.event_type).where(
            NotificationOutbox.tenant_id == tenant_a,
            NotificationOutbox.asset_id == asset,
        ).order_by(NotificationOutbox.event_type)).all()
    assert events == ["NEW_AFFECTED", "REOPENED_AFFECTED"]


def test_csv_import_to_durable_job_to_finding(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Queued Site")
    raw = csv_rows(site, "queued.example")
    preview = preview_asset_csv(app, principal_a, tenant_a, raw)
    imported = commit_asset_csv(app, principal_a, tenant_a, raw, preview.sha256)
    assert len(imported) == 1
    with app.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(EvaluationJob)) == 0
    assert process_one(app, principal_b, tenant_b) is None
    completed = process_one(app, principal_a, tenant_a)
    assert completed is not None and completed["status"] == "DONE"
    assert completed["match_state"] == "AFFECTED"
    assert process_one(app, principal_a, tenant_a) is None
    finding = list_findings(app, principal_a, tenant_a)
    assert len(finding) == 1 and finding[0]["hostname"] == "queued.example"
    with owner.connect() as connection:
        statuses = connection.execute(select(EvaluationJob.status)).scalars().all()
        assert statuses == ["DONE"]
        assert connection.scalar(select(func.count()).select_from(NotificationOutbox)) == 1


@pytest.mark.parametrize("clock", [
    datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC),
    datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC),
])
def test_first_assessment_runs_while_fortinet_history_is_pending(
    tenant_context, tmp_path, monkeypatch, clock,
):
    from datetime import date

    from beacon.source_health import record_fortinet_history

    # Freeze the API's UTC calendar clock at both sides of the year boundary.
    class FixedHistoryDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.astimezone(tz) if tz is not None else clock.astimezone().replace(tzinfo=None)

    cutoff = date(clock.year - 2, 1, 1)
    owner, app, tenant, _other, principal, _others = tenant_context
    monkeypatch.setenv("BEACON_RUNTIME_FORTINET_HISTORY_ENABLED", "1")
    monkeypatch.setenv("BEACON_ADVISORY_HISTORY_YEARS", "3")
    monkeypatch.setattr("beacon.fortinet_history_checkpoint.MIN_REQUEST_INTERVAL", 0)
    site = create_site(app, principal, tenant, "Synthetic site")
    asset = create_asset(app, principal, tenant, AssetInput(
        site, "first-assessment.example", "fortinet", "fortimanager", "7.4.9",
    ))
    def fetch(_url, kind):
        assert kind == "catalog"
        return (
            b'<select id="product_filter">'
            b'<option value="FortiManager" selected>FortiManager</option></select>'
            b'<p>Total: <b>1</b></p>'
            b'<section class="table-body"><b>FG-IR-24-999 Synthetic advisory</b></section>'
        )

    discovery = sync_historical_catalog(owner, tmp_path, 1, fetch, cutoff=cutoff)
    assert discovery["outcomes"] == {"PENDING": 1}
    record_fortinet_history(owner, discovery, 1)
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    reconcile_tenant(app, principal, tenant)
    assert process_one(app, principal, tenant)["match_state"] == "AFFECTED"
    assert list_findings(app, principal, tenant, asset_id=asset)[0]["match_state"] == "AFFECTED"
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant, principal.id)
    with TestClient(create_app(settings)) as client:
        monkeypatch.setattr("beacon.api.datetime", FixedHistoryDateTime)
        response = client.get("/api/context")
        assert response.status_code == 200
        context = response.json()
        assert context["fortinet_history_enabled"] is True
        assert context["fortinet_history_years"] == 3
        latest = context["fortinet_history"]["latest"]
        assert latest["status"] == "PENDING" and latest["pending"] == 1
        assert latest["discovered_ids"] == 1 and latest["history_cutoff"] == cutoff.isoformat()
        assert context["source_health"] == context["source_health_by_vendor"]["fortinet"]["latest_run"]
        assert context["source_health_by_vendor"]["fortinet"]["history"] == {
            "mode": "separate", "enabled": True, "years": 3, "latest": latest,
        }
        monkeypatch.setenv("BEACON_RUNTIME_FORTINET_HISTORY_ENABLED", "0")
        assert client.get("/api/context").json()["fortinet_history_enabled"] is False


def test_first_assessment_runs_while_cisco_history_is_pending(tenant_context, tmp_path, monkeypatch):
    from tools.run_cisco_source_worker import sync_cycle

    owner, app, tenant, _other, principal, _others = tenant_context
    # The integration database is reused across tests; start with empty source history.
    with owner.begin() as connection:
        connection.execute(text("TRUNCATE ingestion_runs"))
    legacy = "2017/cisco-sa-synthetic-firewall.json"
    newest = "2026/cisco-sa-synthetic-unrelated.json"
    legacy_raw = (ROOT / "tests/fixtures/cisco/synthetic-cisco-firewall.json").read_bytes()
    legacy_id = Path(legacy).stem
    digest = hashlib.sha256(legacy_raw).hexdigest()
    monkeypatch.setattr("beacon.cisco_matching.REVIEWED_FIREWALL_REVISIONS", {(legacy_id, digest)})
    monkeypatch.setattr("beacon.cisco_product_scope.REVIEWED_FIREWALL_REVISIONS", {(legacy_id, digest)})
    newest_raw = json.dumps({
        "document": {"csaf_version": "2.0", "tracking": {"id": Path(newest).stem, "status": "final"}},
        "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
            "branches": [{"category": "product_family", "name": "Synthetic unrelated product"}]}]},
    }).encode()
    payloads = {
        PROVIDER_URL: json.dumps({
            "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
            "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"},
        }).encode(),
        INDEX_URL: f"{legacy}\n{newest}\n".encode(),
        CHANGES_URL: f"{legacy},2017-01-01T00:00:00Z\n{newest},2026-12-19T00:00:00Z\n".encode(),
    }
    for path, data in ((legacy, legacy_raw), (newest, newest_raw)):
        payloads[BASE_URL + path] = data
        payloads[BASE_URL + path + ".sha512"] = (
            f"{hashlib.sha512(data).hexdigest()}  {Path(path).name}\n".encode()
        )

    site = create_site(app, principal, tenant, "Synthetic mixed-age deployment")
    source = (
        "site_id,hostname,vendor,product,version,platform,edition,model\n"
        f"{site},fortinet.example.test,fortinet,fortimanager,7.4.9,,,\n"
        f"{site},legacy-cisco.example.test,cisco,asa,9.20.3.4,,,FPR-1010\n"
    ).encode()
    preview = preview_asset_csv(app, principal, tenant, source)
    assert not preview.problems
    fortinet, cisco = commit_asset_csv(app, principal, tenant, source, preview.sha256)

    run = sync_cycle(owner, tmp_path, 1, payloads.__getitem__, supported_families=True, include_history=True)
    assert run["status"] == "PENDING" and run["pending"] == 1
    assert run["imported"] == 0
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    reconcile_tenant(app, principal, tenant)
    assert process_one(app, principal, tenant)["match_state"] == "AFFECTED"
    assert list_findings(app, principal, tenant, asset_id=fortinet)[0]["match_state"] == "AFFECTED"
    assert not list_findings(app, principal, tenant, asset_id=cisco)
    assets = {row["id"]: row for row in list_assets(app, principal, tenant)}
    assert not (assets[cisco].get("assessment") or {}).get("not_affected")
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant, principal.id)
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/context")
        assert response.status_code == 200
        cisco_health = response.json()["source_health_by_vendor"]["cisco"]
        assert cisco_health["latest_run"]["pending_count"] == 1
        assert cisco_health["last_complete_sync"] is None
        assert cisco_health["history"]["mode"] == "combined"
        assert cisco_health["history"]["latest"]["pending_count"] == 1

    resumed = sync_cycle(
        owner, tmp_path, 1, payloads.__getitem__, supported_families=True, include_history=True,
    )
    assert resumed["status"] == "COMPLETE" and resumed["new_revisions"] == 1
    reconcile_tenant(app, principal, tenant)
    assert process_one(app, principal, tenant)["match_state"] == "AFFECTED"
    assert list_findings(app, principal, tenant, asset_id=cisco)[0]["match_state"] == "AFFECTED"


def test_inventory_labels_route_csv_jobs_without_rewriting_observations(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _) = tenant_context
    source = json.loads(CSAF_RAW)
    source["vulnerabilities"] = [{
        **source["vulnerabilities"][0],
        "product_status": {"known_affected": ["FortiOS 7.4 all versions"]},
        "notes": [],
    }]
    import_csaf(owner, json.dumps(source).encode(), CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic identity coverage")
    raw = (
        "site_id,hostname,vendor,product,version,platform,edition,model\n"
        f"{site},gate.example,FORTINET,FortiOS,7.4.9,,,FG-100F\n"
        f"{site},manager.example,Fortinet,FortiManager,7.4.9,,,\n"
        f"{site},switch.example,Fortinet,FortiSwitchOS,7.4.9,,,\n"
        f"{site},mail.example,Fortinet,FortiMail,7.4.9,,,\n"
        f"{site},gate-ambiguous.example,Fortinet,FortiOS,7.4.9 build9999,,,FG-100F\n"
    ).encode()
    preview = preview_asset_csv(app, principal_a, tenant_a, raw)
    assert preview.problems == ()
    assert [(row.row, row.code) for row in preview.warnings] == [(6, "UNSUPPORTED_VERSION_FORMAT")]
    gate, manager, switch, mail, ambiguous = commit_asset_csv(app, principal_a, tenant_a, raw, preview.sha256)
    saved = get_asset(app, principal_a, tenant_a, gate)
    assert (saved["vendor"], saved["product"], saved["version"], saved["model"]) == (
        "FORTINET", "FortiOS", "7.4.9", "FG-100F",
    )
    assets = {asset["id"]: asset for asset in list_assets(app, principal_a, tenant_a)}
    assert assets[gate]["assessment"]["unassessed"] == 1
    with owner.begin() as connection:
        assert set(connection.scalars(select(EvaluationJob.asset_id))) == {gate, ambiguous}
        connection.execute(EvaluationJob.__table__.delete().where(EvaluationJob.asset_id == gate))
    # A row already in inventory (without an initial enqueue) must be found too.
    assert reconcile_tenant(app, principal_a, tenant_a) == 1
    assert process_one(app, principal_b, tenant_b) is None
    results = [process_one(app, principal_a, tenant_a) for _ in range(2)]
    assert {result["match_state"] for result in results} == {"AFFECTED", "UNKNOWN"}
    assert process_one(app, principal_a, tenant_a) is None
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    assert list_findings(app, principal_a, tenant_a, asset_id=gate)[0]["match_state"] == "AFFECTED"
    assert list_findings(app, principal_a, tenant_a, asset_id=ambiguous)[0]["match_state"] == "UNKNOWN"
    for asset_id in (manager, switch, mail):
        assert list_findings(app, principal_a, tenant_a, asset_id=asset_id) == []
    assert list_findings(app, principal_b, tenant_b) == []


def test_evaluation_job_retries_and_stops_after_three_failures(tenant_context, monkeypatch):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Retry Site")
    create_asset(app, principal_a, tenant_a, AssetInput(
        site, "retry.example", "fortinet", "fortimanager", "7.4.9",
    ))

    def fail(*_args, **_kwargs):
        raise RuntimeError("synthetic worker failure")

    monkeypatch.setattr("beacon.findings.evaluate_asset", fail)
    for attempt in (1, 2, 3):
        result = process_one(app, principal_a, tenant_a)
        assert result is not None and result["attempts"] == attempt
        assert result["status"] == ("FAILED" if attempt == 3 else "PENDING")
        with owner.begin() as connection:
            connection.execute(EvaluationJob.__table__.update().values(
                next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
            ))
    assert process_one(app, principal_a, tenant_a) is None
    with owner.connect() as connection:
        row = connection.execute(select(EvaluationJob.status, EvaluationJob.attempts,
                                        EvaluationJob.last_error_type)).one()
        assert row == ("FAILED", 3, "RuntimeError")


def test_new_advisory_revision_requeues_existing_tenant_asset(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Revision Queue Site")
    create_asset(app, principal_a, tenant_a, AssetInput(
        site, "requeue.example", "fortinet", "fortimanager", "7.4.9",
    ))
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    changed = json.loads(CSAF_RAW)
    changed["document"]["tracking"]["current_release_date"] = "2026-11-26T00:00:00"
    import_csaf(owner, json.dumps(changed).encode(), CSAF_URL)
    assert list_assets(app, principal_a, tenant_a)[0]["assessment"] == {
        "affected": 0, "unknown": 0, "pending_recheck": 1,
    }
    pending = list_findings(app, principal_a, tenant_a)[0]
    assert pending["evaluation_stale"] is True and pending["recheck_reason"] == "ADVISORY"
    assert reconcile_tenant(app, principal_b, tenant_b) == 0
    assert reconcile_tenant(app, principal_a, tenant_a) == 1
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    assert list_assets(app, principal_a, tenant_a)[0]["assessment"] == {
        "affected": 1, "unknown": 0, "pending_recheck": 0,
    }
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(EvaluationHistory)) == 2
        assert connection.scalar(select(func.count()).select_from(NotificationOutbox)) == 1


def test_reviewed_cvrf_fallback_evaluates_and_preserves_primary_history(
    tenant_context, tmp_path, monkeypatch
):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    advisory_id = "FG-IR-21-165"
    primary_url = "https://filestore.fortinet.com/fortiguard/psirt/csaf_synthetic_fg-ir-21-165.json"
    cvrf_url = f"https://fortiguard.fortinet.com/psirt/cvrf/{advisory_id}"
    xml = (ROOT / "tests/fixtures/fortinet-cvrf/synthetic-fg-ir-21-165.xml").read_bytes()
    digest = hashlib.sha256(xml).hexdigest()
    monkeypatch.setattr("beacon.matching.REVIEWED_CVRF_REVISIONS", {(advisory_id, digest)})
    monkeypatch.setattr("beacon.fortinet_history_checkpoint.MIN_REQUEST_INTERVAL", 0)
    primary = json.loads(CSAF_RAW)
    primary["document"]["tracking"]["id"] = advisory_id
    affected_entries = primary.pop("vulnerabilities")
    empty = json.dumps(primary).encode()
    first = import_csaf(owner, empty, primary_url)

    def fetch(url, kind):
        if kind == "catalog":
            return (
                '<select id="product_filter">'
                '<option value="FortiManager" selected>FortiManager</option></select>'
                '<p>Total: <b>1</b></p>'
                f'<section class="table-body"><b>{advisory_id} Synthetic advisory</b></section>'
            ).encode()
        if kind == "csaf":
            assert url == primary_url
            return empty
        if kind == "cvrf":
            assert url == cvrf_url
            return xml
        return (
            f"<table><tr><td>IR Number</td><td>{advisory_id}</td></tr></table>"
            f'<a href="/psirt/csaf/{advisory_id}?csaf_url={primary_url}">CSAF</a>'
            f'<a href="/psirt/cvrf/{advisory_id}">CVRF</a>'
        ).encode()

    discovery = sync_historical_catalog(owner, tmp_path, 1, fetch)
    assert discovery["catalog_discovered"] is True and discovery["outcomes"] == {"PENDING": 1}
    result = sync_historical_catalog(owner, tmp_path, 1, fetch)
    assert result["complete"] is True and result["outcomes"] == {"IMPORTED": 1}
    assert result["source_formats"] == {"CVRF": 1}
    assert (tmp_path / "cvrf" / advisory_id / f"{digest}.xml").read_bytes() == xml
    replay = backfill_historical(owner, tmp_path, [advisory_id], fetch)
    assert replay["items"][0]["status"] == "ALREADY_PRESENT"
    site = create_site(app, principal_a, tenant_a, "Synthetic CVRF site")
    asset_id = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "historical.example", "fortinet", "fortimanager", "7.0.2",
    ))
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    finding, = list_findings(app, principal_a, tenant_a, match_state="AFFECTED")
    assert finding["asset_id"] == asset_id and finding["latest_revision_sha256"] == digest
    assert finding["matched_cves"] == ["CVE-2026-900099", "CVE-2026-900100"]
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = finding["matched_cves"][1]
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    assert_status_parity(app, principal_a, tenant_a)
    assert finding["evidence_pointers"] == [
        "/cvrf:cvrfdoc/Vulnerability[1]/ProductStatuses/Status[1]/ProductID[1]",
    ]
    assert list_findings(app, principal_b, tenant_b) == []
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        catalog = client.get("/api/advisories").json()["items"]
        assert catalog[0]["content_sha256"] == digest
        assert catalog[0]["affected_products"] == ["FortiManager"]
        revision = client.get(f"/api/advisories/fortinet/{advisory_id}/revisions/{digest}").json()
        assert revision["source_format"] == "CVRF" and revision["cves"] == finding["matched_cves"]
        assert "raw_evidence" not in revision
    primary["document"]["title"] = "Synthetic newer but empty CSAF"
    import_csaf(owner, json.dumps(primary).encode(), primary_url)
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    primary["vulnerabilities"] = affected_entries
    resumed = import_csaf(owner, json.dumps(primary).encode(), primary_url)
    assert reconcile_tenant(app, principal_a, tenant_a) == 1
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    current, = list_findings(app, principal_a, tenant_a)
    assert current["latest_revision_sha256"] == resumed["content_sha256"]
    with owner.connect() as connection:
        hashes = set(connection.scalars(select(AdvisoryRevision.content_sha256)))
    assert {first["content_sha256"], digest, resumed["content_sha256"]} <= hashes


def test_on_prem_exclusion_surfaces_in_asset_counts_without_notification(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic explicit exclusion")
    asset_id = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "excluded.example", "fortinet", "fortianalyzer", "7.4.12",
    ))
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    finding, = list_findings(app, principal_a, tenant_a, match_state="NOT_AFFECTED")
    assert finding["asset_id"] == asset_id
    assert finding["evidence_pointers"] == ["/vulnerabilities/0/product_status/known_not_affected/2"]
    assert list_assets(app, principal_a, tenant_a)[0]["assessment"] == {
        "affected": 0, "unknown": 0, "pending_recheck": 0, "not_affected": 1,
    }
    assert list_findings(app, principal_b, tenant_b, match_state="NOT_AFFECTED") == []
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(NotificationOutbox)) == 0


def test_fortinet_parser_revision_requeues_same_source_bytes(tenant_context, monkeypatch):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Parser Revision Site")
    create_asset(app, principal_a, tenant_a, AssetInput(
        site, "parser.example", "fortinet", "fortimanager", "7.4.9",
    ))
    with monkeypatch.context() as patcher:
        patcher.setattr("beacon.findings.FORTINET_PARSER_REVISION", "previous-parser")
        assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
        assert reconcile_tenant(app, principal_a, tenant_a) == 0
    assert list_findings(app, principal_a, tenant_a)[0]["evaluation_stale"] is True
    assert reconcile_tenant(app, principal_b, tenant_b) == 0
    assert reconcile_tenant(app, principal_a, tenant_a) == 1
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    assert list_findings(app, principal_a, tenant_a)[0]["evaluation_stale"] is False
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(EvaluationHistory)) == 2
        assert connection.scalar(select(func.count()).select_from(NotificationOutbox)) == 1


def test_verified_build_requeues_only_matching_fortianalyzer_inventory(tenant_context, monkeypatch):
    from beacon.matching import FORTIANALYZER_VERIFIED_BUILDS, VERIFIED_INSTALLED_RELEASES

    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic FortiAnalyzer Build")
    raw = "v7.4.11-build2804"
    tagged = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "verified-build.example", "fortinet", "fortianalyzer", raw,
    ))
    bare = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "bare-version.example", "fortinet", "fortianalyzer", "7.4.11",
    ))
    with monkeypatch.context() as patch:
        patch.delitem(FORTIANALYZER_VERIFIED_BUILDS, raw)
        patch.delitem(VERIFIED_INSTALLED_RELEASES, ("fortianalyzer", raw))
        assert {process_one(app, principal_a, tenant_a)["match_state"] for _ in range(2)} == {
            "AFFECTED", "UNKNOWN",
        }
        assert reconcile_tenant(app, principal_a, tenant_a) == 0
    findings = {row["asset_id"]: row for row in list_findings(app, principal_a, tenant_a)}
    assert findings[tagged]["evaluation_stale"] is True
    assert findings[bare]["evaluation_stale"] is False
    assert reconcile_tenant(app, principal_b, tenant_b) == 0
    assert reconcile_tenant(app, principal_a, tenant_a) == 1
    assert process_one(app, principal_a, tenant_a)["match_state"] == "AFFECTED"
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    assert {row["id"]: row["version"] for row in list_assets(app, principal_a, tenant_a)}[tagged] == raw
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(EvaluationHistory)) == 3
        assert connection.scalar(select(func.count()).select_from(NotificationOutbox)) == 2


def test_parser_revision_new_positive_notifies_once(tenant_context, monkeypatch):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Parser Positive Site")
    create_asset(app, principal_a, tenant_a, AssetInput(
        site, "cloud-unknown.example", "fortinet", "fortimanager_cloud", "7.4.9",
    ))
    with monkeypatch.context() as patcher:
        patcher.setattr("beacon.findings.FORTINET_PARSER_REVISION", "previous-parser")
        patcher.setattr("beacon.findings.evaluate_csaf", lambda raw, _url, _asset: Applicability(
            "UNKNOWN", "UNKNOWN", "FG-IR-26-247", hashlib.sha256(raw).hexdigest(), (),
            "previous parser could not map Cloud product",
        ))
        assert process_one(app, principal_a, tenant_a)["match_state"] == "UNKNOWN"
    assert reconcile_tenant(app, principal_a, tenant_a) == 1
    assert process_one(app, principal_a, tenant_a)["match_state"] == "AFFECTED"
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(EvaluationHistory)) == 2
        assert connection.scalar(select(func.count()).select_from(NotificationOutbox)) == 1


def test_audit_is_append_only_scoped_and_minimal(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    site = create_site(app, principal_a, tenant_a, "Synthetic Audit Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "audit.example", "fortinet", "fortimanager", "7.4.9",
    ))
    events = list_audit(app, principal_a, tenant_a)
    assert {item["action"] for item in events} == {"SITE_CREATED", "ASSET_CREATED"}
    assert {item["object_id"] for item in events} == {site, asset}
    assert all("hostname" not in item and "reason" not in item for item in events)
    assert list_audit(app, principal_b, tenant_b) == []
    with pytest.raises(PermissionError):
        list_audit(app, viewer_a, tenant_a)
    with pytest.raises(PermissionError):
        list_audit(app, principal_b, tenant_a)
    with app.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(AuditEvent)) == 0
    with pytest.raises(DBAPIError):
        with owner.begin() as connection:
            connection.execute(AuditEvent.__table__.update().values(action="SITE_CREATED"))
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        rows = client.get("/api/audit").json()["items"]
        assert {row["record_label"] for row in rows} == {"Synthetic Audit Site", "audit.example"}
        assert all(row.get("reason") is None for row in rows)
        foreign_site = create_site(app, principal_b, tenant_b, "Foreign synthetic audit site")
        fixed = datetime(2026, 12, 12, 11, 0, tzinfo=UTC)
        with owner.begin() as conn:
            conn.execute(insert(AuditEvent), [
                {"tenant_id": tenant_a, "id": uuid4(), "actor_id": principal_a.id,
                 "action": "SITE_CREATED", "object_id": object_id, "created_at": when}
                for object_id, when in [
                    (site, fixed), (foreign_site, fixed + timedelta(minutes=45)),
                    (site, fixed + timedelta(hours=2)),
                ]
            ])
        response = client.get("/api/audit", params={
            "time_from": fixed.isoformat(), "time_to": (fixed + timedelta(hours=1)).isoformat(),
        })
        assert response.status_code == 200
        events_in_window = response.json()["items"]
        assert [(row["object_id"], row["record_label"]) for row in events_in_window] == [
            (str(foreign_site), None), (str(site), "Synthetic Audit Site"),
        ]
        for params in [
            {"time_from": "2026-12-12T11:00:00"},
            {"time_from": "2026-12-12T12:00:00Z", "time_to": "2026-12-12T11:00:00Z"},
            {"date_from": "2026-12-12", "time_from": fixed.isoformat()},
        ]:
            assert client.get("/api/audit", params=params).status_code == 422


def test_notification_outbox_delivery_is_scoped_and_idempotent(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Notification Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "notify.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    sent = []
    assert process_notification_one(app, principal_b, tenant_b, sent.append) is None
    with pytest.raises(PermissionError):
        process_notification_one(app, viewer_a, tenant_a, sent.append)
    result = process_notification_one(app, principal_a, tenant_a, sent.append)
    assert result is not None and result["status"] == "DELIVERED"
    assert len(sent) == 1 and sent[0].tenant_id == tenant_a and sent[0].asset_id == asset
    notice = list_notifications(app, principal_a, tenant_a)[0]
    assert notice["status"] == "DELIVERED"
    assert notice["asset_hostname"] == "notify.example"
    assert list_notifications(app, principal_b, tenant_b) == []
    with pytest.raises(PermissionError):
        list_notifications(app, viewer_a, tenant_a)
    assert process_notification_one(app, principal_a, tenant_a, sent.append) is None
    assert len(sent) == 1
    assert [entry["action"] for entry in list_audit(app, principal_a, tenant_a)].count(
        "NOTIFICATION_DELIVERED",
    ) == 1
    assert list_audit(app, principal_b, tenant_b) == []
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        notice = client.get("/api/notifications").json()["items"][0]
        assert notice["status"] == "DELIVERED"
        assert notice["asset_hostname"] == "notify.example"


def test_notification_outbox_retries_then_fails_without_external_send(tenant_context):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Delivery Retry Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "delivery-retry.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")

    def fail(_event):
        raise RuntimeError("synthetic delivery failure")

    for attempt in (1, 2, 3):
        result = process_notification_one(app, principal_a, tenant_a, fail)
        assert result is not None and result["attempts"] == attempt
        assert result["status"] == ("FAILED" if attempt == 3 else "PENDING")
        with owner.begin() as connection:
            connection.execute(NotificationOutbox.__table__.update().values(
                next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
            ))
    assert process_notification_one(app, principal_a, tenant_a, fail) is None
    assert [entry["action"] for entry in list_audit(app, principal_a, tenant_a)].count(
        "NOTIFICATION_FAILED",
    ) == 1
    with owner.connect() as connection:
        row = connection.execute(select(NotificationOutbox.status, NotificationOutbox.attempts,
                                        NotificationOutbox.last_error_type)).one()
        assert row == ("FAILED", 3, "RuntimeError")


def test_expired_final_notification_lease_is_audited_once(tenant_context):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Expired Lease Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "expired-lease.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    with owner.begin() as connection:
        connection.execute(NotificationOutbox.__table__.update().values(
            status="RUNNING", attempts=3,
            lease_until=datetime.now(UTC) - timedelta(seconds=1),
        ))
    assert process_notification_one(app, principal_a, tenant_a, lambda _event: None) is None
    assert process_notification_one(app, principal_a, tenant_a, lambda _event: None) is None
    with owner.connect() as connection:
        row = connection.execute(select(NotificationOutbox.status,
                                        NotificationOutbox.last_error_type)).one()
    assert row == ("FAILED", "LeaseExpired")
    assert [entry["action"] for entry in list_audit(app, principal_a, tenant_a)].count(
        "NOTIFICATION_FAILED",
    ) == 1


@pytest.mark.parametrize("late_failure", [False, True])
def test_late_notification_result_does_not_change_finalized_lease(tenant_context, late_failure):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Late Delivery Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "late-delivery.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    with owner.begin() as connection:
        connection.execute(update(NotificationOutbox).where(
            NotificationOutbox.tenant_id == tenant_a, NotificationOutbox.asset_id == asset,
        ).values(attempts=2))

    def deliver(event):
        with owner.begin() as connection:
            connection.execute(update(NotificationOutbox).where(
                NotificationOutbox.tenant_id == tenant_a, NotificationOutbox.id == event.event_id,
            ).values(lease_until=datetime.now(UTC) - timedelta(seconds=1)))
        assert process_notification_one(app, principal_a, tenant_a, lambda _event: None) is None
        if late_failure:
            raise RuntimeError("synthetic late delivery failure")

    assert process_notification_one(app, principal_a, tenant_a, deliver) is None
    event = list_notifications(app, principal_a, tenant_a)[0]
    assert (event["status"], event["last_error_type"]) == ("FAILED", "LeaseExpired")
    actions = [entry["action"] for entry in list_audit(app, principal_a, tenant_a)]
    assert actions.count("NOTIFICATION_FAILED") == 1
    assert "NOTIFICATION_DELIVERED" not in actions


def test_tenant_outbox_to_synthetic_webhook_delivery(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Webhook Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "webhook.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    destination = WebhookDestination(tenant_a, "https://hooks.example.test/events",
                                     "hooks.example.test", "synthetic-secret-32-characters-long")
    requests = []

    def handle(request):
        requests.append(request)
        return httpx.Response(204)

    with httpx.Client(transport=httpx.MockTransport(handle), trust_env=False) as client:
        def deliver(event):
            deliver_webhook(client, event, destination)

        assert process_notification_one(app, principal_b, tenant_b, deliver) is None
        result = process_notification_one(app, principal_a, tenant_a, deliver)
        assert result is not None and result["status"] == "DELIVERED"
        assert process_notification_one(app, principal_a, tenant_a, deliver) is None
    assert len(requests) == 1
    assert json.loads(requests[0].content)["tenant_id"] == str(tenant_a)
    assert json.loads(requests[0].content)["asset_id"] == str(asset)
    assert list_audit(app, principal_b, tenant_b) == []


def test_server_session_rotates_after_one_time_oauth_and_checks_csrf(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, _others = tenant_context
    key = "synthetic-session-hmac-key-32-characters"
    created = create_session(app, key)
    with owner.connect() as connection:
        stored = connection.execute(select(AuthSession.id_hash)).scalar_one()
        assert stored != created.cookie and len(stored) == 64
    assert session_identity(app, key, created.cookie) is None
    with pytest.raises(PermissionError):
        complete_login(app, key, created.cookie, EntraIdentity(uuid4(), principal_a.id), uuid4(), tenant_a)
    begin_oauth(app, key, created.cookie, "synthetic-state-value-1234567890123456",
                "synthetic-nonce-value-123456", "v" * 43, tenant_a)
    with pytest.raises(PermissionError):
        consume_oauth(app, key, created.cookie, "wrong-state-value-123456789012345")
    assert consume_oauth(app, key, created.cookie, "synthetic-state-value-1234567890123456") == (
        "synthetic-nonce-value-123456", "v" * 43, tenant_a,
    )
    with pytest.raises(PermissionError):
        consume_oauth(app, key, created.cookie, "synthetic-state-value-1234567890123456")
    identity = EntraIdentity(uuid4(), principal_a.id)
    with pytest.raises(PermissionError):
        complete_login(app, key, created.cookie, identity, uuid4(), tenant_a)
    with pytest.raises(PermissionError):
        complete_login(app, key, created.cookie, identity, identity.tenant_id, tenant_b)
    assert session_identity(app, key, created.cookie) is None
    authenticated = complete_login(app, key, created.cookie, identity, identity.tenant_id, tenant_a)
    assert [entry["action"] for entry in list_audit(app, principal_a, tenant_a)].count(
        "LOGIN_SUCCEEDED",
    ) == 1
    assert authenticated.cookie != created.cookie
    assert session_identity(app, key, created.cookie) is None
    assert session_identity(app, key, authenticated.cookie) == identity
    with pytest.raises(PermissionError):
        verify_csrf(app, key, authenticated.cookie, authenticated.csrf,
                    "https://evil.example", "https://beacon.example.test")
    with pytest.raises(PermissionError):
        verify_csrf(app, key, authenticated.cookie, "wrong-csrf-value-123456",
                    "https://beacon.example.test", "https://beacon.example.test")
    verify_csrf(app, key, authenticated.cookie, authenticated.csrf,
                "https://beacon.example.test", "https://beacon.example.test")
    revoke_session(app, key, authenticated.cookie)
    assert session_identity(app, key, authenticated.cookie) is None
    assert [entry["action"] for entry in list_audit(app, principal_a, tenant_a)].count(
        "LOGOUT_SUCCEEDED",
    ) == 1


def test_expired_session_cleanup_is_bounded(tenant_context):
    owner, app, _tenant_a, _tenant_b, _principal_a, _others = tenant_context
    key = "synthetic-session-hmac-key-32-characters"
    expired = create_session(app, key)
    active = create_session(app, key)
    expired_hash = hmac.new(key.encode(), expired.cookie.encode(), hashlib.sha256).hexdigest()
    active_hash = hmac.new(key.encode(), active.cookie.encode(), hashlib.sha256).hexdigest()
    with owner.begin() as connection:
        connection.execute(AuthSession.__table__.update().where(
            AuthSession.id_hash == expired_hash,
        ).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
    assert cleanup_expired_sessions(app, limit=1) == 1
    assert cleanup_expired_sessions(app, limit=1) == 0
    with owner.connect() as connection:
        remaining = set(connection.scalars(select(AuthSession.id_hash)).all())
        assert expired_hash not in remaining and active_hash in remaining


@pytest.mark.parametrize("use_default_workspace", [False, True])
def test_oidc_callback_uses_server_bound_customer_and_csrf(
    tenant_context, monkeypatch, use_default_workspace,
):
    _owner, app, tenant_a, tenant_b, principal_a, _others = tenant_context
    entra_tenant, client_id = uuid4(), uuid4()
    oidc = OidcSettings(entra_tenant, client_id, "https://beacon.example",
                        "synthetic-client-secret-32-characters", "synthetic-session-key-32-characters",
                        tenant_a if use_default_workspace else None)
    base = f"https://login.microsoftonline.com/{entra_tenant}"
    metadata = {
        "issuer": oidc.issuer,
        "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
        "token_endpoint": f"{base}/oauth2/v2.0/token",
        "jwks_uri": f"{base}/discovery/v2.0/keys",
    }

    def provider(request):
        if str(request.url) == oidc.metadata_url:
            return httpx.Response(200, json=metadata)
        if str(request.url) == metadata["jwks_uri"]:
            return httpx.Response(200, json={"keys": [{"kty": "RSA"}]})
        raise AssertionError("unexpected provider request")

    def client_factory():
        return httpx.Client(transport=httpx.MockTransport(provider))

    monkeypatch.setattr("beacon.auth_api.exchange_code", lambda *_: EntraIdentity(
        entra_tenant, principal_a.id, "operator@example.test",
        account_label="S. de la Cruz‑Sjöberg" if use_default_workspace else None,
    ))
    settings = AuthApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], oidc)
    with TestClient(create_auth_app(settings, client_factory),
                    base_url=oidc.public_origin) as client:
        signed_out = {"authenticated": False, **({"auth_mode": "entra"} if use_default_workspace else {})}
        assert client.get("/auth/session").json() == signed_out
        denied_login = client.get(f"/auth/login?customer_tenant_id={tenant_b}", follow_redirects=False)
        if use_default_workspace:
            assert denied_login.status_code == 400
        else:
            denied_state = parse_qs(urlsplit(denied_login.headers["location"]).query)["state"][0]
            denied = client.get("/auth/callback", params={"code": "synthetic", "state": denied_state},
                                follow_redirects=False)
            assert denied.status_code == 401
            assert client.get("/auth/session").json() == signed_out
            assert client.get("/auth/callback", params={"code": "synthetic", "state": denied_state},
                              follow_redirects=False).status_code == 401
        login_uri = "/auth/login" if use_default_workspace else f"/auth/login?customer_tenant_id={tenant_a}"
        authorized_login = client.get(login_uri, follow_redirects=False)
        state = parse_qs(urlsplit(authorized_login.headers["location"]).query)["state"][0]
        duplicate = client.get(f"/auth/callback?code=one&code=two&state={state}",
                               follow_redirects=False)
        assert duplicate.status_code == 401
        callback = client.get("/auth/callback", params={"code": "synthetic", "state": state},
                              follow_redirects=False)
        assert callback.status_code == 303 and callback.headers["location"] == "/"
        assert client.get("/auth/session").json() == {
            "authenticated": True, "customer_tenant_id": str(tenant_a), "username": "operator@example.test",
            **({"account_label": "S. de la Cruz‑Sjöberg"} if use_default_workspace else {}),
        }
        assert client.get("/auth/callback", params={"code": "synthetic", "state": state},
                          follow_redirects=False).status_code == 401
        csrf = client.cookies["__Host-beacon-csrf"]
        assert client.post("/auth/logout", headers={"X-CSRF-Token": csrf,
                                                    "Origin": "https://evil.example"}).status_code == 403
        assert client.post("/auth/logout", headers={"X-CSRF-Token": csrf,
                                                    "Origin": oidc.public_origin}).status_code == 204
        assert client.get("/auth/session").json() == signed_out


@pytest.fixture
def emergency_accounts(tenant_context):
    from beacon.db import ManagedLocalAccount

    owner, _, _, _, operator, _ = tenant_context
    password = "disposable-operator-password"
    other = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(ManagedLocalAccount).values(
            principal_id=other, username="managed", roles=["operator"], password_hash=hash_password(password),
        ))
    # These installation-wide rows survive the tenant fixture's cascading truncate.
    try:
        yield other, password
    finally:
        with owner.begin() as conn:
            conn.execute(delete(ManagedLocalAccount).where(ManagedLocalAccount.principal_id == other))
            conn.execute(delete(MspGrant).where(MspGrant.principal_id == operator.id))
            conn.execute(text("DELETE FROM local_login_attempts WHERE username = 'emergency'"))


def test_entra_emergency_operator_and_viewer_sessions(tenant_context, monkeypatch, emergency_accounts):
    from beacon.sessions import complete_local_login

    owner, app, workspace, _, operator, (_, viewer) = tenant_context
    origin = "https://beacon.example"
    key = "synthetic-session-key-32-characters"
    other, password = emergency_accounts
    local = LocalAuthSettings(origin, key, "emergency", hash_password(password), operator.id, workspace)
    oidc = OidcSettings(uuid4(), uuid4(), origin, "synthetic-client-secret-32-characters",
                        key, workspace, local, viewer.id)
    online = False
    base = f"https://login.microsoftonline.com/{oidc.tenant_id}"

    def provider(request):
        if not online:
            raise httpx.ConnectError("simulated outage")
        if str(request.url) == oidc.metadata_url:
            return httpx.Response(200, json={
                "issuer": oidc.issuer, "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
                "token_endpoint": f"{base}/oauth2/v2.0/token", "jwks_uri": f"{base}/discovery/v2.0/keys",
            })
        assert str(request.url) == f"{base}/discovery/v2.0/keys"
        return httpx.Response(200, json={"keys": [{"kty": "RSA"}]})

    identity = EntraIdentity(oidc.tenant_id, viewer.id, "viewer@example.test")
    monkeypatch.setattr("beacon.auth_api.exchange_code", lambda *_: identity)
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], oidc, True)
    api = create_production_app(settings, lambda: httpx.Client(transport=httpx.MockTransport(provider)))
    with TestClient(api, base_url=origin, follow_redirects=False) as client:
        def login(name="emergency", secret=password):
            return client.post("/auth/local/login", headers={"Origin": origin},
                               json={"username": name, "password": secret}).status_code

        def csrf():
            return {"Origin": origin, "X-CSRF-Token": client.cookies["__Host-beacon-csrf"]}

        signed_out = {"authenticated": False, "auth_mode": "entra", "local_available": True}
        assert client.get("/auth/session").json() == signed_out
        assert client.get("/auth/login").headers["location"] == "/?microsoft=unavailable"
        assert login("managed") == 401
        stale = complete_local_login(app, key, other, workspace)
        client.cookies.set(COOKIE_NAME, stale.cookie, domain="beacon.example", path="/")
        assert client.get("/auth/session").json() == signed_out
        assert client.get("/api/context").status_code == 403
        assert login() == 204
        assert client.get("/auth/session").json() == {
            "authenticated": True, "auth_mode": "local", "username": "emergency",
            "customer_tenant_id": str(workspace), "can_manage_sso": True,
            "can_manage_security": True,
        }
        assert client.get("/api/settings/security").json()["failed_attempts"] == 5
        assert client.get("/api/settings/entra").json()["managed"] is True
        assert client.put("/api/settings/entra", headers=csrf(), json={}).status_code == 405
        assert client.get("/api/context").status_code == 200
        assert client.get("/api/system/accounts").status_code == 404
        assert client.get("/auth/login").headers["location"] == "/"
        local_headers = csrf()
        assert client.post("/auth/local/activity", json={}, headers=local_headers).status_code == 204
        assert client.post("/auth/logout").status_code == 403
        assert client.post("/auth/logout", headers=local_headers).status_code == 204
        assert client.get("/auth/session").json() == signed_out
        actions = {row["action"] for row in list_audit(app, operator, workspace)
                   if row["actor_id"] == operator.id}
        assert {"LOGIN_SUCCEEDED", "LOGOUT_SUCCEEDED"} <= actions
        online = True

        def callback():
            location = client.get("/auth/login").headers["location"]
            state = parse_qs(urlsplit(location).query)["state"][0]
            return client.get("/auth/callback", params={"state": state, "code": "synthetic"}).status_code

        assert callback() == 303
        assert client.get("/auth/session").json()["username"] == "viewer@example.test"
        assert client.get("/api/context").status_code == 200
        assert client.post("/api/sites", json={"name": "Denied"}, headers=csrf()).status_code == 403
        assert login() == 409
        assert client.post("/auth/local/activity", json={}, headers=csrf()).status_code == 401
        assert client.post("/auth/logout", headers=local_headers).status_code == 403
        assert client.post("/auth/logout", headers=csrf()).status_code == 204
        identity = EntraIdentity(oidc.tenant_id, operator.id)
        assert callback() == 401
        assert login() == 204
        with owner.begin() as conn:
            conn.execute(update(AuthSession).where(AuthSession.principal_id == operator.id)
                         .values(absolute_expires_at=datetime.now(UTC) - timedelta(seconds=1)))
        assert client.get("/auth/session").json() == signed_out
        assert client.get("/api/context").status_code == 403
        assert login() == 204
        with owner.begin() as conn:
            conn.execute(delete(MspGrant).where(MspGrant.principal_id == operator.id))
        assert client.get("/auth/session").json() == signed_out
        assert client.get("/api/context").status_code == 403
        assert client.post("/auth/local/activity", json={}, headers=csrf()).status_code == 403
        assert login() == 401
        assert client.post("/auth/logout", headers=csrf()).status_code == 204
        with owner.begin() as conn:
            conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        for _ in range(5):
            assert login(secret="incorrect") == 401
        assert login() == 401


def test_production_data_api_rechecks_session_grant_and_csrf(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, _others = tenant_context
    site = create_site(app, principal_a, tenant_a, "Synthetic Production API Site")
    key = "synthetic-session-key-32-characters"
    entra_tenant = uuid4()
    initial = create_session(app, key)
    begin_oauth(app, key, initial.cookie, "synthetic-state-value-1234567890123456",
                "synthetic-nonce-value-123456", "v" * 43, tenant_a)
    consume_oauth(app, key, initial.cookie, "synthetic-state-value-1234567890123456")
    session = complete_login(app, key, initial.cookie,
                             EntraIdentity(entra_tenant, principal_a.id), entra_tenant, tenant_a)
    oidc = OidcSettings(entra_tenant, uuid4(), "https://beacon.example",
                        "synthetic-client-secret-32-characters", key)
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"],
                                     oidc, True)
    tenant_header = {"X-Beacon-Tenant": str(tenant_a)}
    cookie = {COOKIE_NAME: session.cookie}
    raw = csv_rows(site, "production-api.example")
    with TestClient(create_app(settings), base_url=oidc.public_origin) as client:
        assert client.get("/api/context", headers=tenant_header).status_code == 403
        path = "/api/msp/advisory-status"
        assert client.get(path).status_code == 403
        assert client.get(path, cookies=cookie).json()["items"] == []
        assert client.get(path, params={"workspace_id": tenant_b}, cookies=cookie).status_code == 403
        assert client.get("/api/msp/overview").status_code == 403
        assert client.get("/api/context", params={"workspace_id": tenant_b},
                          cookies=cookie).status_code == 403
        assert client.get("/api/context", params={"workspace_id": tenant_b},
                          headers=tenant_header, cookies=cookie).status_code == 403
        assert client.get("/api/context", cookies=cookie).json()["tenant_id"] == str(tenant_a)
        assert client.get("/api/context", headers={"X-Beacon-Tenant": str(tenant_b)},
                          cookies=cookie).status_code == 403
        assert client.get("/api/context", headers=tenant_header, cookies=cookie).status_code == 200
        assert client.post("/api/assets/import/preview", headers=tenant_header,
                           cookies=cookie, content=raw).status_code == 403
        headers = {**tenant_header, "Origin": oidc.public_origin, "X-CSRF-Token": session.csrf}
        assert client.post("/api/assets/import/preview", headers={**headers, "Origin": "https://evil.example"},
                           cookies=cookie, content=raw).status_code == 403
        preview = client.post("/api/assets/import/preview", headers=headers,
                              cookies=cookie, content=raw)
        assert preview.status_code == 200 and preview.json()["valid_count"] == 1
        committed = client.post("/api/assets/import/commit", content=raw, cookies=cookie,
                                headers={**headers, "X-Preview-SHA256": preview.json()["sha256"]})
        assert committed.status_code == 200
        assert client.get("/api/assets", headers=tenant_header,
                          cookies=cookie).json()["items"][0]["hostname"] == "production-api.example"
        assert client.get("/api/assets", headers={"X-Beacon-Tenant": str(tenant_b)},
                          cookies=cookie).status_code == 403
        with owner.begin() as connection:
            connection.execute(PrincipalGrant.__table__.delete().where(
                PrincipalGrant.tenant_id == tenant_a,
                PrincipalGrant.principal_id == principal_a.id,
            ))
        assert client.get("/api/context", cookies=cookie).status_code == 403


def test_production_startup_rejects_database_owner(tenant_context):
    owner, app, _tenant_a, _tenant_b, _principal_a, _others = tenant_context
    verify_production_database(app)
    with pytest.raises(RuntimeError, match="privileged|RLS"):
        verify_production_database(owner)


def test_production_startup_requires_local_login_throttle_privileges(tenant_context):
    owner, app, _tenant_a, _tenant_b, _principal_a, _others = tenant_context
    role = app.url.username
    assert role is not None and role.replace("_", "").isalnum()
    with owner.begin() as connection:
        connection.execute(text(f'REVOKE UPDATE ON local_login_rate_windows FROM "{role}"'))
    try:
        with pytest.raises(RuntimeError, match="throttle local login"):
            verify_production_database(app)
    finally:
        with owner.begin() as connection:
            connection.execute(text(f'GRANT UPDATE ON local_login_rate_windows TO "{role}"'))
    verify_production_database(app)


def test_local_activity_only_renews_a_live_current_session(tenant_context):
    from beacon.sessions import CSRF_COOKIE_NAME

    owner, _, tenant, _, operator, _ = tenant_context
    origin = "https://beacon.example"
    password = "synthetic-operator-password-123"
    auth = LocalAuthSettings(origin, "synthetic-session-key-32-characters", "operator",
                             hash_password(password), operator.id, tenant)
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], auth, True)
    activity = "/auth/local/activity"

    def deadlines():
        with owner.connect() as connection:
            return connection.execute(select(
                AuthSession.created_at, AuthSession.expires_at, AuthSession.absolute_expires_at,
            )).one()

    def advance(minutes):
        with owner.begin() as connection:
            shift = timedelta(minutes=minutes)
            connection.execute(update(AuthSession).values(
                created_at=AuthSession.created_at - shift, expires_at=AuthSession.expires_at - shift,
                absolute_expires_at=AuthSession.absolute_expires_at - shift,
                last_activity_at=AuthSession.last_activity_at - shift,
            ))

    with TestClient(create_production_app(settings), base_url=origin) as client:
        def login():
            response = client.post("/auth/local/login", headers={"Origin": origin},
                                   json={"username": "operator", "password": password})
            assert response.status_code == 204
            assert all("Max-Age=28800" in c for c in response.headers.get_list("set-cookie"))
            return {"Origin": origin, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}

        headers = login()
        created, idle, absolute = deadlines()
        assert idle - created == timedelta(minutes=30)
        assert absolute - created == timedelta(hours=8)
        advance(5)
        before = deadlines()
        assert client.get("/auth/session").json()["authenticated"]
        assert client.get("/api/context").status_code == 200
        assert client.post(activity, json={}, headers={"Origin": origin}).status_code == 403
        assert client.post(activity, json={}, headers={**headers, "Origin": "https://bad.example"}
                           ).status_code == 403
        assert client.post(activity, json={"principal": str(uuid4())}, headers=headers).status_code == 422
        assert client.post(activity + "?other=1", json={}, headers=headers).status_code == 400
        assert deadlines() == before
        advance(25)
        assert client.post(activity, json={}, headers=headers).status_code == 401
        assert not client.get("/auth/session").json()["authenticated"]
        assert client.get("/api/context").status_code == 403

        with owner.begin() as connection:
            connection.execute(delete(AuthSession))
        old_headers, headers = headers, login()
        assert client.post(activity, json={}, headers=old_headers).status_code == 403
        for elapsed in range(20, 480, 20):
            advance(20)
            before = deadlines()
            assert client.post(activity, json={}, headers=headers).status_code == 204
            created, idle, absolute = deadlines()
            assert (created, absolute) == (before[0], before[2])
            assert before[1] < idle <= absolute
            assert client.get("/api/context").status_code == 200
        assert idle == absolute
        advance(20)
        assert client.post(activity, json={}, headers=headers).status_code == 401
        assert not client.get("/auth/session").json()["authenticated"]

        with owner.begin() as connection:
            connection.execute(delete(AuthSession))
        headers = login()
        with owner.begin() as connection:
            connection.execute(update(AuthSession).values(absolute_expires_at=None))
        advance(10)
        before = deadlines()
        assert client.post(activity, json={}, headers=headers).status_code == 204
        assert deadlines() == before
        cookies = dict(client.cookies)
        assert client.post("/auth/logout", headers=headers).status_code == 204
        client.cookies.update(cookies)
        assert client.post(activity, json={}, headers=headers).status_code == 401


def test_local_proxy_origin_preserves_primary_login_and_csrf(tenant_context):
    _owner, _app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    primary, proxy, bad = "https://beacon.example", "https://proxy.example", "https://other.example"
    password = "synthetic-operator-password-123"
    settings = ProductionApiSettings(
        "production", os.environ["BEACON_APP_DATABASE_URL"],
        LocalAuthSettings(primary, "synthetic-session-key-32-characters", "operator",
                          hash_password(password), principal_a.id, tenant_a, alternate_origin=proxy), True,
    )
    for origin in (primary, proxy):
        with TestClient(create_production_app(settings), base_url=origin) as client:
            credentials = {"username": "operator", "password": password}
            assert client.post("/auth/local/login", json=credentials, headers={
                "Origin": bad, "X-Forwarded-Host": "proxy.example",
            }).json()["error"]["code"] == "ORIGIN_DENIED"
            login = client.post("/auth/local/login", json=credentials, headers={"Origin": origin})
            assert login.status_code == 204
            assert client.get("/auth/session").json()["authenticated"]
            csrf = client.cookies["__Host-beacon-csrf"]
            headers = {"Origin": origin, "X-CSRF-Token": csrf}
            assert client.post("/api/sites", json={"name": "Synthetic alternate site"}, headers={
                **headers, "Origin": bad,
            }).status_code == 403
            assert client.post("/api/sites", json={"name": "Synthetic alternate site"}).status_code == 403
            assert client.post("/api/sites", json={"name": "Synthetic site " + origin}, headers=headers
                               ).status_code == 201
            assert client.post("/auth/logout", headers=headers).status_code == 204
            assert not client.get("/auth/session").json()["authenticated"]


def test_local_login_uses_grants_and_progressive_lockout(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Local Workflow Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "local-workflow.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    finding = list_findings(app, principal_a, tenant_a)[0]
    change_workflow(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247",
                    WorkflowChange("PLANNED", "Synthetic decision", None,
                                   finding["latest_revision_sha256"],
                                   finding["latest_asset_fingerprint"], None, None))
    origin = "https://beacon.example"
    settings = ProductionApiSettings(
        "production", os.environ["BEACON_APP_DATABASE_URL"],
        LocalAuthSettings(origin, "synthetic-session-key-32-characters", "operator",
                          hash_password("synthetic-operator-password-123"), principal_a.id,
                          tenant_a, session_minutes=240), True,
    )
    with TestClient(create_production_app(settings), base_url=origin) as client:
        assert client.get("/auth/session").json() == {"authenticated": False, "auth_mode": "local"}
        body = {"username": "operator", "password": "synthetic-operator-password-123"}
        assert client.post("/auth/local/login", json=body).status_code == 403
        too_large = client.post("/auth/local/login", content=b"x" * 4097,
                                headers={"Origin": origin, "Content-Type": "application/json"})
        assert too_large.status_code == 413 and b"xxxx" not in too_large.content
        invalid = client.post("/auth/local/login", json={"username": "operator",
                                                    "password": "secret-that-must-not-echo",
                                                    "extra": "denied"}, headers={"Origin": origin})
        assert invalid.status_code == 401 and b"secret-that-must-not-echo" not in invalid.content
        login = client.post("/auth/local/login", json=body, headers={"Origin": origin})
        assert login.status_code == 204
        cookies = login.headers.get_list("set-cookie")
        assert len(cookies) == 2 and all("Max-Age=14400" in cookie for cookie in cookies)
        with owner.connect() as connection:
            duration = connection.scalar(text(
                "SELECT round(extract(epoch from (absolute_expires_at-created_at))) FROM auth_sessions "
                "WHERE principal_id=:principal ORDER BY created_at DESC LIMIT 1"
            ), {"principal": principal_a.id})
            assert duration == 14400
        assert client.get("/auth/session").json() == {
            "authenticated": True, "auth_mode": "local", "customer_tenant_id": str(tenant_a),
            "username": "operator",
        }
        assert client.get("/api/context").json()["tenant_id"] == str(tenant_a)
        history = client.get(f"/api/findings/{asset}/fortinet/FG-IR-26-247/workflow")
        assert history.status_code == 200
        assert history.json()["items"][0]["actor_label"] == "operator"
        assert history.json()["items"][0]["actor_id"] == str(principal_a.id)
        large_write = client.post("/api/sites", content=b"x" * (64 * 1024 + 1),
                                  headers={"Origin": origin, "Content-Type": "application/json"})
        assert large_write.status_code == 413
        assert client.get("/api/context", headers={"X-Beacon-Tenant": str(tenant_b)}).status_code == 403
        csrf = client.cookies["__Host-beacon-csrf"]
        assert client.post("/auth/logout", headers={"Origin": origin,
                                                    "X-CSRF-Token": csrf}).status_code == 204
        assert client.get("/auth/session").json()["authenticated"] is False
        for _ in range(5):
            assert client.post("/auth/local/login", json={**body, "password": "incorrect"},
                               headers={"Origin": origin}).status_code == 401
        assert client.post("/auth/local/login", json=body,
                           headers={"Origin": origin}).status_code == 401


def test_local_observer_is_separate_and_read_only(tenant_context):
    from dataclasses import replace

    owner, _, tenant_a, tenant_b, operator, (_, viewer) = tenant_context
    origin = "https://beacon.example"
    operator_password = "synthetic-operator-password-123"
    observer_password = "synthetic-observer-password-456"
    auth = LocalAuthSettings(
        origin, "synthetic-session-key-32-characters", "observer-test-operator",
        hash_password(operator_password), operator.id, tenant_a,
        observer=LocalObserver("dot-reader", hash_password(observer_password), viewer.id),
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"],
                                     auth, True)
    def login(client, username, password):
        return client.post("/auth/local/login", headers={"Origin": origin},
                           json={"username": username, "password": password})

    with TestClient(create_production_app(settings), base_url=origin) as client:
        for _ in range(5):
            assert login(client, "dot-reader", operator_password).status_code == 401
        assert login(client, "observer-test-operator", operator_password).status_code == 204
        assert client.get("/auth/session").json()["username"] == "observer-test-operator"
        audit = client.get("/api/audit", params={"action": "LOGIN_SUCCEEDED"})
        assert audit.status_code == 200
        assert audit.json()["items"][0]["actor_label"] == "observer-test-operator"
    with TestClient(create_production_app(settings), base_url=origin) as client:
        assert login(client, "dot-reader", observer_password).status_code == 401
        with owner.begin() as conn:
            conn.execute(text("UPDATE local_login_attempts SET locked_until=now() "
                              "WHERE username='dot-reader'"))
        assert login(client, "dot-reader", observer_password).status_code == 204
        assert client.get("/auth/session").json()["username"] == "dot-reader"
        assert client.get("/api/audit").status_code == 403
        assert client.get("/api/context").status_code == 200
        assert client.get(f"/api/assets?workspace_id={tenant_b}").status_code == 403
        assert client.post("/api/sites", json={"name": "Must not be created"}, headers={
            "Origin": origin, "X-CSRF-Token": client.cookies["__Host-beacon-csrf"],
        }).status_code == 403
        cookie = client.cookies["__Host-beacon"]
    settings_without = replace(settings, oidc=replace(auth, observer=None))
    with TestClient(create_production_app(settings_without), base_url=origin) as client:
        client.cookies.set("__Host-beacon", cookie)
        assert not client.get("/auth/session").json()["authenticated"]
        assert client.get("/api/assets").status_code == 403


def test_second_local_operator_has_independent_session_writes_and_grants(tenant_context):
    from dataclasses import replace

    _, _, tenant_a, tenant_b, original, (second, _) = tenant_context
    origin = "https://beacon.example"
    username = "operator.two@example.test"
    password = "disposable-additional-operator-pass-02"
    operator = LocalOperator(username, hash_password(password), second.id, tenant_b)
    ungranted = LocalOperator("ungranted@example.test", hash_password(password), uuid4(), tenant_b)
    auth = LocalAuthSettings(
        origin, "synthetic-session-key-32-characters", "multi-account-original",
        hash_password("disposable-original-operator-pass-01"), original.id, tenant_a,
        operators=(operator, ungranted),
    )
    settings = ProductionApiSettings(
        "production", os.environ["BEACON_APP_DATABASE_URL"], auth, True,
    )
    headers = {"Origin": origin}
    body = {"username": username, "password": password}
    with TestClient(create_production_app(settings), base_url=origin) as client:
        assert client.post("/auth/local/login", json={**body, "username": ungranted.username},
                           headers=headers).status_code == 401
        assert client.post("/auth/local/login", json=body, headers=headers).status_code == 204
        assert client.get("/auth/session").json() == {
            "authenticated": True, "auth_mode": "local", "customer_tenant_id": str(tenant_b),
            "username": username,
        }
        csrf_headers = {**headers, "X-CSRF-Token": client.cookies["__Host-beacon-csrf"]}
        assert client.post("/api/sites", json={"name": "Synthetic second operator site"},
                           headers=headers).status_code == 403
        assert client.post(f"/api/sites?workspace_id={tenant_a}", json={"name": "Denied"},
                           headers=csrf_headers).status_code == 403
        assert client.post("/api/sites", json={"name": "Synthetic second operator site"},
                           headers=csrf_headers).status_code == 201
        audit = client.get("/api/audit", params={"action": "LOGIN_SUCCEEDED"})
        assert audit.status_code == 200
        assert audit.json()["items"][0]["actor_label"] == username
        assert audit.json()["items"][0]["actor_id"] == str(second.id)
        cookie = client.cookies["__Host-beacon"]
        for _ in range(5):
            assert client.post("/auth/local/login", json={**body, "password": "incorrect"},
                               headers=headers).status_code == 401
        assert client.post("/auth/local/login", json=body, headers=headers).status_code == 401
        assert client.post("/auth/local/login", json={
            "username": auth.username, "password": "disposable-original-operator-pass-01",
        }, headers=headers).status_code == 204
        assert client.get("/api/context").json()["tenant_id"] == str(tenant_a)
    without = replace(settings, oidc=replace(auth, operators=()))
    with TestClient(create_production_app(without), base_url=origin) as client:
        client.cookies.set("__Host-beacon", cookie)
        assert not client.get("/auth/session").json()["authenticated"]
        assert client.get("/api/context").status_code == 403


def test_combined_production_app_authenticates_before_customer_data(tenant_context, monkeypatch):
    owner, _app, tenant_a, tenant_b, principal_a, _others = tenant_context
    entra_tenant = uuid4()
    oidc = OidcSettings(entra_tenant, uuid4(), "https://beacon.example",
                        "synthetic-client-secret-32-characters", "synthetic-session-key-32-characters")
    base = f"https://login.microsoftonline.com/{entra_tenant}"
    metadata = {
        "issuer": oidc.issuer,
        "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
        "token_endpoint": f"{base}/oauth2/v2.0/token",
        "jwks_uri": f"{base}/discovery/v2.0/keys",
    }

    def provider(request):
        if str(request.url) == oidc.metadata_url:
            return httpx.Response(200, json=metadata)
        if str(request.url) == metadata["jwks_uri"]:
            return httpx.Response(200, json={"keys": [{"kty": "RSA"}]})
        raise AssertionError("unexpected provider request")

    monkeypatch.setattr("beacon.auth_api.exchange_code", lambda *_: EntraIdentity(
        entra_tenant, principal_a.id,
    ))
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"],
                                     oidc, True)
    with TestClient(create_production_app(
        settings, lambda: httpx.Client(transport=httpx.MockTransport(provider)),
    ), base_url=oidc.public_origin) as client:
        header = {"X-Beacon-Tenant": str(tenant_a)}
        assert client.get("/api/context", headers=header).status_code == 403
        login = client.get(f"/auth/login?customer_tenant_id={tenant_a}", follow_redirects=False)
        state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
        callback = client.get("/auth/callback", params={"code": "synthetic", "state": state},
                              follow_redirects=False)
        assert callback.status_code == 303
        assert client.get("/auth/session").json() == {
            "authenticated": True, "customer_tenant_id": str(tenant_a),
        }
        assert client.get("/api/context", headers=header).json()["tenant_id"] == str(tenant_a)
        assert client.get("/api/context", headers={"X-Beacon-Tenant": str(tenant_b)}).status_code == 403
        with owner.begin() as connection:
            connection.execute(PrincipalGrant.__table__.delete().where(
                PrincipalGrant.tenant_id == tenant_a,
                PrincipalGrant.principal_id == principal_a.id,
            ))
        assert client.get("/auth/session").json()["authenticated"] is False
        assert client.get("/api/context", headers=header).status_code == 403


def test_finding_is_tenant_scoped_and_repeat_evaluation_is_idempotent(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Finding Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "finding.example", "fortinet", "fortimanager", "7.4.9"
    ))
    first = evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    repeated = evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    assert first["match_state"] == "AFFECTED"
    assert first["new_evaluation"] is True
    assert repeated["new_evaluation"] is False
    assert first["evidence_pointers"]
    assert list_findings(app, viewer_a, tenant_a)[0]["asset_id"] == asset
    assert list_findings(app, principal_b, tenant_b) == []
    with pytest.raises(LookupError):
        evaluate_asset(app, principal_b, tenant_b, asset, "fortinet", "FG-IR-26-247")
    with pytest.raises(PermissionError):
        list_findings(app, principal_a, tenant_b)
    with app.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(Finding)) == 0
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(EvaluationHistory)) == 1
        assert connection.scalar(select(func.count()).select_from(NotificationOutbox)) == 1


@pytest.mark.parametrize(("asa_version", "ftd_version", "ftd_model"), [
    ("9.20.3.4", "7.4.2", "FPR-2110"),
    ("9.20(3)4", "7.4.2", "FPR-2110"),
    ("9.20(3)4", "7.4.2.1", "FPR-3110"),
    ("9.20(3)4", "7.4.2.1", "FPR-4115"),
    ("9.20(3)4", "7.6.1.1", "CSF-1230"),
    ("9.20(3)4", "7.4.2.1", "FTDv"),
])
def test_cisco_firewall_import_shows_site_impact_and_exact_severity(
    tenant_context, monkeypatch, asa_version, ftd_version, ftd_model,
):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    raw = (ROOT / "tests/fixtures/cisco/synthetic-cisco-firewall.json").read_bytes()
    reviewed_series = {
        "FPR-3110": b"Cisco Secure Firewall 3100 Series",
        "FPR-4115": b"Cisco Firepower 4100 Series",
        "CSF-1230": b"Cisco Secure Firewall 1200 Series",
        "FTDv": b"Cisco Secure Firewall Threat Defense Virtual",
    }
    if ftd_model in reviewed_series:
        raw = raw.replace(b'"7.4.2"', b'"' + ftd_version.encode() + b'"').replace(
            b"Cisco Firepower 2100 Series", reviewed_series[ftd_model],
        )
        train = ".".join(ftd_version.split(".")[:2]).encode()
        raw = raw.replace(b'"name": "7.4"', b'"name": "' + train + b'"')
    advisory_id = "cisco-sa-synthetic-firewall"
    monkeypatch.setattr("beacon.cisco_matching.REVIEWED_FIREWALL_REVISIONS",
                        {(advisory_id, hashlib.sha256(raw).hexdigest())})
    checksum = f"{hashlib.sha512(raw).hexdigest()}  {advisory_id}.json".encode()
    monkeypatch.setattr("beacon.cisco_product_scope.REVIEWED_FIREWALL_REVISIONS",
                        {(advisory_id, hashlib.sha256(raw).hexdigest())})
    import_cisco(owner, raw, checksum, f"2026/{advisory_id}.json")
    with app.connect() as connection:
        assert connection.scalar(text("SELECT products FROM advisory_product_scopes "
                                      "WHERE vendor = 'cisco' AND vendor_advisory_id = :id"),
                                 {"id": advisory_id}) == ["asa", "ftd"]
    site = create_site(app, principal_a, tenant_a, "Synthetic Cisco Firewall Lab")
    for product, version, model in (("asa", asa_version, "FPR-1010"), ("ftd", ftd_version, ftd_model)):
        asset = create_asset(app, principal_a, tenant_a, AssetInput(
            site, f"{product}-lab.example", "cisco", product, version, model=model,
        ))
        result = evaluate_asset(app, principal_a, tenant_a, asset, "cisco", advisory_id)
        assert result["match_state"] == "AFFECTED"
    findings = list_findings(app, principal_a, tenant_a, site_id=site)
    assert len(findings) == 2
    assert all(finding["matched_cvss_scores"][0]["severity"] == "HIGH" for finding in findings)
    assert next(finding for finding in findings if finding["product"] == "asa")["version"] == asa_version
    assert next(finding for finding in findings if finding["product"] == "ftd")["version"] == ftd_version
    catalog = json.loads((ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = findings[0]["matched_cves"][0]
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    assert_status_parity(app, principal_a, tenant_a)
    assert list_findings(app, principal_b, tenant_b) == []
    config = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_a, principal_a.id)
    with TestClient(create_app(config)) as client:
        impact, = client.get("/api/msp/overview").json()["items"]
        assert impact["affected_assets"] == impact["open_findings"] == 2
        advisory, = client.get("/api/findings/overview").json()["items"]
        asa, ftd = advisory["affected_version_groups"]
        assert asa["versions"] == ["9.20.3.4"] and asa["platform"] == "Cisco Firepower 1000 Series"
        assert ftd["versions"] == [ftd_version]
        assert ftd["platform"] == reviewed_series.get(ftd_model, b"Cisco Firepower 2100 Series").decode()



@pytest.mark.parametrize(("product", "family", "train", "version"), [
    ("ios_xe", "Cisco IOS XE Software", "17.9", "17.9.4"),
    ("ios_xe", "Cisco IOS XE Software", "17.9", "17.9.4a"),
    ("ios_xe", "Cisco IOS XE Software", "17.9", "17.9.4x1"),
    ("ios", "IOS", "15.2E", "15.2(5)E2c"),
])
def test_cisco_exact_version_import_and_tenant_evaluation(
    tenant_context, product, family, train, version, tmp_path, monkeypatch,
):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    path = "2026/cisco-sa-synthetic.json"
    raw = json.dumps({
        "document": {"csaf_version": "2.0", "category": "csaf_security_advisory",
                     "title": "Synthetic IOS XE advisory",
                     "notes": [{"category": "summary", "text": "Synthetic vendor summary."}],
                     "tracking": {"id": "cisco-sa-synthetic", "status": "final"}},
        "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
            "branches": [{"category": "product_family", "name": family,
                "branches": [{"category": "product_version", "name": train,
                    "branches": [{"category": "service_pack", "name": version,
                        "product": {"name": version, "product_id": "CSAFPID-1"}}]}]}]}]},
        "vulnerabilities": [
            {"cve": "CVE-2026-900001", "product_status": {"known_affected": ["CSAFPID-1"]},
             "scores": [
                 {"products": ["CSAFPID-2"], "cvss_v3": {"version": "3.1", "baseSeverity": "CRITICAL"}},
                 {"products": ["CSAFPID-1"], "cvss_v3": {"version": "3.1", "baseSeverity": "HIGH"}},
             ]},
            {"cve": "CVE-2026-900002", "product_status": {"known_affected": ["CSAFPID-2"]}},
        ],
    }).encode()
    checksum = (hashlib.sha512(raw).hexdigest() + "  cisco-sa-synthetic.json").encode()
    source = {
        PROVIDER_URL: json.dumps({
            "canonical_url": PROVIDER_URL, "role": "csaf_trusted_provider",
            "distributions": [{"directory_url": BASE_URL}], "publisher": {"name": "Cisco PSIRT"},
        }).encode(),
        INDEX_URL: f"{path}\n".encode(),
        CHANGES_URL: f"{path},2026-11-28T12:00:00Z\n".encode(),
        BASE_URL + path: raw,
        BASE_URL + path + ".sha512": checksum,
    }
    if product == "ios":
        monkeypatch.setattr("beacon.cisco_matching.REVIEWED_IOS_REVISIONS",
                            {("cisco-sa-synthetic", hashlib.sha256(raw).hexdigest())})
        imported_rows, skipped, failures = scan_cisco_paths(
            owner, tmp_path, [path], source.__getitem__, families=BACKFILL_FAMILIES,
        )
        assert failures == [] and skipped == 0
        first, = imported_rows
    else:
        sync = sync_recent_ios_xe(owner, tmp_path, 1, source.__getitem__)
        assert sync["failures"] == []
        first, = sync["imported"]
    assert first["new_revision"] is True
    assert import_cisco(owner, raw, checksum, path)["new_revision"] is False
    draft = raw.replace(b'"final"', b'"draft"')
    draft_checksum = f"{hashlib.sha512(draft).hexdigest()}  cisco-sa-synthetic.json".encode()
    with pytest.raises(ValueError, match="published tracking state"):
        import_cisco(owner, draft, draft_checksum, path)
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        catalog = client.get("/api/advisories").json()["items"]
        imported = next(item for item in catalog if item["vendor"] == "cisco")
        assert imported["asset_impact"] is None
        assert imported["vendor_summary"] == "Synthetic vendor summary."
        assert imported["affected_products"] == [family]
        assert imported["advisory_severity"] == "HIGH"
        assert imported["content_sha256"] == first["content_sha256"]
        assert "raw_evidence" not in imported
    site_a = create_site(app, principal_a, tenant_a, "Synthetic Cisco A")
    inventory = (
        "site_name,hostname,vendor,product,version,platform,edition,model\n"
        f"Synthetic Cisco A,ios-device.example,cisco,{product},{version},,,\n"
    ).encode()
    preview = preview_cmdb_csv(app, principal_a, tenant_a, inventory)
    assert not preview.problems and not preview.warnings
    committed = commit_cmdb_csv(app, principal_a, tenant_a, inventory,
                                preview.sha256, preview.state_sha256)
    assert committed["imported_count"] == 1
    asset_a = list_assets(app, principal_a, tenant_a, site_id=site_a)[0]["id"]
    assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    finding = list_findings(app, principal_a, tenant_a, asset_id=asset_a)[0]
    assert finding["match_state"] == "AFFECTED"
    assert finding["latest_revision_sha256"] == first["content_sha256"]
    assert finding["advisory_title"] == "Synthetic IOS XE advisory"
    assert finding["matched_cves"] == ["CVE-2026-900001"]
    assert finding["matched_cvss_scores"] == [{
        "cve": "CVE-2026-900001", "severity": "HIGH", "cvss_version": "3.1",
        "source_pointer": "/vulnerabilities/0/scores/1",
    }]
    overview = finding_overview(app, principal_a, tenant_a, search="Synthetic IOS XE")
    assert overview["items"][0]["cves"] == ["CVE-2026-900001", "CVE-2026-900002"]
    assert overview["items"][0]["matched_severity"] == "HIGH"
    assert overview["items"][0]["advisory_severity"] == "HIGH"
    assert overview["items"][0]["advisory_description"] == "Synthetic vendor summary."
    assert overview["items"][0]["affected_products"] == [family]
    assert overview["items"][0]["source_url"] == f"https://www.cisco.com/.well-known/csaf/{path}"
    with TestClient(create_app(settings)) as client:
        catalog = client.get(f"/api/advisories?site_id={site_a}").json()["items"]
        item = next(item for item in catalog if item["vendor"] == "cisco")
        assert item["asset_impact"]["affected_assets"] == 1
        view = client.get(f"/api/findings/overview?site_id={site_a}&vendor=cisco&severity=HIGH")
        assert view.status_code == 200
        assert view.json()["items"][0]["advisory_id"] == "cisco-sa-synthetic"
    other_settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                                 tenant_b, principal_b.id)
    with TestClient(create_app(other_settings)) as client:
        catalog = client.get("/api/advisories").json()["items"]
        assert next(item for item in catalog if item["vendor"] == "cisco")["asset_impact"] is None
    assert list_findings(app, principal_b, tenant_b) == []
    with pytest.raises(LookupError):
        evaluate_asset(app, principal_b, tenant_b, asset_a, "cisco", "cisco-sa-synthetic")
    with app.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(NotificationOutbox)) == 0


def test_fortinet_cloud_product_is_distinct_and_tenant_scoped(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Cloud Site")
    cloud_asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "cloud-manager.example", "fortinet", "fortimanager_cloud", "7.4.9",
    ))
    result = evaluate_asset(app, principal_a, tenant_a, cloud_asset,
                            "fortinet", "FG-IR-26-247")
    assert result["match_state"] == "AFFECTED"
    assert result["evidence_pointers"]
    assert list_findings(app, principal_b, tenant_b) == []
    with pytest.raises(LookupError):
        evaluate_asset(app, principal_b, tenant_b, cloud_asset,
                       "fortinet", "FG-IR-26-247")


def test_new_revision_creates_new_immutable_evaluation(tenant_context):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Revision Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "revision.example", "fortinet", "fortimanager", "7.4.9"
    ))
    first = evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    changed = json.loads(CSAF_RAW)
    changed["document"]["tracking"]["current_release_date"] = "2026-11-25T00:00:00"
    imported = import_csaf(owner, json.dumps(changed).encode(), CSAF_URL)
    second = evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    assert imported["new_revision"] is True
    assert second["new_evaluation"] is True
    assert first["revision_sha256"] != second["revision_sha256"]
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(EvaluationHistory)) == 2
        assert connection.scalar(select(func.count()).select_from(NotificationOutbox)) == 1
    with pytest.raises(DBAPIError):
        with owner.begin() as connection:
            connection.execute(EvaluationHistory.__table__.update().values(match_state="UNKNOWN"))


def test_draft_csaf_cannot_replace_a_published_finding(tenant_context):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    imported = import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Publication Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "publication.example", "fortinet", "fortimanager", "7.4.9",
    ))
    first = evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    draft = json.loads(CSAF_RAW)
    draft["document"]["tracking"]["status"] = "draft"
    with pytest.raises(ValueError, match="published tracking state"):
        import_csaf(owner, json.dumps(draft).encode(), CSAF_URL)
    second = evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    assert second["revision_sha256"] == first["revision_sha256"] == imported["content_sha256"]
    assert second["new_evaluation"] is False
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(AdvisoryRevision)) == 1


def test_completed_finding_reopens_for_material_evidence_but_not_tracking_only(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Decision Reopen Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "decision-reopen.example", "fortinet", "fortimanager", "7.4.9",
    ))

    def resolve_current() -> None:
        finding = list_findings(app, principal_a, tenant_a, asset_id=asset)[0]
        previous = list_workflow_events(app, principal_a, tenant_a, asset,
                                        "fortinet", "FG-IR-26-247")
        change_workflow(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247",
                        WorkflowChange("RESOLVED", "Synthetic maintenance decision",
                                       previous[0]["id"] if previous else None,
                                       finding["latest_revision_sha256"],
                                       finding["latest_asset_fingerprint"]))

    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    resolve_current()
    update_asset_version(app, principal_a, tenant_a, asset, "7.4.9", "7.4.10")
    assert evaluate_asset(app, principal_a, tenant_a, asset,
                          "fortinet", "FG-IR-26-247")["match_state"] == "AFFECTED"
    assert list_findings(app, principal_a, tenant_a, asset_id=asset)[0][
        "workflow_state"] == "NEEDS_REVIEW"
    assert list_assets(app, principal_a, tenant_a)[0]["handling"] == {"open": 1, "complete": 0}
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    resolve_current()
    update_asset_version(app, principal_a, tenant_a, asset, "7.4.10", "7.4.8")
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    resolve_current()
    changed = json.loads(CSAF_RAW)
    changed["document"]["tracking"]["current_release_date"] = "2026-11-25T00:00:00"
    import_csaf(owner, json.dumps(changed).encode(), CSAF_URL)
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    unchanged, = list_findings(app, principal_a, tenant_a, asset_id=asset)
    assert unchanged["workflow_state"] == "RESOLVED"
    assert_status_parity(app, principal_a, tenant_a)
    routine_notices = [item for item in list_notifications(app, principal_a, tenant_a)
                       if item["asset_id"] == asset]
    assert [item["event_type"] for item in routine_notices].count("REOPENED_AFFECTED") == 2

    changed["document"]["tracking"]["current_release_date"] = "2026-11-26T00:00:00"
    changed["vulnerabilities"][2]["notes"] = list(changed["vulnerabilities"][2].get("notes") or [])
    changed["vulnerabilities"][2]["title"] = "Synthetic changed vulnerability guidance"
    import_csaf(owner, json.dumps(changed).encode(), CSAF_URL)
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    reopened, = list_findings(app, principal_a, tenant_a, asset_id=asset)
    assert reopened["workflow_state"] == "NEEDS_REVIEW"
    summary = finding_overview(app, principal_a, tenant_a)["items"][0]
    assert summary["workflow_review_assets"] == summary["open_decisions"] == 1
    assert_status_parity(app, principal_a, tenant_a)
    assert summary["unresolved_assets"] == 0
    notices = [item for item in list_notifications(app, principal_a, tenant_a)
               if item["asset_id"] == asset]
    assert [item["event_type"] for item in notices].count("NEW_AFFECTED") == 1
    assert [item["event_type"] for item in notices].count("REOPENED_AFFECTED") == 3
    assert list_notifications(app, principal_b, tenant_b) == []
    with app.begin() as connection:
        connection.execute(select(func.set_config("beacon.tenant_id", str(tenant_a), True)))
        identities = connection.execute(select(
            NotificationOutbox.revision_sha256, NotificationOutbox.asset_fingerprint,
        ).where(NotificationOutbox.tenant_id == tenant_a,
                NotificationOutbox.asset_id == asset)).all()
    assert len(identities) == len(set(identities)) == 4
    investigating = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "still-investigating.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, investigating, "fortinet", "FG-IR-26-247")
    finding = list_findings(app, principal_a, tenant_a, asset_id=investigating)[0]
    change_workflow(app, principal_a, tenant_a, investigating, "fortinet", "FG-IR-26-247",
                    WorkflowChange("INVESTIGATING", "Synthetic source review", None,
                                   finding["latest_revision_sha256"],
                                   finding["latest_asset_fingerprint"]))
    update_asset_version(app, principal_a, tenant_a, investigating, "7.4.9", "7.4.10")
    evaluate_asset(app, principal_a, tenant_a, investigating, "fortinet", "FG-IR-26-247")
    assert len([item for item in list_notifications(app, principal_a, tenant_a)
                if item["asset_id"] == investigating]) == 1


def test_decision_rejects_stale_inventory_or_advisory_evidence(tenant_context):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Stale Decision Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "stale-decision.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    finding = list_findings(app, principal_a, tenant_a, asset_id=asset)[0]
    change = WorkflowChange("RESOLVED", "Synthetic patch note", None,
                            finding["latest_revision_sha256"],
                            finding["latest_asset_fingerprint"])
    update_asset_version(app, principal_a, tenant_a, asset, "7.4.9", "7.4.10")
    with pytest.raises(WorkflowConflict):
        change_workflow(app, principal_a, tenant_a, asset,
                        "fortinet", "FG-IR-26-247", change)
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    current = list_findings(app, principal_a, tenant_a, asset_id=asset)[0]
    changed = json.loads(CSAF_RAW)
    changed["document"]["tracking"]["current_release_date"] = "2026-11-25T00:00:00"
    import_csaf(owner, json.dumps(changed).encode(), CSAF_URL)
    with pytest.raises(WorkflowConflict):
        change_workflow(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247",
                        WorkflowChange("RESOLVED", "Synthetic patch note", None,
                                       current["latest_revision_sha256"],
                                       current["latest_asset_fingerprint"]))
    assert list_workflow_events(app, principal_a, tenant_a, asset,
                                "fortinet", "FG-IR-26-247") == []


def test_exact_matched_cve_severity_escalation_is_scoped_and_deduplicated(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Severity Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "severity.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    changed = json.loads(CSAF_RAW)
    score = changed["vulnerabilities"][2]["scores"][0]["cvss_v3"]
    score["baseScore"] = 9.8
    score["baseSeverity"] = "CRITICAL"
    score["vectorString"] = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    imported = import_csaf(owner, json.dumps(changed).encode(), CSAF_URL)
    assert imported["new_revision"] is True
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    notices = list_notifications(app, principal_a, tenant_a)
    assert [item["event_type"] for item in notices].count("NEW_AFFECTED") == 1
    assert [item["event_type"] for item in notices].count("SEVERITY_ESCALATED") == 1
    assert notices[0]["revision_sha256"] == imported["content_sha256"]
    assert list_notifications(app, principal_b, tenant_b) == []


def test_matched_vendor_guidance_change_is_scoped_and_deduplicated(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Guidance Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "guidance.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    changed = json.loads(CSAF_RAW)
    changed["vulnerabilities"][2]["remediations"][0]["details"] += " Synthetic revised guidance."
    imported = import_csaf(owner, json.dumps(changed).encode(), CSAF_URL)
    assert imported["new_revision"] is True
    assert evaluate_asset(app, principal_a, tenant_a, asset, "fortinet",
                          "FG-IR-26-247")["match_state"] == "AFFECTED"
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    notices = list_notifications(app, principal_a, tenant_a)
    assert [item["event_type"] for item in notices].count("NEW_AFFECTED") == 1
    assert [item["event_type"] for item in notices].count("VENDOR_GUIDANCE_CHANGED") == 1
    assert notices[0]["revision_sha256"] == imported["content_sha256"]
    assert list_notifications(app, principal_b, tenant_b) == []


def test_unsupported_version_is_unknown_not_safe(tenant_context):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Unknown Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "unknown.example", "fortinet", "fortimanager", "7.4.9 build6002"
    ))
    result = evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    assert result["match_state"] == "UNKNOWN"
    assert result["exposure_state"] == "UNKNOWN"
    with owner.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(NotificationOutbox)) == 0


def test_workflow_is_append_only_scoped_and_conflict_checked(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Workflow Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "workflow.example", "fortinet", "fortimanager", "7.4.9",
    ))
    result = evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    fingerprint = list_findings(app, principal_a, tenant_a)[0]["latest_asset_fingerprint"]
    assert list_findings(app, principal_a, tenant_a)[0]["workflow_state"] == "NEW"
    assert list_assets(app, principal_a, tenant_a)[0]["handling"] == {"open": 1, "complete": 0}
    overview = finding_overview(app, principal_a, tenant_a)
    assert overview["open_affected_findings"] == 1
    assert overview["items"][0]["open_decisions"] == 1
    first = WorkflowChange("INVESTIGATING", "Reviewing the vendor evidence", None,
                           result["revision_sha256"], fingerprint)
    event = change_workflow(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247", first)
    assert event["state"] == "INVESTIGATING"
    assert list_findings(app, principal_a, tenant_a)[0]["workflow_state"] == "INVESTIGATING"
    with pytest.raises(WorkflowConflict):
        change_workflow(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247", first)
    with pytest.raises(PermissionError):
        change_workflow(app, viewer_a, tenant_a, asset, "fortinet", "FG-IR-26-247", first)
    with pytest.raises(LookupError):
        change_workflow(app, principal_b, tenant_b, asset, "fortinet", "FG-IR-26-247", first)
    assert list_workflow_events(app, principal_b, tenant_b, asset,
                                "fortinet", "FG-IR-26-247") == []
    accept = WorkflowChange(
        "ACCEPTED_RISK", "Time-limited exception", event["id"],
        result["revision_sha256"], fingerprint,
        "SYNTH-123", datetime.now(UTC) + timedelta(days=1),
    )
    second = change_workflow(app, principal_a, tenant_a, asset,
                             "fortinet", "FG-IR-26-247", accept)
    assert second["state"] == "ACCEPTED_RISK"
    assert list_findings(app, principal_a, tenant_a)[0]["workflow_state"] == "ACCEPTED_RISK"
    assert list_assets(app, principal_a, tenant_a)[0]["handling"] == {"open": 0, "complete": 1}
    overview = finding_overview(app, principal_a, tenant_a)
    assert overview["open_affected_findings"] == 0
    assert overview["items"][0]["completed_decisions"] == 1
    assert finding_overview(app, principal_a, tenant_a, decision="OPEN")["items"] == []
    complete = finding_overview(app, principal_a, tenant_a, decision="COMPLETE", group_by="asset")
    assert complete["assets"][0]["completed_decisions"] == 1
    assert complete["assets"][0]["open_decisions"] == 0
    events = list_workflow_events(app, principal_a, tenant_a, asset,
                                  "fortinet", "FG-IR-26-247")
    assert [item["state"] for item in events] == ["ACCEPTED_RISK", "INVESTIGATING"]
    assert events[0]["ticket_reference"] == "SYNTH-123"
    with pytest.raises(DBAPIError):
        with owner.begin() as connection:
            connection.execute(WorkflowEvent.__table__.update().values(reason="changed"))


def test_dev_workflow_api_checks_evidence_and_tenant(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic API Workflow Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "api-workflow.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    path = f"/api/findings/{asset}/fortinet/FG-IR-26-247/workflow"
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        finding = client.get("/api/findings").json()["items"][0]
        body = {
            "state": "INVESTIGATING", "reason": "Checking source revision",
            "expected_event_id": None,
            "expected_revision_sha256": finding["latest_revision_sha256"],
            "expected_asset_fingerprint": finding["latest_asset_fingerprint"],
        }
        response = client.post(path, json=body)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert client.get(path).json()["items"][0]["reason"] == body["reason"]
        audit = client.get("/api/audit", params={"action": "WORKFLOW_CHANGED"}).json()["items"][0]
        assert audit["reason"] == body["reason"]
        assert audit["state"] == "INVESTIGATING"
        assert audit["record_type"] == "Device finding"
        assert audit["advisory_id"] == "FG-IR-26-247"
        assert audit["record_label"]
        assert client.post(path, json=body).status_code == 409
        assert client.post(path, json={**body, "reason": ""}).status_code == 422
    denied = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_b, principal_a.id)
    with TestClient(create_app(denied)) as client:
        assert client.get(path).status_code == 403
        assert client.post(path, json=body).status_code == 403


def test_decision_filter_precedes_pagination_and_export_limit(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Decision Filter Site")
    handled = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "a-handled.example", "fortinet", "fortimanager", "7.4.9",
    ))
    open_asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "z-open.example", "fortinet", "fortimanager", "7.4.9",
    ))
    for asset in (handled, open_asset):
        evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    finding = list_findings(app, principal_a, tenant_a, asset_id=handled)[0]
    change_workflow(app, principal_a, tenant_a, handled, "fortinet", "FG-IR-26-247",
                    WorkflowChange("RESOLVED", "Maintenance completed", None,
                                   finding["latest_revision_sha256"],
                                   finding["latest_asset_fingerprint"]))
    assert [item["asset_id"] for item in list_findings(
        app, principal_a, tenant_a, limit=1, decision="OPEN",
    )] == [open_asset]
    assert [item["asset_id"] for item in list_findings(
        app, principal_a, tenant_a, limit=1, decision="COMPLETE",
    )] == [handled]
    assert list_findings(app, principal_a, tenant_a, limit=1, offset=1,
                         decision="COMPLETE") == []
    assert list_findings(app, principal_b, tenant_b, decision="COMPLETE") == []
    with pytest.raises(ValueError):
        list_findings(app, principal_a, tenant_a, decision="DONE")
    opened = export_findings(app, principal_a, tenant_a, decision="OPEN")
    completed = export_findings(app, principal_a, tenant_a, decision="COMPLETE")
    assert b"z-open.example" in opened and b"a-handled.example" not in opened
    assert b"a-handled.example" in completed and b"z-open.example" not in completed
    assert b"workflow_state" in opened and b"RESOLVED" in completed
    assert export_findings(app, principal_b, tenant_b, decision="COMPLETE").count(b"\r\n") == 1
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        assert len(client.get("/api/findings?decision=OPEN&limit=1").json()["items"]) == 1
        assert b"RESOLVED" in client.get("/api/findings/export.csv?decision=COMPLETE").content
        assert client.get("/api/findings?decision=DONE").status_code == 422
        assert client.get("/api/findings/export.csv?decision=DONE").status_code == 422
    update_asset_version(app, principal_a, tenant_a, handled, "7.4.9", "7.4.10")
    assert list_findings(app, principal_a, tenant_a, asset_id=handled)[0][
        "workflow_state"] == "RECHECK_PENDING"
    assert list_findings(app, principal_a, tenant_a, decision="COMPLETE") == []
    assert export_findings(app, principal_a, tenant_a, decision="COMPLETE").count(b"\r\n") == 1


def test_csv_export_is_tenant_scoped_and_bounded(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic Export Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "export.example", "fortinet", "fortimanager", "7.4.9",
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    content = export_findings(app, viewer_a, tenant_a)
    assert [entry["action"] for entry in list_audit(app, principal_a, tenant_a)].count(
        "FINDINGS_EXPORTED",
    ) == 1
    assert b"export.example" in content and b"FG-IR-26-247" in content
    assert b"Synthetic Customer B" not in content
    assert export_findings(app, viewer_a, tenant_a, "UNKNOWN").count(b"\r\n") == 1
    assert b"export.example" not in export_findings(app, viewer_a, tenant_a,
                                                   product="fortios")
    assert export_findings(app, principal_b, tenant_b).count(b"\r\n") == 1
    with pytest.raises(PermissionError):
        export_findings(app, principal_b, tenant_a)
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/findings/export.csv?match_state=AFFECTED")
        assert response.status_code == 200
        assert response.headers["content-disposition"].startswith("attachment;")
        assert response.headers["x-content-type-options"] == "nosniff"
        assert b"export.example" in response.content
        assert client.get("/api/findings/export.csv?match_state=NOT_AFFECTED").status_code == 200
        assert client.get("/api/findings/export.csv?match_state=SAFE").status_code == 422


def test_context_retains_last_complete_sync_after_limited_and_failed_runs(tenant_context):
    owner, _app, tenant_a, _tenant_b, principal_a, _ = tenant_context
    complete_at = datetime(2026, 11, 26, 10, 0, tzinfo=UTC)
    with owner.begin() as connection:
        connection.execute(text("TRUNCATE ingestion_runs"))
        connection.execute(insert(IngestionRun), [
            {"id": uuid4(), "source": "FORTINET_CURRENT_RSS", "status": "COMPLETE",
             "discovered": 50, "attempted": 50, "imported": 50, "failure_count": 0,
             "limit_requested": 50, "completed_at": complete_at},
            {"id": uuid4(), "source": "FORTINET_CURRENT_RSS", "status": "COMPLETE",
             "discovered": 50, "attempted": 3, "imported": 3, "failure_count": 0,
             "limit_requested": 3, "completed_at": complete_at + timedelta(minutes=10)},
            {"id": uuid4(), "source": "FORTINET_CURRENT_RSS", "status": "FAILED",
             "discovered": 0, "attempted": 0, "imported": 0, "failure_count": 1,
             "limit_requested": 50, "completed_at": complete_at + timedelta(minutes=20)},
        ])
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        context = client.get("/api/context")
        assert context.status_code == 200
        assert context.json()["source_health"]["status"] == "FAILED"
        assert context.json()["last_complete_sync"] == "2026-11-26T10:00:00Z"
        health = context.json()["source_health_by_vendor"]
        assert health["fortinet"]["latest_run"] == context.json()["source_health"]
        assert health["cisco"]["latest_run"] is None
        assert health["cisco"]["last_complete_sync"] is None

        with owner.begin() as connection:
            connection.execute(insert(IngestionRun), [
                {"id": uuid4(), "source": "CISCO_IOS_XE", "status": "COMPLETE",
                 "discovered": 2_000, "attempted": 0, "imported": 0, "failure_count": 0,
                 "limit_requested": 20, "pending_count": 0, "coverage_details": None,
                 "completed_at": complete_at + timedelta(minutes=40)},
                {"id": uuid4(), "source": "CISCO_IOS_XE", "status": "PARTIAL",
                 "discovered": 2_001, "attempted": 2, "imported": 1, "failure_count": 1,
                 "limit_requested": 20, "pending_count": 1, "coverage_details": None,
                 "completed_at": complete_at + timedelta(minutes=50)},
                {"id": uuid4(), "source": "CISCO_IOS_XE", "status": "COMPLETE",
                 "discovered": 2_899, "attempted": 20, "imported": 3, "failure_count": 0,
                 "limit_requested": 20, "pending_count": 0,
                 "coverage_details": {"coverage": "CISCO_FULL_CATALOG"},
                 "completed_at": complete_at + timedelta(minutes=60)},
            ])
        health = client.get("/api/context").json()["source_health_by_vendor"]
        assert health["fortinet"]["last_complete_sync"] == "2026-11-26T10:00:00Z"
        assert health["cisco"]["last_complete_sync"] == "2026-11-26T10:40:00Z"
        assert health["cisco"]["latest_run"]["status"] == "PARTIAL"
        assert health["cisco"]["latest_run"]["pending_count"] == 1


def test_context_reports_description_coverage_separately_from_feed_sync(tenant_context):
    owner, _app, tenant_a, _tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    with owner.begin() as connection:
        connection.execute(text("TRUNCATE advisory_revisions, advisories CASCADE"))
    revision = import_csaf(owner, CSAF_RAW, CSAF_URL)
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        before = client.get("/api/context").json()
        assert before["advisory_description_coverage"] == {"available": 0, "total": 1}
        detail = (ROOT / "tests/fixtures/fortinet-detail/fg-ir-26-247-summary.html").read_bytes()
        import_advisory_description(owner, "FG-IR-26-247", revision["content_sha256"],
                                    detail, "https://fortiguard.fortinet.com/psirt/FG-IR-26-247")
        after = client.get("/api/context").json()
        assert after["advisory_description_coverage"] == {"available": 1, "total": 1}
    denied = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_a, principal_b.id)
    with TestClient(create_app(denied)) as client:
        assert client.get("/api/context").status_code == 403


def test_fortinet_catalog_lists_latest_revision_only_after_customer_grant(tenant_context):
    owner, _app, tenant_a, _tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    with owner.begin() as connection:
        connection.execute(text("TRUNCATE advisory_revisions, advisories CASCADE"))
    first = import_csaf(owner, CSAF_RAW, CSAF_URL)
    changed = json.loads(CSAF_RAW)
    changed["document"]["tracking"]["current_release_date"] = "2026-11-27T00:00:00"
    latest = import_csaf(owner, json.dumps(changed).encode(), CSAF_URL)
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/advisories?limit=1")
        assert response.status_code == 200
        assert response.json()["has_more"] is False
        item = response.json()["items"][0]
        assert item["advisory_id"] == "FG-IR-26-247"
        assert item["title"] == "Synthetic RADIUS certificate validation example"
        assert item["cves"] == ["CVE-2026-126232"]
        assert "FortiAnalyzer" in item["affected_products"]
        assert "FortiManager" in item["affected_products"]
        assert item["advisory_severity"] == "HIGH"
        assert item["asset_impact"] is None
        assert item["content_sha256"] == latest["content_sha256"]
        assert item["content_sha256"] != first["content_sha256"]
        assert "raw_evidence" not in item
        assert client.get("/api/advisories?limit=51").status_code == 422
        assert client.get("/api/advisories?offset=10001").status_code == 422
    denied = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_a, principal_b.id)
    with TestClient(create_app(denied)) as client:
        assert client.get("/api/advisories").status_code == 403


def test_dev_api_uses_server_tenant_and_exposes_evidence_only_to_grantee(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (_principal_b, _viewer_a) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic API Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "api.example", "fortinet", "fortimanager", "7.4.9"
    ))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    settings = ApiSettings(
        "development", True, os.environ["BEACON_APP_DATABASE_URL"],
        tenant_a, principal_a.id,
    )
    with TestClient(create_app(settings)) as client:
        assert client.get("/health/live").json() == {"status": "alive"}
        assert client.get("/health/ready").json() == {"status": "ready"}
        context = client.get("/api/context")
        assert context.status_code == 200
        assert context.json()["tenant_id"] == str(tenant_a)
        assert "source_health" in context.json()
        response = client.get("/api/findings", params={"tenant_id": str(tenant_b)})
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        findings = response.json()["items"]
        assert len(findings) == 1
        assert findings[0]["asset_id"] == str(asset)
        assert findings[0]["source_url"] == CSAF_URL
        assert findings[0]["match_state"] == "AFFECTED"
        assert client.get("/api/assets").json()["items"][0]["tenant_id"] == str(tenant_a)
        assert client.get("/api/findings?limit=101").status_code == 422
    denied = ApiSettings(
        "development", True, os.environ["BEACON_APP_DATABASE_URL"],
        tenant_b, principal_a.id,
    )
    with TestClient(create_app(denied)) as client:
        assert client.get("/api/findings").status_code == 403


def test_kev_snapshot_enriches_exact_revision_without_changing_applicability(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, _others = tenant_context
    kev_raw = (ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes()
    first = import_kev(owner, kev_raw, KEV_URL)
    repeated = import_kev(owner, kev_raw, KEV_URL)
    assert first["new_snapshot"] is True and repeated["new_snapshot"] is False
    epss_raw = (ROOT / "tests/fixtures/epss-mini.json").read_bytes()
    epss_source = epss_url(["CVE-2024-55591", "CVE-2024-47575"])
    epss_first = import_epss(owner, epss_raw, epss_source)
    assert epss_first["new_snapshot"] is True
    assert import_epss(owner, epss_raw, epss_source)["new_snapshot"] is False
    with owner.connect() as connection:
        assert connection.scalar(select(KevSnapshot.raw_evidence)) == kev_raw
        assert connection.scalar(select(func.count()).select_from(KevEntry)) == 1
        assert connection.scalar(select(EpssSnapshot.raw_evidence)) == epss_raw
        assert connection.scalar(select(func.count()).select_from(EpssScore)) == 2
    with pytest.raises(DBAPIError):
        with owner.begin() as connection:
            connection.execute(text("DELETE FROM kev_snapshots"))

    csaf_raw = (ROOT / "tests/fixtures/live-source/fg-ir-24-535.csaf.json").read_bytes()
    csaf_url = ("https://filestore.fortinet.com/fortiguard/psirt/"
                "csaf_authentication-bypass-in-node-js-websocket-module_fg-ir-24-535.json")
    revision = import_csaf(owner, csaf_raw, csaf_url)
    path = (f"/api/advisories/fortinet/FG-IR-24-535/revisions/"
            f"{revision['content_sha256']}")
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        response = client.get(path)
        assert response.status_code == 200
        result = response.json()
        assert "raw_evidence" not in result
        assert result["cisa_kev"]["status"] == "SNAPSHOT_LOADED"
        assert result["cisa_kev"]["cves"] == ["CVE-2024-55591", "CVE-2025-24472"]
        assert len(result["cisa_kev"]["matches"]) == 1
        assert result["cisa_kev"]["matches"][0]["cve"] == "CVE-2024-55591"
        assert result["cisa_kev"]["matches"][0]["ransomware_use"] == "Known"
        assert result["cisa_kev"]["snapshot"]["sha256"] == first["sha256"]
        assert len(result["first_epss"]["scores"]) == 1
        assert result["first_epss"]["scores"][0]["cve"] == "CVE-2024-55591"
        assert result["first_epss"]["scores"][0]["epss"] == "0.454500000"
    denied = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_b, principal_a.id)
    with TestClient(create_app(denied)) as client:
        assert client.get(path).status_code == 403


def test_vendor_date_sorting_precedes_pagination_in_catalog_and_filtered_findings(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    site = create_site(app, principal_a, tenant_a, "Synthetic Date Site")
    foreign_site = create_site(app, principal_b, tenant_b, "Synthetic Foreign Site")
    device = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "date-test.example", "fortinet", "fortimanager", "7.4.9"))
    base = json.loads(CSAF_RAW)
    dates = {
        "247": ("2026-11-12T00:00:00", "2026-11-12T00:00:00"),
        "248": ("2026-11-01T00:00:00", "2026-11-25T00:00:00"),
        "249": ("2026-11-12T00:00:00", "2026-11-12T00:00:00"),
        "250": ("2026-02-30T00:00:00", None),
        "251": ("2026-11-30T00:00:00", "2026-11-30T00:00:00"),
    }
    for number, (published, updated) in dates.items():
        identifier = f"FG-IR-26-{number}"
        base["document"]["title"] = "Date sort fixture" if number != "251" else "Excluded from search"
        base["document"]["tracking"].update(
            id=identifier, initial_release_date=published, current_release_date=updated,
        )
        import_csaf(owner, json.dumps(base).encode(), CSAF_URL.replace("247", number))
        evaluate_asset(app, principal_a, tenant_a, device, "fortinet", identifier)

    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        def ids(path):
            response = client.get(path)
            assert response.status_code == 200
            return [item["advisory_id"][-3:] for item in response.json()["items"]]

        findings = f"/api/findings/overview?site_id={site}&search=Date%20sort&limit=2"
        catalog = f"/api/advisories?site_id={site}&limit=2"
        assert ids(catalog) == ["251", "247"]
        for sort, direction, expected in [
            ("published", "desc", ["247", "249", "248", "250"]),
            ("published", "asc", ["248", "247", "249", "250"]),
            ("updated", "desc", ["248", "247", "249", "250"]),
            ("updated", "asc", ["247", "249", "248", "250"]),
        ]:
            order = f"&sort={sort}&direction={direction}"
            expected_catalog = expected[:]
            expected_catalog.insert(0 if direction == "desc" else 3, "251")
            assert ids(findings + order) == expected[:2]
            assert ids(findings + order + "&offset=2") == expected[2:]
            for offset in (0, 2, 4):
                assert ids(catalog + order + f"&offset={offset}") == expected_catalog[offset:offset + 2]
        result = client.get(findings + "&sort=updated").json()["items"][0]
        assert (result["published_date"], result["updated_date"]) == ("2026-11-01", "2026-11-25")
        unknown = client.get(catalog + "&offset=4").json()["items"][0]
        assert unknown["published_date"] is None and unknown["updated_date"] is None
        assert ids(f"/api/findings/overview?site_id={foreign_site}&sort=published") == []
        assert client.get("/api/findings/overview?group_by=asset&sort=updated").status_code == 422


def test_findings_multiselect_preserves_pairs_and_scopes_before_pagination(tenant_context, monkeypatch):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    fortinet_id = "FG-IR-26-247"
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    cisco_id = "cisco-sa-synthetic-firewall"
    cisco = (ROOT / "tests/fixtures/cisco/synthetic-cisco-firewall.json").read_bytes()
    digest = hashlib.sha256(cisco).hexdigest()
    monkeypatch.setattr("beacon.cisco_matching.REVIEWED_FIREWALL_REVISIONS", {(cisco_id, digest)})
    checksum = f"{hashlib.sha512(cisco).hexdigest()}  {cisco_id}.json".encode()
    import_cisco(owner, cisco, checksum, f"2026/{cisco_id}.json")

    site = create_site(app, principal_a, tenant_a, "Synthetic Mixed Site")
    other_site = create_site(app, principal_a, tenant_a, "Synthetic Other Site")
    foreign_site = create_site(app, principal_b, tenant_b, "Synthetic Foreign Site")
    for tenant, principal, location, hostname, vendor, product, version, model in [
        (tenant_a, principal_a, site, "a-cisco.example", "cisco", "asa", "9.20.3.4", "FPR-1010"),
        (tenant_a, principal_a, site, "b-fortinet.example", "fortinet", "fortimanager", "7.4.9", None),
        (tenant_a, principal_a, site, "c-wrong-vendor.example", "cisco", "fortimanager", "7.4.9", None),
        (tenant_a, principal_a, site, "d-wrong-vendor.example", "fortinet", "asa", "9.20.3.4", None),
        (tenant_a, principal_a, other_site, "e-site.example", "fortinet", "fortimanager", "7.4.9", None),
        (tenant_b, principal_b, foreign_site, "f-tenant.example", "fortinet", "fortimanager", "7.4.9", None),
    ]:
        asset = create_asset(app, principal, tenant, AssetInput(
            location, hostname, vendor, product, version, model=model,
        ))
        evaluate_asset(app, principal, tenant, asset, vendor, cisco_id if vendor == "cisco" else fortinet_id)

    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    pairs = [("software", json.dumps(pair)) for pair in [
        ("fortinet", "fortimanager"), ("cisco", "asa"), ("cisco", "asa"),
    ]]
    scope = [*pairs, ("site_id", str(site)), ("include_unresolved", "true")]
    with TestClient(create_app(settings)) as client:
        overview = "/api/findings/overview"
        params = [*scope, ("group_by", "asset"), ("limit", "1")]
        for offset, hostname in enumerate(("a-cisco.example", "b-fortinet.example")):
            response = client.get(overview, params=[*params, ("offset", str(offset))])
            assert response.status_code == 200
            assert response.json()["total_groups"] == 2
            assert response.json()["assets"][0]["hostname"] == hostname

        response = client.get(overview, params=[*scope, ("search", "RADIUS"), ("decision", "OPEN")])
        assert response.status_code == 200
        item, = response.json()["items"]
        assert item["advisory_id"] == fortinet_id
        assert item["affected_assets"] == 1 and item["unresolved_assets"] == 0
        assert len(response.json()["product_options"]) == 4
        response = client.get("/api/findings", params=[*scope, ("vendor", "fortinet"),
                                                      ("advisory_id", fortinet_id)])
        assert response.status_code == 200
        assert [row["hostname"] for row in response.json()["items"]] == ["b-fortinet.example"]
        assert client.get(overview, params=[*pairs, ("site_id", str(foreign_site))]).json()["items"] == []
        for malformed in ('["cisco"]', '[" cisco","asa"]', '["cisco",null]', '["cisco","as\\u0000a"]'):
            assert client.get(overview, params={"software": malformed}).status_code == 422


def test_unified_catalog_preserves_unassessed_and_tenant_scope(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    with owner.begin() as connection:
        connection.execute(text("TRUNCATE advisory_revisions, advisories CASCADE"))
    first = import_csaf(owner, CSAF_RAW, CSAF_URL)
    other = json.loads(CSAF_RAW)
    other["document"]["title"] = "Unassessed catalog advisory"
    other["document"]["tracking"].update(
        id="FG-IR-26-248", initial_release_date="2026-11-28T00:00:00",
        current_release_date="2026-11-28T00:00:00",
    )
    second = import_csaf(owner, json.dumps(other).encode(), CSAF_URL.replace("247", "248"))
    site = create_site(app, principal_a, tenant_a, "Synthetic Catalog Site")
    foreign = create_site(app, principal_b, tenant_b, "Synthetic Foreign Catalog Site")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "catalog.example", "fortinet", "fortimanager", "7.4.9"))
    foreign_asset = create_asset(app, principal_b, tenant_b, AssetInput(
        foreign, "foreign-catalog.example", "fortinet", "fortimanager", "7.4.9"))
    evaluate_asset(app, principal_a, tenant_a, asset, "fortinet", "FG-IR-26-247")
    evaluate_asset(app, principal_b, tenant_b, foreign_asset, "fortinet", "FG-IR-26-248")
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        path = "/api/findings/overview"
        params = {"site_id": str(site), "sort": "published"}
        assessed = client.get(path, params={**params, "include_unresolved": "true"}).json()
        assert [row["advisory_id"] for row in assessed["items"]] == ["FG-IR-26-247"]
        full = {**params, "include_unassessed": "true"}
        response = client.get(path, params=full)
        assert response.status_code == 200
        result = response.json()
        assert result["total_groups"] == 2 and result["affected_advisories"] == 1
        assert [row["advisory_id"] for row in result["items"]] == ["FG-IR-26-248", "FG-IR-26-247"]
        for offset, identifier in enumerate(("FG-IR-26-248", "FG-IR-26-247")):
            page = client.get(path, params={**full, "limit": 1, "offset": offset}).json()
            assert page["total_groups"] == 2
            assert [row["advisory_id"] for row in page["items"]] == [identifier]
        rows = {row["advisory_id"]: row for row in result["items"]}
        missing = rows["FG-IR-26-248"]
        assert missing["has_assessments"] is False
        assert missing["affected_assets"] == 0 and missing["site_impact"] == []
        assert missing["revision_sha256"] == second["content_sha256"]
        assert rows["FG-IR-26-247"]["has_assessments"] is True
        assert rows["FG-IR-26-247"]["affected_assets"] == 1
        assert rows["FG-IR-26-247"]["revision_sha256"] == first["content_sha256"]
        assert "raw_evidence" not in missing
        assert {"vendor": "fortinet", "product": "FortiManager"} in result["product_options"]
        filtered = client.get(path, params={
            **full, "search": "Unassessed catalog", "limit": 1,
            "catalog_products": json.dumps(["fortinet", "FortiManager"]),
        }).json()
        assert filtered["total_groups"] == 1
        assert filtered["items"][0]["advisory_id"] == "FG-IR-26-248"
        assert client.get(path, params={
            **full, "catalog_products": json.dumps(["cisco", "FortiManager"]),
        }).json()["total_groups"] == 0
        assert client.get(path, params={**full, "vendor": "cisco"}).json()["items"] == []
        assert client.get(path, params={**full, "decision": "OPEN"}).json()["total_groups"] == 1
        assert client.get(path, params={**full, "group_by": "asset"}).status_code == 422
        assert client.get(path, params={
            **full, "software": json.dumps(["fortinet", "fortimanager"]),
        }).status_code == 422
    denied = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_a, principal_b.id)
    with TestClient(create_app(denied)) as client:
        assert client.get(path, params={"include_unassessed": "true"}).status_code == 403


def test_meraki_reviewed_firmware_import_and_tenant_scope(tenant_context, monkeypatch, tmp_path):
    from beacon.meraki_matching import REVIEWED_MX_REVISIONS

    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    rule = next(iter(REVIEWED_MX_REVISIONS.values()))
    advisory_id = "cisco-sa-synthetic-meraki"
    path = f"2026/{advisory_id}.json"
    raw = json.dumps({
        "document": {
            "csaf_version": "2.0", "tracking": {"id": advisory_id, "status": "final"},
            "title": "Synthetic Meraki advisory",
            "notes": [
                {"title": "Summary"}, {"title": "Vulnerable Products", "text": "Synthetic scope"},
                {}, {}, {"title": "Fixed Software", "text": "Synthetic reviewed firmware"},
            ],
        },
        "product_tree": {"branches": [{"name": "Cisco", "category": "vendor", "branches": [{
            "name": "Cisco Meraki MX Firmware", "category": "product_family",
            "product": {"name": "Cisco Meraki MX Firmware ", "product_id": "CSAFPID-204724"},
        }]}]},
        "vulnerabilities": [{
            "cve": rule.cve, "product_status": {"known_affected": ["CSAFPID-204724"]},
            "scores": [{
                "products": ["CSAFPID-204724"],
                "cvss_v3": {"version": "3.1", "baseSeverity": "HIGH"},
            }],
        }],
    }).encode()
    digest = hashlib.sha256(raw).hexdigest()
    monkeypatch.setattr("beacon.meraki_matching.REVIEWED_MX_REVISIONS", {(advisory_id, digest): rule})
    monkeypatch.setattr("beacon.cisco_product_scope.REVIEWED_MX_REVISIONS", {(advisory_id, digest): rule})
    checksum = f"{hashlib.sha512(raw).hexdigest()}  {advisory_id}.json".encode()
    fetch = {BASE_URL + path: raw, BASE_URL + path + ".sha512": checksum}.__getitem__
    imported, skipped, failures = scan_cisco_paths(
        owner, tmp_path, [path], fetch, families=BACKFILL_FAMILIES,
    )
    assert skipped == 0 and failures == [] and imported[0]["new_revision"] is True
    assert import_cisco(owner, raw, checksum, path)["new_revision"] is False
    with app.connect() as connection:
        assert connection.scalar(text("SELECT products FROM advisory_product_scopes "
                                      "WHERE vendor = 'cisco' AND vendor_advisory_id = :id"),
                                 {"id": advisory_id}) == ["meraki_mx", "meraki_z"]
    site = create_site(app, principal_a, tenant_a, "Synthetic Meraki Site")
    inventory = (
        b"site_name,hostname,vendor,product,version,platform,edition,model\n"
        b"Synthetic Meraki Site,mx.example,cisco,meraki_mx,18.107.12,,,MX67\n"
        b"Synthetic Meraki Site,z.example,cisco,meraki_z,19.1.7,,,Z4\n"
        b"Synthetic Meraki Site,fixed.example,cisco,meraki_mx,18.107.13,,,MX67\n"
    )
    preview = preview_cmdb_csv(app, principal_a, tenant_a, inventory)
    assert not preview.problems and not preview.warnings
    committed = commit_cmdb_csv(app, principal_a, tenant_a, inventory,
                                preview.sha256, preview.state_sha256)
    assert committed["imported_count"] == 3
    for _ in range(3):
        assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    findings = list_findings(app, principal_a, tenant_a, site_id=site)
    assert {item["version"]: item["match_state"] for item in findings} == {
        "18.107.12": "AFFECTED", "19.1.7": "AFFECTED", "18.107.13": "NOT_AFFECTED",
    }
    for item in findings:
        assert item["exposure_state"] == "UNKNOWN"
        if item["match_state"] == "AFFECTED":
            assert item["matched_cves"] == [rule.cve]
            assert item["matched_cvss_scores"][0]["severity"] == "HIGH"
            assert "/document/notes/4/text" in item["evidence_pointers"]
    assert reconcile_tenant(app, principal_a, tenant_a) == 0
    assert list_findings(app, principal_b, tenant_b) == []
    assert reconcile_tenant(app, principal_b, tenant_b) == 0


def test_meraki_mr_specific_cve_and_tenant_scope(tenant_context, monkeypatch, tmp_path):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    advisory_id = "cisco-sa-synthetic-mr"
    path = f"2026/{advisory_id}.json"
    families = [
        ("Cisco Meraki MR Wireless Access Points Software", "CSAFPID-204723"),
        ("Cisco Meraki MX Firmware", "CSAFPID-204724"),
        ("Cisco Meraki MV Firmware", "CSAFPID-305284"),
    ]
    raw = json.dumps({
        "document": {
            "csaf_version": "2.0", "tracking": {"id": advisory_id, "status": "final"},
            "notes": [{}, {"title": "Vulnerable Products", "text": "Synthetic scope"},
                      {}, {}, {}, {"title": "Fixed Software", "text": "Synthetic reviewed rows"}],
        },
        "product_tree": {"branches": [{"name": "Cisco", "category": "vendor", "branches": [
            {"name": family, "category": "product_family",
             "product": {"name": family + " ", "product_id": pid}} for family, pid in families
        ]}]},
        "vulnerabilities": [{
            "cve": cve,
            "product_status": {"known_affected": ["CSAFPID-305284", "CSAFPID-204724"]
                               + (["CSAFPID-204723"] if i == 1 else [])},
            "scores": [{"products": ["CSAFPID-204723"],
                        "cvss_v3": {"version": "3.1", "baseSeverity": "CRITICAL"}}],
        } for i, cve in enumerate((
            "CVE-2026-76463", "CVE-2026-76464", "CVE-2026-76467", "CVE-2026-76468",
            "CVE-2026-76469", "CVE-2026-76470", "CVE-2026-76472",
        ))],
    }).encode()
    monkeypatch.setattr("beacon.meraki_mr.REVIEWED_MR_REVISIONS",
                        {(advisory_id, hashlib.sha256(raw).hexdigest())})
    checksum = f"{hashlib.sha512(raw).hexdigest()}  {advisory_id}.json".encode()
    fetch = {BASE_URL + path: raw, BASE_URL + path + ".sha512": checksum}.__getitem__
    imported, skipped, failures = scan_cisco_paths(
        owner, tmp_path, [path], fetch, families=BACKFILL_FAMILIES,
    )
    assert skipped == 0 and failures == [] and imported[0]["new_revision"] is True
    site = create_site(app, principal_a, tenant_a, "Synthetic MR Site")
    inventory = (
        b"site_name,hostname,vendor,product,version,platform,edition,model\n"
        b"Synthetic MR Site,mr.example,cisco,meraki_mr,31.1.8,,,MR45\n"
        b"Synthetic MR Site,fixed.example,cisco,meraki_mr,31.1.8.1,,,MR45\n"
    )
    preview = preview_cmdb_csv(app, principal_a, tenant_a, inventory)
    assert not preview.problems and not preview.warnings
    committed = commit_cmdb_csv(app, principal_a, tenant_a, inventory,
                                preview.sha256, preview.state_sha256)
    assert committed["imported_count"] == 2
    for _ in range(2):
        assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    findings = list_findings(app, principal_a, tenant_a, site_id=site)
    assert {item["version"]: item["match_state"] for item in findings} == {
        "31.1.8": "AFFECTED", "31.1.8.1": "NOT_AFFECTED",
    }
    affected = next(item for item in findings if item["match_state"] == "AFFECTED")
    assert affected["matched_cves"] == ["CVE-2026-76464"]
    assert affected["matched_cvss_scores"][0]["severity"] == "CRITICAL"
    assert affected["exposure_state"] == "UNKNOWN"
    assert list_findings(app, principal_b, tenant_b) == []
    assert reconcile_tenant(app, principal_b, tenant_b) == 0


@pytest.mark.parametrize(("scope", "vulnerable", "fixed", "expected_cves"), [
    ("legacy", "9.36", "9.37", ["CVE-2018-0284"]),
    ("hardening", "18.1.8", "18.1.9", []),
])
def test_meraki_ms_prose_evidence_and_tenant_scope(
    tenant_context, monkeypatch, tmp_path, scope, vulnerable, fixed, expected_cves,
):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    advisory_id = f"cisco-sa-synthetic-ms-{scope}"
    path = f"2026/{advisory_id}.json"
    raw = (ROOT / f"tests/fixtures/cisco/synthetic-meraki-ms-{scope}.json").read_bytes()
    monkeypatch.setattr("beacon.meraki_ms.REVIEWED_MS_REVISIONS",
                        {(advisory_id, hashlib.sha256(raw).hexdigest()): scope})
    checksum = f"{hashlib.sha512(raw).hexdigest()}  {advisory_id}.json".encode()
    fetch = {BASE_URL + path: raw, BASE_URL + path + ".sha512": checksum}.__getitem__
    imported, skipped, failures = scan_cisco_paths(
        owner, tmp_path, [path], fetch, families=BACKFILL_FAMILIES,
    )
    assert skipped == 0 and failures == [] and imported[0]["new_revision"] is True
    site = create_site(app, principal_a, tenant_a, "Synthetic MS Site")
    inventory = (
        "site_name,hostname,vendor,product,version,platform,edition,model\n"
        f"Synthetic MS Site,ms.example,cisco,meraki_ms,{vulnerable},,,MS225-24\n"
        f"Synthetic MS Site,fixed.example,cisco,meraki_ms,{fixed},,,MS225-24\n"
    ).encode()
    preview = preview_cmdb_csv(app, principal_a, tenant_a, inventory)
    assert not preview.problems and not preview.warnings
    committed = commit_cmdb_csv(app, principal_a, tenant_a, inventory,
                                preview.sha256, preview.state_sha256)
    assert committed["imported_count"] == 2
    for _ in range(2):
        assert process_one(app, principal_a, tenant_a)["status"] == "DONE"
    findings = list_findings(app, principal_a, tenant_a, site_id=site)
    assert {item["version"]: item["match_state"] for item in findings} == {
        vulnerable: "AFFECTED", fixed: "NOT_AFFECTED",
    }
    affected = next(item for item in findings if item["match_state"] == "AFFECTED")
    assert affected["matched_cves"] == expected_cves
    assert affected["matched_cvss_scores"] == []
    assert affected["exposure_state"] == "UNKNOWN"
    assert "/document/notes/1/text" in affected["evidence_pointers"]
    assert not any("known_affected" in pointer for pointer in affected["evidence_pointers"])
    assert list_findings(app, principal_b, tenant_b) == []
    assert reconcile_tenant(app, principal_b, tenant_b) == 0


def test_closed_cisco_ios_scope_preserves_affected_and_filters_other_family(tenant_context):
    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    advisory = "cisco-sa-synthetic-route"
    path = f"2026/{advisory}.json"
    document = {
        "document": {"csaf_version": "2.0", "category": "csaf_security_advisory",
                     "tracking": {"id": advisory, "status": "final"}},
        "product_tree": {"branches": [{"category": "vendor", "name": "Cisco",
            "branches": [{"category": "product_family", "name": "Cisco IOS XE Software",
                "branches": [{"category": "product_version", "name": "17.9",
                    "branches": [{"category": "service_pack", "name": "17.9.1",
                        "product": {"name": "17.9.1", "product_id": "release-1"}}]}]}]}]},
        "vulnerabilities": [{"product_status": {"known_affected": ["release-1"]}}],
    }

    def ingest():
        raw = json.dumps(document).encode()
        checksum = f"{hashlib.sha512(raw).hexdigest()}  {advisory}.json".encode()
        return import_cisco(owner, raw, checksum, path)

    assert ingest()["new_revision"] is True
    site = create_site(app, principal_a, tenant_a, "Synthetic Scope Test")
    ios = create_asset(app, principal_a, tenant_a,
                       AssetInput(site, "ios.example", "Cisco", "Cisco IOS XE Software", "17.09.01"))
    asa = create_asset(app, principal_a, tenant_a,
                       AssetInput(site, "asa.example", "cisco", "asa", "9.20.3.4", model="FPR-1010"))
    assert evaluate_asset(app, principal_a, tenant_a, asa, "cisco", advisory,
                          require_candidate=True) == {"skipped_scope": True}
    assert evaluate_asset(app, principal_a, tenant_a, asa, "cisco", advisory)["match_state"] == "UNKNOWN"
    assert list_findings(app, principal_a, tenant_a, asset_id=asa) == []
    answer = evaluate_asset(app, principal_a, tenant_a, ios, "cisco", advisory, require_candidate=True)
    assert answer["match_state"] == "AFFECTED"
    assert list_findings(app, principal_a, tenant_a, asset_id=ios)[0]["match_state"] == "AFFECTED"
    tree = document["product_tree"]
    tree["full_product_names"] = [{"name": "Unresolved product", "product_id": "unknown"}]
    assert ingest()["new_revision"] is True
    assert evaluate_asset(app, principal_a, tenant_a, asa, "cisco", advisory,
                          require_candidate=True)["match_state"] == "UNKNOWN"
    # Missing family scope is one source-level warning, never a firmware verdict.
    assert list_findings(app, principal_a, tenant_a, asset_id=asa) == []
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/advisories", params={"include_asset_impact": False})
        assert response.status_code == 200
        assert response.json()["items"][0]["product_scope_needs_review"] is True
    assert evaluate_asset(app, principal_a, tenant_a, ios, "cisco", advisory,
                          require_candidate=True)["match_state"] == "AFFECTED"
    assert list_findings(app, principal_a, tenant_a, asset_id=ios)[0]["match_state"] == "AFFECTED"


def test_audit_history_filters_stockholm_day_and_pages_same_timestamp(tenant_context):
    owner, _app, tenant_a, tenant_b, principal_a, (_other, viewer_a) = tenant_context
    # Stockholm day starts at 22:00 UTC in July.
    in_day = datetime(2026, 7, 3, 22, tzinfo=UTC)
    first, second, before_day, foreign = sorted([uuid4() for _ in range(4)], reverse=True)
    with owner.begin() as conn:
        conn.execute(insert(AuditEvent), [
            {"tenant_id": tenant, "id": entry, "object_id": uuid4(), "actor_id": principal_a.id,
             "action": "SITE_CREATED", "created_at": stamp}
            for tenant, entry, stamp in [
                (tenant_a, first, in_day), (tenant_a, second, in_day),
                (tenant_a, before_day, in_day - timedelta(microseconds=1)), (tenant_b, foreign, in_day),
            ]
        ])
    url = os.environ["BEACON_APP_DATABASE_URL"]
    settings = ApiSettings("development", True, url, tenant_a, principal_a.id)
    filters = {"action": "SITE_CREATED", "date_from": "2026-07-04", "date_to": "2026-07-04", "limit": 1}
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/context").json()["can_create_site"] is True
        page = client.get("/api/audit", params=filters).json()
        assert page["has_more"]
        row = page["items"][0]
        assert row["id"] == str(first)
        page = client.get("/api/audit", params={**filters, "before": row["created_at"],
                                               "before_id": row["id"]}).json()
        assert [row["id"] for row in page["items"]] == [str(second)]
        assert not page["has_more"]
        assert client.get("/api/audit", params={**filters, "before_id": str(first)}).status_code == 422
        assert client.get("/api/audit", params={**filters, "date_to": "2026-07-01"}).status_code == 422
    with TestClient(create_app(ApiSettings("development", True, url, tenant_a, viewer_a.id))) as client:
        assert client.get("/api/context").json()["can_create_site"] is False
        assert client.get("/api/audit", params=filters).status_code == 403


def test_delivery_filters_before_pagination_and_device_export_scope(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    created = []
    for tenant, principal, name in [(tenant_a, principal_a, "old.example"),
                                    (tenant_a, principal_a, "new.example"),
                                    (tenant_b, principal_b, "old.example")]:
        site = create_site(app, principal, tenant, "Site " + str(uuid4()))
        asset = create_asset(app, principal, tenant, AssetInput(
            site, name, "fortinet", "fortimanager", "7.4.9",
        ))
        evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
        created.append(asset)
    with owner.begin() as conn:
        conn.execute(update(NotificationOutbox).where(NotificationOutbox.asset_id == created[0])
                     .values(created_at=datetime(2026, 1, 1, tzinfo=UTC)))
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    with TestClient(create_app(settings)) as client:
        first = client.get("/api/notifications", params={"limit": 1}).json()
        assert first["has_more"]
        assert first["items"][0]["asset_id"] == str(created[1])
        response = client.get("/api/notifications",
                              params={"search": "OLD.", "status": "PENDING", "limit": 1})
        assert response.status_code == 200
        assert [item["asset_id"] for item in response.json()["items"]] == [str(created[0])]
        assert not response.json()["has_more"]
        assert client.get("/api/notifications", params={"search": "%"}).json()["items"] == []
        assert client.get("/api/notifications", params={"status": "FAILED"}).json()["items"] == []
        export = client.get("/api/findings/export.csv", params={"asset_id": str(created[0])})
        assert export.status_code == 200
        assert b"old.example" in export.content and b"new.example" not in export.content
        foreign = client.get("/api/findings/export.csv", params={"asset_id": str(created[2])})
        assert foreign.status_code == 200 and b"old.example" not in foreign.content

def test_responsible_team_is_scoped_audited_and_does_not_invalidate_matching(tenant_context):
    from beacon.inventory import AssetConflict, get_asset_detail, update_asset_team

    owner, app, tenant_a, tenant_b, analyst, (other, viewer) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, analyst, tenant_a, "Managed site")
    asset = create_asset(app, analyst, tenant_a, AssetInput(
        site, "team.example", "fortinet", "fortimanager", "7.4.9"))
    evaluate_asset(app, analyst, tenant_a, asset, "fortinet", "FG-IR-26-247")
    with pytest.raises(PermissionError):
        update_asset_team(app, viewer, tenant_a, asset, None, "Network Operations")
    with pytest.raises(PermissionError):
        update_asset_team(app, other, tenant_a, asset, None, "Network Operations")
    with pytest.raises(LookupError):
        update_asset_team(app, other, tenant_b, asset, None, "Network Operations")
    with pytest.raises(ValueError):
        update_asset_team(app, analyst, tenant_a, asset, None, "Invalid\u001bteam")
    update_asset_team(app, analyst, tenant_a, asset, None, "Network Operations")
    with pytest.raises(AssetConflict):
        update_asset_team(app, analyst, tenant_a, asset, None, "Old edit")
    detail = get_asset_detail(app, viewer, tenant_a, asset)
    assert detail is not None and detail["responsible_team"] == "Network Operations"
    findings = list_findings(app, viewer, tenant_a, asset_id=asset)
    assert findings[0]["responsible_team"] == "Network Operations"
    assert findings[0]["evaluation_stale"] is False
    assert "Network Operations" not in repr(finding_overview(app, viewer, tenant_a)["items"])
    update_asset_team(app, analyst, tenant_a, asset, "Network Operations", None)
    with owner.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(AuditEvent).where(
            AuditEvent.object_id == asset, AuditEvent.action == "ASSET_TEAM_CHANGED",
        )) == 2

def test_sites_search_is_literal_and_reaches_beyond_the_first_hundred(tenant_context):
    owner, app, tenant_a, tenant_b, analyst, (other, _viewer) = tenant_context
    target = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(Site), [
            {"tenant_id": tenant_a, "id": uuid4(), "name": f"Customer {n:03}"} for n in range(105)
        ] + [
            {"tenant_id": tenant_a, "id": target, "name": "Zulu 100%_ Network"},
            {"tenant_id": tenant_b, "id": uuid4(), "name": "Foreign 100%_ Network"},
        ])
    assert len(list_sites(app, analyst, tenant_a)) == 100
    assert target not in {site["id"] for site in list_sites(app, analyst, tenant_a)}
    assert list_sites(app, analyst, tenant_a, target)[0]["id"] == target
    expected = [{"id": target, "name": "Zulu 100%_ Network"}]
    assert list_sites(app, analyst, tenant_a, search="  zulu  ") == expected
    assert list_sites(app, analyst, tenant_a, search="%_") == [{"id": target, "name": "Zulu 100%_ Network"}]
    assert list_sites(app, other, tenant_b, search="zulu") == []
    with pytest.raises(PermissionError):
        list_sites(app, other, tenant_a, search="zulu")
    settings = ApiSettings(
        "development", True, os.environ["BEACON_APP_DATABASE_URL"], tenant_a, analyst.id,
    )
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/sites", params={"search": "%_"}).json()["items"] == [
            {"id": str(target), "name": "Zulu 100%_ Network"},
        ]
        assert client.get("/api/sites", params={"search": "\n"}).status_code == 422


def test_team_workqueue_filters_before_pagination_and_customer_does_not_change_site_or_access(tenant_context):
    from beacon.inventory import edit_asset_identity, update_asset_team

    owner, app, a, b, principal, (other, viewer) = tenant_context
    shared = create_site(app, principal, a, "Synthetic shared datacenter")
    foreign = create_site(app, other, b, "Foreign datacenter")
    import_csaf(owner, CSAF_RAW, CSAF_URL)

    east = "Network & Security East"
    def device(tenant, actor, site, name, team):
        asset_id = create_asset(app, actor, tenant, AssetInput(
            site, name, "fortinet", "fortimanager", "7.4.9",
        ))
        if team:
            update_asset_team(app, actor, tenant, asset_id, None, team)
        evaluate_asset(app, actor, tenant, asset_id, "fortinet", "FG-IR-26-247")
        return asset_id

    east_id = device(a, principal, shared, "east.example", east)
    west_id = device(a, principal, shared, "west.example", "Network & Security West")
    device(a, principal, shared, "unassigned.example", None)
    device(a, principal, shared, "other-team.example", east + " Extended")
    device(b, other, foreign, "foreign-same-name.example", east)
    device(b, other, foreign, "foreign-smb.example", "Foreign SMB")

    edit_asset_identity(app, principal, a, west_id, "west.example", shared, "west.example", shared,
                        customer=(None, "Synthetic Customer West"))
    with pytest.raises(PermissionError):
        edit_asset_identity(app, viewer, a, east_id, "east.example", shared, "east.example", shared,
                            customer=(None, "Denied"))
    config = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"], a, principal.id)
    with TestClient(create_app(config)) as client:
        teams = client.get("/api/teams").json()["items"]
        assert teams == [east, east + " Extended", "Network & Security West"]
        assert client.get("/api/teams?all_workspaces=true").json()["items"] == teams
        for team in (None, east, "", "missing"):
            assert_status_parity(app, viewer, a, team)
        assert client.get("/api/teams", params={"workspace_id": b}).status_code == 403
        body = {"expected_hostname": "east.example", "hostname": "east.example",
                "expected_site_id": str(shared), "site_id": str(shared),
                "customer": {"expected": None, "name": "Synthetic Customer East"}}
        assert client.patch(f"/api/assets/{east_id}/identity", json=body).status_code == 204
        assert client.patch(f"/api/assets/{east_id}/identity", json=body).status_code == 409
        rows = client.get("/api/assets", params={"team_scope": east, "limit": 1}).json()
        assert rows["total"] == 1
        assert rows["items"][0]["id"] == str(east_id)
        assert rows["items"][0]["site_id"] == str(shared)
        assert rows["items"][0]["customer_name"] == "Synthetic Customer East"
        details = client.get("/api/findings", params={"team_scope": east, "limit": 1}).json()["items"]
        assert [row["customer_name"] for row in details] == ["Synthetic Customer East"]
        assert details[0]["evaluation_stale"] is False
        summary = client.get("/api/findings/overview", params={"team_scope": east, "decision": "OPEN"}).json()
        assert summary["open_affected_findings"] == 1
        assert summary["items"][0]["affected_assets"] == 1
        csv = client.get("/api/findings/export.csv", params={"team_scope": east}).text
        assert "east.example" in csv and "west.example" not in csv and "foreign" not in csv
        unassigned = client.get("/api/assets", params={"team_scope": ""}).json()["items"]
        assert [row["hostname"] for row in unassigned] == ["unassigned.example"]
        assert client.get("/api/findings", params={"team_scope": " "}).status_code == 422
        assert client.get("/api/findings", params={"workspace_id": b, "team_scope": east}).status_code == 403


def test_customer_team_options_are_authorized_without_reassigning_devices(tenant_context):
    from beacon.directory_admin import rename_customer

    owner, app, a, b, principal, (other, viewer) = tenant_context
    site = create_site(app, principal, a, "Synthetic owner team test site")
    asset = create_asset(app, principal, a, AssetInput(
        site, "unassigned.example", "fortinet", "fortios", "7.4.9",
    ))
    retired = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(Tenant).values(
            id=retired, name="Synthetic retired owner", responsible_team="Retired owner team",
            retired_at=datetime.now(UTC),
        ))
        conn.execute(insert(PrincipalGrant).values(
            tenant_id=retired, principal_id=principal.id, role="admin",
        ))
    rename_customer(
        app, other, b, "Synthetic Customer B", "Synthetic Customer B",
        responsible_team="Foreign owner team", change_team=True,
    )
    config = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"], a, principal.id)
    with TestClient(create_app(config)) as client:
        assert client.get("/api/teams?all_workspaces=true").json()["items"] == []
        change = {"expected_name": "Synthetic Customer A", "name": "Synthetic Customer A",
                  "responsible_team": "Customer-only team"}
        assert client.patch(f"/api/customers/{a}", json=change).status_code == 204
        assert client.get("/api/teams?all_workspaces=true").json()["items"] == ["Customer-only team"]
        assert client.get("/api/teams").json()["items"] == ["Customer-only team"]
        inherited = client.get("/api/assets", params={"team_scope": "Customer-only team"}).json()["items"]
        assert [row["id"] for row in inherited] == [str(asset)]
        assert inherited[0]["responsible_team"] is None and inherited[0]["team_inherited"]
        assert client.get("/api/assets", params={"team_scope": ""}).json()["items"] == []
        batch = {"items": [{"customer_id": str(a), "expected_team": "Customer-only team"}],
                 "team": "Replacement owner team"}
        assert client.post("/api/customers/team/batch", json=batch).status_code == 204
        assert client.get("/api/teams?all_workspaces=true").json()["items"] == ["Replacement owner team"]

    observer = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"], a, viewer.id)
    with TestClient(create_app(observer)) as client:
        assert client.get("/api/teams?all_workspaces=true").json()["items"] == ["Replacement owner team"]
        assert client.patch(f"/api/customers/{a}", json=change).status_code == 403
        assert client.post("/api/customers/team/batch", json=batch).status_code == 403


def test_asset_save_is_atomic_with_version_recheck_and_separate_labels(tenant_context):
    from beacon.inventory import AssetConflict, edit_asset_identity, get_asset_detail

    owner, app, tenant, other_tenant, principal, (_other, viewer) = tenant_context
    site = create_site(app, principal, tenant, "Synthetic user datacenter")
    asset = create_asset(app, principal, tenant, AssetInput(
        site, "old.example", "fortinet", "fortimanager", "7.4.9",
    ))
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
    with pytest.raises(AssetConflict):
        edit_asset_identity(app, principal, tenant, asset, "old.example", site, "new.example", site,
                            team=(None, "East"), customer=(None, "Synthetic customer"),
                            software_version=("7.0.0", "7.4.10"))
    unchanged = get_asset_detail(app, principal, tenant, asset)
    assert unchanged is not None
    assert (unchanged["hostname"], unchanged["customer_name"], unchanged["responsible_team"]) == (
        "old.example", None, None,
    )
    for denied, workspace in [(viewer, tenant), (principal, other_tenant)]:
        with pytest.raises(PermissionError):
            edit_asset_identity(app, denied, workspace, asset, "old.example", site, "new.example", site,
                                team=(None, "East"), software_version=("7.4.9", "7.4.10"))
    edit_asset_identity(app, principal, tenant, asset, "old.example", site, "new.example", site,
                        team=(None, "East"), customer=(None, "Synthetic customer"),
                        software_version=("7.4.9", "7.4.10"))
    changed = get_asset_detail(app, principal, tenant, asset)
    assert changed is not None
    assert [changed[key] for key in ("hostname", "customer_name", "responsible_team", "version")] == [
        "new.example", "Synthetic customer", "East", "7.4.10",
    ]
    assert changed["site_id"] == site
    assert len(changed["observations"]) == 1
    assert changed["observations"][0]["new_version"] == "7.4.10"
    finding, = list_findings(app, principal, tenant, asset_id=asset)
    assert finding["evaluation_stale"] is True


def test_edit_device_saves_unlisted_version_and_reassesses(tenant_context):
    owner, app, tenant, _other, principal, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal, tenant, "Synthetic firmware edit site")
    hostname = "firmware-edit.example.test"
    asset = create_asset(app, principal, tenant, AssetInput(
        site, hostname, "fortinet", "fortimanager", "UNKNOWN",
    ))
    first = process_one(app, principal, tenant)
    assert first and first["status"] == "DONE"
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant, principal.id)
    with TestClient(create_app(settings)) as client:
        response = client.patch(f"/api/assets/{asset}/identity", json={
            "expected_hostname": hostname, "hostname": hostname,
            "expected_site_id": str(site), "site_id": str(site),
            "software_version": {"expected": "UNKNOWN", "name": "7.4.9"},
        })
        assert response.status_code == 204
        assert client.get(f"/api/assets/{asset}").json()["version"] == "7.4.9"
    updated = process_one(app, principal, tenant)
    assert updated and updated["status"] == "DONE"
    finding, = list_findings(app, principal, tenant, asset_id=asset)
    assert finding["match_state"] == "AFFECTED" and not finding["evaluation_stale"]


def test_open_actions_group_same_device_and_exact_fix_before_pagination(tenant_context):
    from beacon.inventory import update_asset_team

    owner, app, tenant_a, tenant_b, principal_a, (principal_b, _viewer_a) = tenant_context
    site = create_site(app, principal_a, tenant_a, "Shared lab")
    other_site = create_site(app, principal_b, tenant_b, "Shared lab")
    ids = ("FG-IR-26-247", "FG-IR-26-9941", "FG-IR-26-9942")
    for advisory in ids:
        source = json.loads(CSAF_RAW)
        source["document"]["tracking"]["id"] = advisory
        if advisory == ids[2]:
            source["vulnerabilities"][2]["remediations"][0]["details"] = "Review vendor guidance"
        import_csaf(owner, json.dumps(source).encode(), CSAF_URL.replace(ids[0].lower(), advisory.lower()))

    for tenant, principal, location, hostname, team in (
        (tenant_a, principal_a, site, "east.example", "East"),
        (tenant_a, principal_a, site, "west.example", "West"),
        (tenant_b, principal_b, other_site, "foreign.example", "East"),
    ):
        asset = create_asset(app, principal, tenant, AssetInput(
            location, hostname, "fortinet", "fortimanager", "7.4.9",
        ))
        update_asset_team(app, principal, tenant, asset, None, team)
        for advisory in ids:
            evaluate_asset(app, principal, tenant, asset, "fortinet", advisory)

    config = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_a, principal_a.id)
    with TestClient(create_app(config)) as client:
        filters = {"group_by": "remediation", "decision": "OPEN", "site_id": str(site), "team_scope": "East"}
        data = client.get("/api/findings/overview", params={**filters, "limit": 1, "sort": "open"}).json()
        assert data["total_groups"] == 2 and data["open_affected_findings"] == 3
        action, = data["actions"]
        assert action["hostname"] == "east.example" and action["minimum"] == "7.4.12"
        assert action["advisory_count"] == 2
        assert {item["id"] for item in action["advisories"]} == {ids[0], ids[1]}
        searched = client.get("/api/findings/overview", params={**filters, "search": ids[1]}).json()
        assert searched["total_groups"] == 1 and searched["actions"] == [action]
        fallback, = client.get("/api/findings/overview", params={
            **filters, "limit": 1, "offset": 1, "sort": "open",
        }).json()["actions"]
        assert fallback["minimum"] is None and fallback["advisories"][0]["id"] == ids[2]
        assert client.get(
            "/api/findings/overview", params={**filters, "workspace_id": tenant_b},
        ).status_code == 403
        assert client.get(
            "/api/findings/overview", params={**filters, "decision": "COMPLETE"},
        ).status_code == 422


def test_single_device_model_edit_preserves_firmware_and_rejects_stale_value(tenant_context):
    owner, app, tenant_id, _, operator, (_, viewer) = tenant_context
    technician = TrustedPrincipal(uuid4())
    with owner.begin() as connection:
        connection.execute(insert(MspGrant).values(principal_id=technician.id, role="analyst"))
    import_csaf(owner, (ROOT / "tests/fixtures/live-source/fg-ir-24-535.csaf.json").read_bytes(),
                "https://filestore.fortinet.com/fortiguard/psirt/"
                "csaf_authentication-bypass-in-node-js-websocket-module_fg-ir-24-535.json")
    site = create_site(app, operator, tenant_id, "Synthetic model site")
    asset = create_asset(app, operator, tenant_id, AssetInput(
        site, "model-test.example", "fortinet", "fortios", "v7.6.8M-build3744",
        model="Imported model example",
    ))
    first_job = process_one(app, technician, tenant_id)
    assert first_job and first_job["status"] == "DONE"
    assert process_one(app, technician, tenant_id) is None
    url = f"/api/assets/{asset}/identity"
    body = {
        "expected_hostname": "model-test.example", "hostname": "model-test.example",
        "expected_site_id": str(site), "site_id": str(site),
        "model": {"expected": "Imported model example", "name": "fOrTigate vm"},
    }

    def config(principal):
        return ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_id, principal.id)

    with TestClient(create_app(config(viewer))) as client:
        assert client.patch(url, json=body).status_code == 403
    with TestClient(create_app(config(technician))) as client:
        assert client.patch(url, json=body).status_code == 204
        current = client.get(f"/api/assets/{asset}").json()
        assert current["model"] == "FortiGate VM"
        assert current["model_display"] == "FortiGate VM"
        assert current["version"] == "v7.6.8M-build3744"
        assert client.patch(url, json=body).status_code == 409
        repeated_job = process_one(app, technician, tenant_id)
        assert repeated_job and repeated_job["status"] == "DONE"
        assert repeated_job["job_id"] == first_job["job_id"]
        finding = client.get("/api/findings", params={"asset_id": str(asset)}).json()["items"][0]
        assert finding["model_display"] == "FortiGate VM" and not finding["evaluation_stale"]
        audit = list_audit(app, technician, tenant_id, action="ASSET_IDENTITY_CHANGED")
        assert [(entry["actor_id"], entry["object_id"]) for entry in audit] == [(technician.id, asset)]


def test_device_model_catalogue_reuses_concurrent_variants_and_audits_rename(tenant_context):
    from concurrent.futures import ThreadPoolExecutor

    from beacon.db import DeviceModel, DeviceModelName

    owner, app, tenant_id, _, operator, (_, viewer) = tenant_context
    technician = TrustedPrincipal(uuid4())
    with owner.begin() as connection:
        connection.execute(insert(MspGrant), [
            {"principal_id": technician.id, "role": "analyst"},
            {"principal_id": operator.id, "role": "admin"},
        ])
    url = "/api/device-models"
    scope = {"vendor": "Fortinet", "family": "fortios"}

    def config(principal):
        return ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_id, principal.id)

    def add(name):
        with TestClient(create_app(config(technician))) as client:
            response = client.post(url, json={**scope, "name": name})
            assert response.status_code == 200, response.text
            return response.json()

    with TestClient(create_app(config(viewer))) as client:
        assert client.get(url, params=scope).json()["can_edit"] is False
        assert client.post(url, json={**scope, "name": "Synthetic model A"}).status_code == 403
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(add, ("Synthetic model A", "  sYNTHETIC   model A  "))
    assert first == second
    with pytest.raises(IntegrityError), app.begin() as connection:
        connection.execute(insert(DeviceModel).values(
            vendor="fortinet", family="FortiGate", id=uuid4(), name=" SYNTHETIC  model a ",
        ))
    with pytest.raises(IntegrityError), app.begin() as connection:
        connection.execute(insert(DeviceModelName).values(
            vendor="fortinet", family="FortiGate", model_id=UUID(first["id"]), name=" fg-90G ",
        ))
    assert add("Synthetic model AB")["id"] != first["id"]
    with TestClient(create_app(config(operator))) as client:
        listed = client.get(url, params={**scope, "family": " fOrTiGaTe ", "search": "FG-90G"}).json()
        assert listed["family"] == "FortiGate"
        assert [item["name"] for item in listed["items"]] == ["FortiGate 90G"]
        for alias in ("FoRtIgatE  30D", "FG-30D"):
            result = client.post(url, json={**scope, "name": alias})
            assert result.json()["name"] == "FortiGate 30D"
        site = create_site(app, operator, tenant_id, "Catalogue test site")
        created = client.post("/api/assets", json={
            "site_id": str(site), "hostname": "catalogue-test.example", "vendor": "fortinet",
            "product": "fortios", "version": "7.4.11", "model": "  fG-90g ",
        })
        assert created.status_code == 201
        assert client.get(f"/api/assets/{created.json()['id']}").json()["model"] == "FortiGate 90G"
        other_scope = {**scope, "family": "FortiManager", "search": "90G"}
        assert client.get(url, params=other_scope).json()["items"] == []
        assert client.post(url, json={**scope, "vendor": "Unknown vendor", "name": "X"}).status_code == 422
        change = {**scope, "name": "Synthetic renamed model A", "expected": first["name"]}
        renamed = client.patch(f"{url}/{first['id']}", json=change).json()
        assert renamed == {"id": first["id"], "name": change["name"]}
        assert client.patch(f"{url}/{first['id']}", json=change).status_code == 409
        assert client.get(url, params={**scope, "search": "Synthetic model A"}).json()["items"]
    assert add("Synthetic model A") == renamed
    events = list_audit(app, operator, tenant_id, action="DEVICE_MODEL_RENAMED")
    assert [(event["actor_id"], str(event["object_id"])) for event in events] == [
        (operator.id, first["id"]),
    ]


def test_external_asset_id_is_optional_exact_unique_and_tenant_scoped(tenant_context):
    from beacon.inventory import edit_asset_identity

    _, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    site_a = create_site(app, principal_a, tenant_a, "Site with IDs")
    site_b = create_site(app, principal_b, tenant_b, "Site with IDs")
    asset_a = create_asset(app, principal_a, tenant_a, AssetInput(
        site_a, "old.example", "fortinet", "fortios", "7.4.9", external_id="S00042",
    ))
    asset_b = create_asset(app, principal_b, tenant_b, AssetInput(
        site_b, "foreign.example", "fortinet", "fortios", "7.4.9", external_id="S00042",
    ))
    config = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_a, principal_a.id)
    with TestClient(create_app(config)) as client:
        exact, = client.get("/api/assets", params={"external_id": "S00042"}).json()["items"]
        assert exact["id"] == str(asset_a)
        assert client.get("/api/assets", params={"external_id": "s00042"}).json()["total"] == 0
        assert client.get("/api/assets", params={"search": "s00042"}).json()["total"] == 1
        assert client.get(f"/api/assets/{asset_b}").status_code == 404
        data = {"site_id": str(site_a), "hostname": "duplicate.example", "vendor": "fortinet",
                "product": "fortios", "version": "7.4.9", "external_id": "S00042"}
        assert client.post("/api/assets", json=data).json()["detail"]["code"] == "DUPLICATE_EXTERNAL_ID"
        data["external_id"] = "inventory/edge-7"
        assert client.post("/api/assets", json=data).status_code == 201
        data.update(hostname="bad.example", external_id="bad\nID")
        assert client.post("/api/assets", json=data).status_code == 422
        change = {"site_id": str(site_a), "expected_site_id": str(site_a), "hostname": "new.example",
                  "expected_hostname": "old.example", "external_id": {"expected": "wrong", "name": None}}
        url = f"/api/assets/{asset_a}/identity"
        assert client.patch(url, json=change).status_code == 409
        assert client.get(f"/api/assets/{asset_a}").json()["hostname"] == "old.example"
        change["external_id"]["expected"] = "S00042"
        assert client.patch(url, json=change).status_code == 204
        assert client.get(f"/api/assets/{asset_a}").json()["external_id"] is None
        assert client.get(f"/api/assets/{asset_a}").json()["hostname"] == "new.example"
    with pytest.raises(PermissionError):
        edit_asset_identity(app, viewer_a, tenant_a, asset_a, "new.example", site_a,
                            "new.example", site_a, external_id=(None, "Denied"))


def test_cmdb_links_id_then_resolves_changed_hostname_and_rejects_conflicts(tenant_context):
    _, app, tenant_a, _, principal_a, _ = tenant_context
    site = create_site(app, principal_a, tenant_a, "Main lab")
    other_site = create_site(app, principal_a, tenant_a, "Other lab")
    asset = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "current.example", "fortinet", "fortios", "7.4.9",
    ))
    create_asset(app, principal_a, tenant_a, AssetInput(
        site, "other.example", "fortinet", "fortios", "7.4.9", external_id="CMDB:B",
    ))
    header = "site_name,hostname,vendor,product,version,platform,edition,model,external_id\n"

    def csv_row(host, version, external, name="Main lab"):
        return f"{name},{host},fortinet,fortios,{version},,,,{external}\n"

    raw = (header + csv_row("current.example", "7.4.9", "S001")).encode()
    preview = preview_cmdb_csv(app, principal_a, tenant_a, raw)
    assert not preview.problems and len(preview.links) == 1
    assert commit_cmdb_csv(app, principal_a, tenant_a, raw, preview.sha256,
                           preview.state_sha256)["linked_count"] == 1
    raw = (header + csv_row("cmdb-renamed.example", "7.4.10", "S001")).encode()
    preview = preview_cmdb_csv(app, principal_a, tenant_a, raw)
    update, = preview.updates
    assert update.asset_id == asset and update.hostname == "current.example"
    commit_cmdb_csv(app, principal_a, tenant_a, raw, preview.sha256, preview.state_sha256)
    stored = get_asset(app, principal_a, tenant_a, asset)
    assert (stored["hostname"], stored["version"], stored["external_id"]) == (
        "current.example", "7.4.10", "S001",
    )
    for hostname, location in (("other.example", "Main lab"), ("unknown.example", "Other lab")):
        raw = (header + csv_row(hostname, "7.4.11", "S001", location)).encode()
        rejected = preview_cmdb_csv(app, principal_a, tenant_a, raw)
        assert [problem.code for problem in rejected.problems] == ["EXTERNAL_ID_CONFLICT"]
    raw = (header + csv_row("new.example", "7.4.11", "S001")
           + csv_row("other-new", "7.4.10", "S001")).encode()
    assert [p.code for p in preview_cmdb_csv(app, principal_a, tenant_a, raw).problems] == [
        "DUPLICATE_EXTERNAL_ID",
    ]
    assert [p.code for p in preview_asset_csv(app, principal_a, tenant_a, raw).problems] == [
        "DUPLICATE_EXTERNAL_ID", "DUPLICATE_EXTERNAL_ID",
    ]
    assert list_assets(app, principal_a, tenant_a, site_id=other_site) == []


def test_technician_queues_keep_verified_fix_distinct_from_analyst_decision(tenant_context):
    from beacon.technician_work import technician_work_items

    owner, app, tenant, other_tenant, principal, _ = tenant_context
    site = create_site(app, principal, tenant, "Synthetic lab")
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    upgraded = create_asset(app, principal, tenant, AssetInput(
        site, "verified.example", "fortinet", "fortimanager", "7.4.9",
    ))
    manually_closed = create_asset(app, principal, tenant, AssetInput(
        site, "manual.example", "fortinet", "fortimanager", "7.4.9",
    ))
    unclear = create_asset(app, principal, tenant, AssetInput(
        site, "unknown.example", "fortinet", "fortimanager", "unrecognized",
    ))
    for asset in (upgraded, manually_closed, unclear):
        evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
    original, = list_findings(app, principal, tenant, asset_id=manually_closed)
    change_workflow(app, principal, tenant, manually_closed, "fortinet", "FG-IR-26-247", WorkflowChange(
        "RESOLVED", "Recorded manually", None, original["latest_revision_sha256"],
        original["latest_asset_fingerprint"], "DEMO-1",
    ))
    before, = list_findings(app, principal, tenant, asset_id=upgraded)
    change_workflow(app, principal, tenant, upgraded, "fortinet", "FG-IR-26-247", WorkflowChange(
        "AWAITING_VERIFICATION", "Change reported", None, before["latest_revision_sha256"],
        before["latest_asset_fingerprint"],
    ))
    waiting_to_check = finding_overview(app, principal, tenant, group_by="remediation", decision="OPEN")
    assert any(row["hostname"] == "verified.example" and row["awaiting_count"] == 1
               for row in waiting_to_check["actions"])
    update_asset_version(app, principal, tenant, upgraded, "7.4.9", "7.4.12")
    waiting = technician_work_items(app, principal, tenant, "verification")
    assert {item["hostname"] for item in waiting["items"]} == {"verified.example", "unknown.example"}
    evaluate_asset(app, principal, tenant, upgraded, "fortinet", "FG-IR-26-247")
    result = technician_work_items(app, principal, tenant, "handled")
    choices = {item["hostname"]: item for item in result["items"]}
    assert choices["verified.example"]["outcome"] == "VERIFIED_FIXED"
    assert choices["manual.example"]["outcome"] == "RESOLVED"
    assert choices["manual.example"]["evidence"] == "Recorded manually"
    assert choices["manual.example"]["ticket"] == "DEMO-1"
    assert technician_work_items(app, principal, tenant, "handled", customer="Unrelated")["total"] == 0
    scoped = technician_work_items(app, principal, tenant, "handled", asset_id=manually_closed)
    choices = [(item["asset_id"], item["outcome"]) for item in scoped["items"]]
    assert choices == [(manually_closed, "RESOLVED")]
    scoped = technician_work_items(app, principal, tenant, "verification", asset_id=unclear)
    assert [item["asset_id"] for item in scoped["items"]] == [unclear]
    with pytest.raises(PermissionError):
        technician_work_items(app, principal, other_tenant, "handled")


def test_action_notices_group_priority_and_reopen_expired_risk(tenant_context):
    from beacon.action_notices import action_notices
    from beacon.inventory import edit_asset_identity

    owner, app, tenant, foreign, principal, (_, viewer) = tenant_context
    site = create_site(app, principal, tenant, "Synthetic lab")
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    holders = []
    for hostname in ("one-alert.example", "two-alert.example"):
        asset = create_asset(app, principal, tenant, AssetInput(
            site, hostname, "fortinet", "fortimanager", "7.4.9",
        ))
        edit_asset_identity(app, principal, tenant, asset, hostname, site, hostname, site,
                            team=(None, "Network"), customer=(None, "Synthetic customer"))
        holders.append(asset)
        evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
        # No new event from an identical revision and software observation.
        evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
    group, = action_notices(app, principal, tenant, team="Network")["items"]
    assert group["type"] == "NEW_AFFECTED" and group["asset_count"] == 2 and group["site_count"] == 1
    assert action_notices(app, principal, tenant, customer="Other")["items"] == []
    with pytest.raises(PermissionError):
        action_notices(app, principal, foreign)
    with pytest.raises(PermissionError):
        action_notices(app, viewer, tenant)
    asset = holders[0]
    finding, = list_findings(app, principal, tenant, asset_id=asset)
    expiry = datetime.now(UTC) + timedelta(days=1)
    change_workflow(app, principal, tenant, asset, "fortinet", "FG-IR-26-247", WorkflowChange(
        "ACCEPTED_RISK", "Synthetic approved risk", None, finding["latest_revision_sha256"],
        finding["latest_asset_fingerprint"], None, expiry,
    ))
    assert not any(row["type"] == "RISK_EXPIRED" for row in action_notices(app, principal, tenant)["items"])
    at_expiry = action_notices(app, principal, tenant, now=expiry + timedelta(seconds=1))
    expired, = [row for row in at_expiry["items"] if row["type"] == "RISK_EXPIRED"]
    assert expired["assets"] == [{"hostname": "one-alert.example", "site": "Synthetic lab"}]


def test_pdf_queue_groups_same_action_across_sites_with_observed_progress(tenant_context):
    from beacon.inventory import edit_asset_identity

    owner, app, tenant, foreign, principal, _ = tenant_context
    alpha = create_site(app, principal, tenant, "Synthetic Alpha")
    beta = create_site(app, principal, tenant, "Synthetic Beta")
    import_csaf(owner, CSAF_RAW, CSAF_URL)

    def evaluated(site, host, customer, team="East"):
        asset = create_asset(app, principal, tenant, AssetInput(
            site, host, "fortinet", "fortimanager", "7.4.9",
        ))
        edit_asset_identity(app, principal, tenant, asset, host, site, host, site,
                            team=(None, team), customer=(None, customer) if customer else None)
        evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
        return asset

    alpha_asset = evaluated(alpha, "manager-alpha.example", "Demo")
    evaluated(beta, "manager-beta.example", "Demo")
    fixed = evaluated(beta, "manager-fixed.example", "Demo")
    evaluated(alpha, "other-team.example", "Demo", "West")
    evaluated(beta, "other-customer.example", "Other")
    evaluated(beta, "unlabelled.example", None)
    update_asset_version(app, principal, tenant, fixed, "7.4.9", "7.4.12")
    evaluate_asset(app, principal, tenant, fixed, "fortinet", "FG-IR-26-247")
    options = dict(group_by="remediation", decision="OPEN", grouped_actions=True, team_scope="East")
    results = finding_overview(app, principal, tenant, **options)
    assert results["total_groups"] == 3
    shared, = [item for item in results["work_actions"] if item["device_count"] == 3]
    assert shared["remaining"] == 2 and shared["verified_fixed"] == 1
    assert shared["site_count"] == 2 and shared["minimum"] == "7.4.12"
    action, = finding_overview(app, principal, tenant, work_id=shared["id"], **options)["work_actions"]
    hosts = {member["hostname"] for member in action["members"]}
    assert hosts == {"manager-alpha.example", "manager-beta.example"}
    assert action["fixed_devices"][0]["hostname"] == "manager-fixed.example"
    assert finding_overview(app, principal, tenant, search="manager-alpha", **options)["total_groups"] == 1
    scoped = finding_overview(app, principal, tenant, asset_id=alpha_asset, **options)
    scoped_action, = scoped["work_actions"]
    assert scoped["customers"] == ["Demo"]
    scoped_counts = tuple(scoped_action[key] for key in ("remaining", "device_count", "verified_fixed"))
    assert scoped_counts == (1, 1, 0)
    scoped_detail, = finding_overview(
        app, principal, tenant, asset_id=alpha_asset, work_id=scoped_action["id"],
        work_device=alpha_asset, **options,
    )["work_actions"]
    assert {member["asset_id"] for member in scoped_detail["device_members"]} == {str(alpha_asset)}
    assert finding_overview(app, principal, tenant, asset_id=alpha_asset,
                           site_id=beta, **options)["work_actions"] == []
    assert finding_overview(app, principal, tenant, asset_id=alpha_asset,
                           customer="Other", **options)["work_actions"] == []
    assert finding_overview(app, principal, tenant, asset_id=alpha_asset,
                            **{**options, "team_scope": "West"})["work_actions"] == []
    assert finding_overview(app, principal, tenant, team_scope="West", group_by="remediation",
                            decision="OPEN", grouped_actions=True, work_id=shared["id"])["work_actions"] == []
    with pytest.raises(PermissionError):
        finding_overview(app, principal, foreign, **options)


@pytest.mark.parametrize("final_state", ["NOT_APPLICABLE", "RESOLVED"])
def test_workflow_batch_is_atomic_exact_scoped_and_audited(tenant_context, final_state):
    owner, app, tenant_a, tenant_b, analyst, (other_analyst, viewer) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    vendor, advisory_id = "fortinet", "FG-IR-26-247"
    site = create_site(app, analyst, tenant_a, "Synthetic batch site")
    other_site = create_site(app, other_analyst, tenant_b, "Synthetic unrelated site")

    def add(tenant, principal, location, hostname, version="7.4.9"):
        asset_id = create_asset(app, principal, tenant, AssetInput(
            location, hostname, vendor, "fortimanager", version,
        ))
        evaluate_asset(app, principal, tenant, asset_id, vendor, advisory_id)
        finding = list_findings(app, principal, tenant, asset_id=asset_id)[0]
        return {
            "asset_id": str(asset_id),
            "expected_event_id": None,
            "expected_revision_sha256": finding["latest_revision_sha256"],
            "expected_asset_fingerprint": finding["latest_asset_fingerprint"],
        }

    first, second = sorted([
        add(tenant_a, analyst, site, "first-batch.example"),
        add(tenant_a, analyst, site, "second-batch.example"),
    ], key=lambda item: item["asset_id"])
    singleton = add(tenant_a, analyst, site, "singleton-batch.example")
    not_selected = add(tenant_a, analyst, site, "not-selected.example")
    uncertain = add(tenant_a, analyst, site, "uncertain.example", "7.4.9 build6002")
    retired = add(tenant_a, analyst, site, "retired.example")
    from beacon.inventory import change_asset_retirement

    change_asset_retirement(app, analyst, tenant_a, UUID(retired["asset_id"]), "retire")
    other_tenant = add(tenant_b, other_analyst, other_site, "different-tenant.example")
    findings_before = {
        row["asset_id"]: (row["match_state"], row["exposure_state"], row["version"])
        for row in list_findings(app, analyst, tenant_a)
    }
    path = "/api/findings/workflow/batch"
    body = {"vendor": vendor, "advisory_id": advisory_id, "state": final_state,
            "reason": "Verified during scheduled maintenance", "ticket_reference": "SYNTH-42",
            "items": [second, first]}

    def settings(tenant, principal):
        return ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant, principal.id)

    def workflow_count(tenant):
        with owner.connect() as connection:
            event_count = connection.scalar(select(func.count()).select_from(WorkflowEvent)
                                            .where(WorkflowEvent.tenant_id == tenant))
            audit_count = connection.scalar(select(func.count()).select_from(AuditEvent).where(
                AuditEvent.tenant_id == tenant, AuditEvent.action == "WORKFLOW_CHANGED",
            ))
            return event_count, audit_count

    with (TestClient(create_app(settings(tenant_a, analyst))) as client,
          TestClient(create_app(settings(tenant_a, viewer))) as read_only,
          TestClient(create_app(settings(tenant_b, analyst))) as denied):
        assert read_only.post(path, json=body).status_code == 403
        assert denied.post(path, json=body).status_code == 403
        assert client.post(path, json={**body, "state": "ACCEPTED_RISK"}).status_code == 422
        assert client.post(path, json={**body, "items": []}).status_code == 422
        assert client.post(path, json={**body, "items": [first] * 26}).status_code == 422
        assert client.post(path, json={**body, "items": [first, first]}).status_code == 422
        assert client.post(path, json={**body, "select_all": True}).status_code == 422
        assert client.post(path, json={**body, "reason": "  "}).status_code == 422
        assert client.post(path, json={**body, "advisory_id": "FG-IR-26-999"}).status_code == 404
        mixed_tenant = client.post(path, json={**body, "items": [first, other_tenant]})
        assert mixed_tenant.status_code == 404
        assert mixed_tenant.json()["detail"]["code"] == "FINDING_NOT_FOUND"
        assert workflow_count(tenant_b) == (0, 0)
        assert client.post(path, json={**body, "items": [first, uncertain]}).status_code == 409
        assert client.post(path, json={**body, "items": [first, retired]}).status_code == 409
        assert workflow_count(tenant_a) == (0, 0)
        stale_values = {
            "expected_event_id": str(uuid4()),
            "expected_revision_sha256": "a" * 64,
            "expected_asset_fingerprint": "b" * 64,
        }
        for field, stale_value in stale_values.items():
            stale = client.post(path, json={**body, "items": [first, {**second, field: stale_value}]})
            assert stale.status_code == 409
            assert stale.json()["error"]["code"] == "WORKFLOW_CONFLICT"
            # The first sorted item is processed successfully, then the second
            # conflicts. Both its workflow and audit inserts must roll back.
            assert workflow_count(tenant_a) == (0, 0)
        response = client.post(path, json=body)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        items = response.json()["items"]
        assert [row["asset_id"] for row in items] == [second["asset_id"], first["asset_id"]]
        assert [row["state"] for row in items] == [final_state, final_state]
        assert workflow_count(tenant_a) == (2, 2)
        assert client.post(path, json=body).status_code == 409
        assert workflow_count(tenant_a) == (2, 2)
        single_body = {**body, "items": [singleton]}
        assert read_only.post(path, json=single_body).status_code == 403
        assert client.post(path, json={**single_body, "items": [other_tenant]}).status_code == 404
        single = client.post(path, json=single_body)
        assert single.status_code == 200
        item, = single.json()["items"]
        assert item["asset_id"] == singleton["asset_id"] and item["state"] == final_state
        assert client.post(path, json=single_body).status_code == 409
        assert workflow_count(tenant_a) == (3, 3)
        assert workflow_count(tenant_b) == (0, 0)
        tracking = client.post(path, json={**body, "state": "INVESTIGATING", "items": [uncertain]})
        assert tracking.status_code == 200
        assert tracking.json()["items"][0]["asset_id"] == uncertain["asset_id"]
        assert workflow_count(tenant_a) == (4, 4)

    for target in (first, second, singleton, not_selected):
        events = list_workflow_events(app, analyst, tenant_a, UUID(target["asset_id"]), vendor, advisory_id)
        if target == not_selected:
            assert events == []
        else:
            assert len(events) == 1
            assert events[0]["reason"] == body["reason"]
            assert events[0]["ticket_reference"] == "SYNTH-42"
    assert findings_before == {
        row["asset_id"]: (row["match_state"], row["exposure_state"], row["version"])
        for row in list_findings(app, analyst, tenant_a)
    }


def test_asset_assignment_options_search_bounded_workspace_inventory(tenant_context):
    from fastapi.testclient import TestClient

    from beacon.api import ApiSettings, create_app

    owner, app, tenant, other_tenant, principal, (other, viewer) = tenant_context
    site = create_site(app, principal, tenant, "Synthetic Site A")
    remote_site = create_site(app, other, other_tenant, "Synthetic Site B")
    now = datetime.now(UTC)
    with owner.begin() as conn:
        def record(scope, site_id, n, customer, team, retired_at=None):
            return {
                "tenant_id": scope, "site_id": site_id, "id": uuid4(), "hostname": f"asset-{n}.example",
                "vendor": "fortinet", "product": "fortimanager", "version": "7.4.9",
                "last_verified_at": now, "retired_at": retired_at,
                "customer_name": customer, "responsible_team": team,
            }

        conn.execute(insert(Asset), [
            *[record(tenant, site, i, f"Customer {i:03d}", "Active East") for i in range(540)],
            record(tenant, site, 541, "Literal 50%_ Group", "Active West"),
            record(tenant, site, 542, "Retired only", "Retired only", now),
            record(other_tenant, remote_site, 1, "Foreign customer", "Foreign team"),
        ])
    url = os.environ["BEACON_APP_DATABASE_URL"]
    endpoint = "/api/assets/assignment-options"
    with TestClient(create_app(ApiSettings("development", True, url, tenant, principal.id))) as client:
        initial = client.get(endpoint, params={"field": "customer"}).json()
        assert initial == {"items": [f"Customer {i:03d}" for i in range(100)], "truncated": True}
        assert client.get(endpoint, params={"field": "customer", "search": "customer 539"}).json() == {
            "items": ["Customer 539"], "truncated": False,
        }
        assert client.get(endpoint, params={"field": "customer", "search": "%_"}).json()["items"] == [
            "Literal 50%_ Group",
        ]
        assert client.get(endpoint, params={"field": "team"}).json()["items"] == [
            "Active East", "Active West",
        ]
        assert client.get(endpoint, params={"field": "customer", "search": "foreign"}).json()["items"] == []
        foreign_workspace = client.get(endpoint, params={"field": "customer", "workspace_id": other_tenant})
        assert foreign_workspace.status_code == 403
        assert client.get(endpoint, params={"field": "unknown"}).status_code == 422
        assert client.get(endpoint, params={"field": "team", "search": "\x00"}).status_code == 422
    with TestClient(create_app(ApiSettings("development", True, url, tenant, viewer.id))) as client:
        assert client.get(endpoint, params={"field": "customer"}).status_code == 403


def test_carbon_directory_retains_default_site_subset_and_enforces_mutation_scope(tenant_context):
    from beacon.inventory import change_site

    owner, app, tenant, other_tenant, principal, (other, viewer) = tenant_context
    active = create_site(app, principal, tenant, "Active office")
    closed = create_site(app, principal, tenant, "Closed office")
    change_site(app, principal, tenant, closed, "retire", "Closed office", False)
    foreign = create_site(app, other, other_tenant, "Foreign office")
    empty_tenant = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(Tenant).values(id=empty_tenant, name="No sites yet"))
        conn.execute(insert(PrincipalGrant).values(
            tenant_id=empty_tenant, principal_id=principal.id, role="admin",
        ))
    app_url = os.environ["BEACON_APP_DATABASE_URL"]
    endpoint = "/api/msp/overview"
    with TestClient(create_app(ApiSettings("development", True, app_url, tenant, principal.id))) as client:
        default = client.get(endpoint).json()["items"]
        assert [row["site_id"] for row in default] == [str(active)]
        assert "can_manage" not in default[0] and "retired_at" not in default[0]
        all_sites = client.get(endpoint, params={"directory": True}).json()["items"]
        assert {row["site_id"] for row in all_sites} == {None, str(active), str(closed)}
        assert all(row["can_manage"] and row["can_create"] for row in all_sites)
        assert any(row["workspace_id"] == str(empty_tenant) and row["assets"] == 0 for row in all_sites)
        site_lookup = {row["site_id"]: row for row in all_sites}
        assert site_lookup[str(closed)]["retired_at"]
        deleted = client.post(f"/api/sites/{closed}/permanent-removal", json={
            "expected_retired_at": site_lookup[str(closed)]["retired_at"], "confirmed_name": "Closed office",
        })
        assert deleted.status_code == 204
        assert client.patch(f"/api/sites/{foreign}", json={
            "action": "edit", "expected_name": "Foreign office", "expected_retired": False, "name": "Denied",
        }).status_code == 404
        assert client.patch(f"/api/customers/{other_tenant}", json={
            "expected_name": "Synthetic Customer B", "name": "Denied",
        }).status_code == 403
        rename_body = {"expected_name": "Synthetic Customer A", "name": "Renamed workspace"}
        assert client.patch(f"/api/customers/{tenant}", json=rename_body).status_code == 204
        assert client.patch(f"/api/customers/{tenant}", json=rename_body).status_code == 409
        assert client.get(endpoint, params={"search": "Renamed workspace"}).json()["items"][0][
            "workspace"
        ] == "Renamed workspace"
        assert client.get("/api/audit", params={"action": "CUSTOMER_RENAMED"}).json()["items"][0][
            "object_id"
        ] == str(tenant)
    with TestClient(create_app(ApiSettings("development", True, app_url, tenant, viewer.id))) as client:
        rows = client.get(endpoint, params={"directory": True}).json()["items"]
        assert rows and all(not row["can_manage"] and not row["can_create"] for row in rows)
        assert client.patch(f"/api/customers/{tenant}", json={
            "expected_name": "Renamed workspace", "name": "Denied",
        }).status_code == 403


def test_carbon_advisory_display_reads_verified_sources_without_static_files(tenant_context):
    owner, _app, tenant_a, tenant_b, principal_a, _others = tenant_context
    raw = (ROOT / "tests/fixtures/live-source/fg-ir-24-535.csaf.json").read_bytes()
    url = ("https://filestore.fortinet.com/fortiguard/psirt/"
           "csaf_authentication-bypass-in-node-js-websocket-module_fg-ir-24-535.json")
    imported = import_csaf(owner, raw, url)
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    import_csaf(owner, (ROOT / "tests/fixtures/live-source/fg-ir-24-423.csaf.json").read_bytes(),
                "https://filestore.fortinet.com/fortiguard/psirt/"
                "csaf_missing-authentication-in-fgfmsd_fg-ir-24-423.json")
    path = "/api/advisories/fortinet/FG-IR-24-535/revisions/" + imported["content_sha256"]
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant_a, principal_a.id)
    kev_raw = (ROOT / "tests/fixtures/cisa-kev-mini.json").read_bytes()
    with TestClient(create_app(settings)) as client:
        def catalog():
            response = client.get("/api/advisories")
            assert response.headers["cache-control"] == "no-store"
            assert response.status_code == 200
            return {row["advisory_id"]: row for row in response.json()["items"]}

        assert catalog()["FG-IR-24-535"]["cisa_kev"] is None
        import_kev(owner, kev_raw, KEV_URL)
        advisories = catalog()
        assert advisories["FG-IR-24-535"]["cisa_kev"] is True
        assert advisories["FG-IR-24-535"]["advisory_cvss_base_score"] is None
        assert advisories["FG-IR-24-423"]["advisory_severity"] == "CRITICAL"
        assert advisories["FG-IR-24-423"]["advisory_cvss_base_score"] == 9.8
        assert advisories["FG-IR-26-247"]["cisa_kev"] is False
        result = client.get(path).json()
        ranges = result["fortinet_affected_ranges"]
        assert ranges == advisories["FG-IR-24-535"]["fortinet_affected_ranges"]
        assert ranges["entries"]["0"]["FortiOS 7.0"] == ["7.0.0 through 7.0.16"]
        assert ranges["entries"]["2"]["FortiProxy 7.2"] == ["7.2.0 through 7.2.12"]
        assert "raw_evidence" not in result and "raw_evidence" not in advisories["FG-IR-24-535"]

        newer = json.loads(kev_raw)
        newer["dateReleased"] = "2026-12-10T00:00:00Z"
        newer["vulnerabilities"][0]["cveID"] = "CVE-2099-9090"
        import_kev(owner, json.dumps(newer).encode(), KEV_URL)
        assert catalog()["FG-IR-24-535"]["cisa_kev"] is False

    denied = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                         tenant_b, principal_a.id)
    with TestClient(create_app(denied)) as client:
        assert client.get("/api/advisories").status_code == 403
        assert client.get(path).status_code == 403


def test_carbon_customer_provisioning_requires_global_directory_role(tenant_context):
    from sqlalchemy.engine import make_url

    owner, app, tenant, other_tenant, principal, (other, viewer) = tenant_context
    global_admin, global_analyst = uuid4(), uuid4()
    with owner.begin() as conn:
        conn.execute(insert(MspGrant), [
            {"principal_id": global_admin, "role": "admin"},
            {"principal_id": global_analyst, "role": "analyst"},
        ])
    url = os.environ["BEACON_APP_DATABASE_URL"]
    endpoint = "/api/customers"
    for actor in (principal.id, other.id, viewer.id):
        with TestClient(create_app(ApiSettings("development", True, url, tenant, actor))) as client:
            assert client.get(endpoint + "/capabilities").json() == {"can_create": False}
            assert client.post(endpoint, json={"name": "Denied tenant"}).status_code == 403
    # Production provisioning is optional: this fixture grants just these two
    # columns temporarily, using the test database owner rather than the app.
    with app.begin() as conn:
        has_insert = bool(conn.scalar(text(
            "SELECT has_column_privilege('public.tenants', 'id', 'INSERT') "
            "AND has_column_privilege('public.tenants', 'name', 'INSERT')"
        )))
    app_role = make_url(url).username
    assert app_role is not None
    if not has_insert:
        with TestClient(create_app(ApiSettings("development", True, url, tenant, global_admin))) as client:
            assert client.get(endpoint + "/capabilities").json() == {"can_create": False}
            assert client.post(endpoint, json={"name": "Denied until configured"}).status_code == 403
        with owner.begin() as conn:
            role = conn.dialect.identifier_preparer.quote(app_role)
            conn.exec_driver_sql(f"GRANT INSERT (id, name) ON tenants TO {role}")
    try:
        with TestClient(create_app(ApiSettings("development", True, url, tenant, global_admin))) as client:
            assert client.get(endpoint + "/capabilities").json() == {"can_create": True}
            assert client.post(endpoint, json={"name": " Invalid whitespace "}).status_code == 422
            response = client.post(endpoint, json={"name": "New synthetic customer"})
            assert response.status_code == 201
            created = response.json()["id"]
            assert created not in (str(tenant), str(other_tenant))
            directory = client.get("/api/msp/overview", params={"directory": True}).json()["items"]
            assert any(row["workspace_id"] == created and row["workspace"] == "New synthetic customer" and
                       row["site_id"] is None and row["can_manage"] for row in directory)
            assert client.get("/api/audit", params={"workspace_id": created, "action": "CUSTOMER_CREATED"}
                              ).json()["items"][0]["object_id"] == created
            assert client.post("/api/sites", params={"workspace_id": created},
                               json={"name": "New customer headquarters"}).status_code == 201
        with TestClient(create_app(ApiSettings("development", True, url, tenant, principal.id))) as client:
            directory = client.get("/api/msp/overview", params={"directory": True}).json()["items"]
            assert all(row["workspace_id"] != created for row in directory)
        # App can create a scoped customer but has no authority to manufacture a grant.
        with app.begin() as conn:
            assert not conn.scalar(text("SELECT has_table_privilege('public.msp_grants', 'INSERT')"))
    finally:
        if not has_insert:
            with owner.begin() as conn:
                role = conn.dialect.identifier_preparer.quote(app_role)
                conn.exec_driver_sql(f"REVOKE INSERT (id, name) ON tenants FROM {role}")


def test_directory_csv_routes_customers_and_only_creates_approved_records(tenant_context):
    from sqlalchemy.engine import make_url

    owner, app, tenant, other_tenant, principal, (_other, viewer) = tenant_context
    admin, analyst = uuid4(), uuid4()
    source = (
        "customer_code,customer_cmdb_id,customer_name,site_name,hostname,vendor,product,version,model,external_id\n"
        "EAST,SC1,East Ltd,Same site,east.example.test,fortinet,fortios,7.4.13,foRTigate 70g,S1\n"
        "WEST,SC2,West Ltd,Same site,west.example.test,fortinet,fortios,7.4.13,FortiGate 40F,S1\n"
        "NEW,SC3,New Ltd,Lab,new.example.test,fortinet,fortios,7.4.13,FortiGate 40F,S2\n"
        "EAST,SC2,Conflicting,Same site,bad.example.test,fortinet,fortios,7.4.13,FortiGate 40F,S3\n"
    )
    url = os.environ["BEACON_APP_DATABASE_URL"]
    app_role = make_url(url).username
    assert app_role
    with owner.begin() as conn:
        conn.execute(insert(MspGrant), [{"principal_id": admin, "role": "admin"},
                                         {"principal_id": analyst, "role": "analyst"}])
        conn.execute(update(Tenant).where(Tenant.id == tenant).values(customer_code="EAST", cmdb_id="SC1"))
        conn.execute(update(Tenant).where(Tenant.id == other_tenant).values(
            customer_code="WEST", cmdb_id="SC2",
        ))
        role = conn.dialect.identifier_preparer.quote(app_role)
        conn.exec_driver_sql(f"GRANT INSERT (id, name, customer_code, cmdb_id) ON tenants TO {role}")
    create_site(app, principal, tenant, "Same site")
    preview_url = "/api/assets/import/directory/preview"
    commit_url = "/api/assets/import/directory/commit"
    try:
        for actor in (principal.id, viewer.id):
            with TestClient(create_app(ApiSettings("development", True, url, tenant, actor))) as denied:
                assert denied.post(preview_url, json={"csv": source}).status_code == 403
                assert denied.post("/api/customers", json={"name": "Denied"}).status_code == 403
        with TestClient(create_app(ApiSettings("development", True, url, tenant, admin))) as client:
            tsv = (
                "ID\tTeknikstatus\tKund ID\tKund\tKundsite\tFQDN\tModell\tOS\tOS-Utgåva\tSkapad av\n"
                "S9001\tAktiv\tEAST\tEast Ltd\tSame site\ttsv.example.test\tFortiGate 70G\tFortiGate"
                "\tv7.4.13M-build11\tSynthetic author omitted from preview\n"
            )
            observed = tsv.replace("v7.4.13M-build11", "v7.4.13-build0000")
            preview = client.post(preview_url, json={"csv": observed}).json()["rows"][0]
            assert preview["issue"] is None and preview["version"] == "v7.4.13-build0000"
            assert preview["vendor"] == "fortinet" and preview["product"] == "fortios"
            assert client.get("/api/fortios-releases").status_code == 200
            rejected = client.post(preview_url, json={"csv": tsv})
            assert rejected.status_code == 200 and rejected.json()["rows"][0]["issue"]
            corrected = client.post(preview_url, json={
                "csv": tsv, "edits": {"2": {"vendor": "fortinet", "product": "fortios", "version": "7.4.13"}},
            })
            assert corrected.status_code == 200 and corrected.json()["rows"][0]["issue"] is None
            assert "Synthetic author" not in corrected.text
            assert corrected.json()["rows"][0]["external_id"] == "S9001"
            response = client.post(preview_url, json={"csv": source})
            assert response.status_code == 200, response.text
            result = response.json()
            # Conflicting references must not be resolved by a plausible-looking name.
            assert result["rows"][-1]["issue"] == "CUSTOMER_REFERENCES_CONFLICT"
            # Drop the contradictory pair for this approval test. The good EAST and WEST
            # rows must not accidentally match the same customer's site.
            valid = source.rsplit("\n", 2)[0] + "\n"
            result = client.post(preview_url, json={"csv": valid}).json()
            assert [row["customer"] for row in result["rows"]] == [
                "EAST (Synthetic Customer A)", "WEST (Synthetic Customer B)", "NEW (New Ltd)",
            ]
            assert len(result["customer_proposals"]) == 1
            assert len({row["destination_group"] for row in result["rows"]}) == 3
            assert [row["destination_reference"] for row in result["rows"]] == [
                None, None, result["customer_proposals"][0]["key"],
            ]
            by_site = {row["name"]: row["key"] for row in result["site_proposals"]}
            assert set(by_site) == {"Same site", "Lab"}
            with owner.begin() as conn:
                assert conn.scalar(select(func.count()).select_from(Tenant)) == 2
                assert conn.scalar(select(func.count()).select_from(Asset)) == 0
            token = result["sha256"]
            expired = client.post(commit_url, json={"csv": valid + "\n", "sha256": token})
            assert expired.status_code in {409, 422}
            only_existing = client.post(commit_url, json={"csv": valid, "sha256": token})
            assert only_existing.status_code == 200, only_existing.text
            assert only_existing.json() == {"imported_count": 1, "customers_created": 0, "sites_created": 0}
            assert list_assets(app, principal, tenant)[0]["model_display"] == "FortiGate 70G"
            result = client.post(preview_url, json={"csv": valid}).json()
            assert result["rows"][0]["issue"] == "DEVICE_ALREADY_EXISTS"
            all_selected = client.post(commit_url, json={
                "csv": valid, "sha256": result["sha256"],
                "approved_customers": [item["key"] for item in result["customer_proposals"]],
                "approved_sites": [item["key"] for item in result["site_proposals"]],
            })
            assert all_selected.status_code == 200, all_selected.text
            assert all_selected.json() == {"imported_count": 2, "customers_created": 1, "sites_created": 2}
            with owner.begin() as conn:
                rows = conn.execute(select(Asset.hostname, Tenant.customer_code, Site.name)
                                    .join(Tenant, Asset.tenant_id == Tenant.id)
                                    .join(Site, (Site.tenant_id == Asset.tenant_id)
                                          & (Site.id == Asset.site_id)).order_by(Asset.hostname)).all()
                assert rows == [("east.example.test", "EAST", "Same site"),
                                ("new.example.test", "NEW", "Lab"),
                                ("west.example.test", "WEST", "Same site")]
    finally:
        with owner.begin() as conn:
            conn.exec_driver_sql(f"REVOKE INSERT (id, name, customer_code, cmdb_id) ON tenants FROM {role}")


def test_directory_csv_matches_long_site_ids_inside_the_selected_customer(tenant_context):
    from beacon.directory_csv import commit_directory_csv, preview_directory_csv

    owner, app, tenant, other_tenant, principal, (other, _) = tenant_context
    code = "LABSTOCKHOLM11"
    original = create_site(app, principal, tenant, "Old site label", code)
    create_site(app, other, other_tenant, "A second customer's site", code)
    create_site(app, principal, tenant, "Name clash", "ANOTHER")
    with owner.begin() as conn:
        conn.execute(update(Tenant).where(Tenant.id == tenant).values(customer_code="LAB"))
    source = (
        "customer_code,site_name,hostname,vendor,product,version,external_id\n"
        "LAB,LABSTOCKHOLM11 - New label,known.example.test,fortinet,fortimanager,7.4.9,S1\n"
        "LAB,LABSTOCKHOLM11 - Name clash,bad.example.test,fortinet,fortimanager,7.4.9,S2\n"
        "LAB,LABNEWOFFICE11 - New office,new.example.test,fortinet,fortimanager,7.4.9,S3\n"
    )
    plan = preview_directory_csv(app, principal, source, {}, {}, pilot_import=True)
    assert [row["issue"] for row in plan["rows"]] == [None, "SITE_REFERENCE_CONFLICT", None]
    assert plan["site_proposals"][0]["site_code"] == "LABNEWOFFICE11"
    result = commit_directory_csv(
        app, principal, source, {}, {}, plan["sha256"], set(),
        {plan["site_proposals"][0]["key"]}, pilot_import=True,
    )
    assert result == {"imported_count": 2, "customers_created": 0, "sites_created": 1}
    scoped = {row["hostname"]: row["site_id"] for row in list_assets(app, principal, tenant)}
    assert scoped["known.example.test"] == original
    assert {row["site_code"] for row in list_sites(app, principal, tenant)} == {
        "LABSTOCKHOLM11", "LABNEWOFFICE11", "ANOTHER",
    }


def test_directory_csv_imports_missing_firmware_without_inventing_a_version(tenant_context):
    from beacon.directory_csv import commit_directory_csv, preview_directory_csv

    owner, app, tenant, _other, principal, _others = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    with owner.begin() as conn:
        conn.execute(update(Tenant).where(Tenant.id == tenant).values(customer_code="LAB"))
    create_site(app, principal, tenant, "Lab")
    header = "customer_code,site_name,hostname,vendor,product,version,external_id\n"
    source = header + (
        "LAB,Lab,blank.example.test,fortinet,fortimanager,,S1\n"
        "LAB,Lab,na.example.test,fortinet,fortimanager,N/A,S2\n"
        "LAB,Lab,invalid.example.test,fortinet,fortimanager,wrong-version,S3\n"
        "LAB,Lab,unknown-product.example.test,fortinet,wrong-product,,S4\n"
    )
    plan = preview_directory_csv(app, principal, source, {}, {}, pilot_import=True)
    assert [row["issue"] for row in plan["rows"]] == [
        None, None, "UNSUPPORTED_VERSION_FORMAT", "UNSUPPORTED_SOFTWARE_FAMILY",
    ]
    assert [row["version"] for row in plan["rows"][:2]] == ["UNKNOWN", "UNKNOWN"]
    result = commit_directory_csv(app, principal, source, {}, {}, plan["sha256"],
                                  set(), set(), pilot_import=True)
    assert result == {"imported_count": 2, "customers_created": 0, "sites_created": 0}
    omitted = (
        "customer_code,site_name,hostname,vendor,product,external_id\n"
        "LAB,Lab,omitted.example.test,fortinet,fortimanager,S5\n"
    )
    proposal = preview_directory_csv(app, principal, omitted, {}, {}, pilot_import=True)
    assert proposal["rows"][0]["issue"] is None
    assert proposal["rows"][0]["version"] == "UNKNOWN"
    native = "ID,Kund ID,Kundsite,FQDN,OS\nS6,LAB,Lab,native.example.test,FortiManager\n"
    corrections = {2: {"vendor": "fortinet", "product": "fortimanager"}}
    proposal = preview_directory_csv(app, principal, native, {}, corrections, pilot_import=True)
    assert proposal["rows"][0]["issue"] is None
    assert proposal["rows"][0]["version"] == "UNKNOWN"
    assets = list_assets(app, principal, tenant)
    assert {asset["version"] for asset in assets} == {"UNKNOWN"}
    assert len(assets) == 2
    for asset in assets:
        evaluate_asset(app, principal, tenant, asset["id"], "fortinet", "FG-IR-26-247")
    assert {finding["match_state"] for finding in list_findings(app, principal, tenant)} == {"UNKNOWN"}


def test_pilot_directory_import_only_exposes_existing_scope_and_new_customer(tenant_context):
    from sqlalchemy.engine import make_url

    from beacon.directory_admin import can_create_customer
    from beacon.directory_csv import commit_directory_csv, preview_directory_csv
    from beacon.msp_overview import msp_overview

    owner, app, own, other, principal, (other_principal, _) = tenant_context
    app_role = make_url(os.environ["BEACON_APP_DATABASE_URL"]).username
    assert app_role
    source = (
        "customer_code,customer_cmdb_id,customer_name,site_name,hostname,vendor,product,version,model,external_id\n"
        "PILOTNEW,,Pilot synthetic,Lab,pilot-new.example.test,fortinet,fortios,7.4.13,FortiGate 40F,S100\n"
    )
    with owner.begin() as conn:
        role = conn.dialect.identifier_preparer.quote(app_role)
        conn.exec_driver_sql(
            f"GRANT INSERT (id, name, customer_code, cmdb_id, pilot_imported_by) ON tenants TO {role}"
        )
    try:
        assert not can_create_customer(app, principal)
        with pytest.raises(PermissionError):
            preview_directory_csv(app, principal, source, {}, {})
        plan = preview_directory_csv(app, principal, source, {}, {}, pilot_import=True)
        assert {item["id"] for item in plan["customer_options"]} == {str(own)}
        ref = plan["review_customers"][0]["key"]
        with pytest.raises(PermissionError):
            preview_directory_csv(app, principal, source, {ref: other}, {}, pilot_import=True)
        result = commit_directory_csv(
            app, principal, source, {}, {}, plan["sha256"],
            {item["key"] for item in plan["customer_proposals"]},
            {item["key"] for item in plan["site_proposals"]}, pilot_import=True,
        )
        assert result == {"imported_count": 1, "customers_created": 1, "sites_created": 1}
        new = next(
            row for row in msp_overview(app, principal, 50, 0, "", include_directory=True)["items"]
            if row["customer_code"] == "PILOTNEW"
        )
        assert new["site"] == "Lab"
        assert not new["can_manage"]
        assert not can_create_customer(app, principal)
        with app.begin() as conn:
            from beacon.inventory import authorize

            assert authorize(conn, principal, new["workspace_id"], write=True).role == "analyst"
            with pytest.raises(PermissionError):
                authorize(conn, other_principal, new["workspace_id"], write=True)
        replay = preview_directory_csv(app, principal, source, {}, {}, pilot_import=True)
        assert replay["rows"][0]["issue"] == "DEVICE_ALREADY_EXISTS"
    finally:
        with owner.begin() as conn:
            conn.exec_driver_sql(
                f"REVOKE INSERT (id, name, customer_code, cmdb_id, pilot_imported_by) ON tenants FROM {role}"
            )


def test_customer_directory_lifecycle_has_no_cascade(tenant_context):
    from sqlalchemy.engine import make_url

    from beacon.directory_admin import DirectoryConflict, change_customer_lifecycle, rename_customer
    from beacon.inventory import change_site
    from beacon.msp_overview import msp_overview

    owner, app, own, other, principal, (other_principal, _) = tenant_context
    with owner.begin() as conn:
        login = make_url(os.environ["BEACON_APP_DATABASE_URL"]).username
        assert login
        role = conn.dialect.identifier_preparer.quote(login)
        conn.exec_driver_sql(
            "GRANT UPDATE (customer_code, cmdb_id, responsible_team, retired_at, deleted_at)"
            f" ON tenants TO {role}"
        )

    before = msp_overview(app, principal, 50, 0, "", include_directory=True)["items"]
    name = next(row["workspace"] for row in before if row["workspace_id"] == own)
    rename_customer(app, principal, own, name, name, responsible_team="Team East", change_team=True)
    site_id = create_site(app, principal, own, "Part of customer")
    with pytest.raises(PermissionError):
        change_customer_lifecycle(app, other_principal, own, "retire", name, None)
    with pytest.raises(DirectoryConflict, match="OBJECT_ACTIVE"):
        change_customer_lifecycle(app, principal, own, "delete", name, None)
    with pytest.raises(DirectoryConflict, match="ACTIVE_DEPENDENCIES"):
        change_customer_lifecycle(app, principal, own, "retire", name, None)
    change_site(app, principal, own, site_id, "retire", "Part of customer", False)
    change_customer_lifecycle(app, principal, own, "retire", name, None)
    with owner.begin() as conn:
        timestamp = conn.scalar(select(Tenant.retired_at).where(Tenant.id == own))
    with pytest.raises(DirectoryConflict, match="HISTORY_OR_DEPENDENCIES"):
        change_customer_lifecycle(app, principal, own, "delete", name, timestamp)
    with pytest.raises(IntegrityError):
        create_site(app, principal, own, "Blocked on retired customer")
    change_customer_lifecycle(app, principal, own, "restore", name, timestamp)
    assert create_site(app, principal, own, "Allowed after restore")
    with owner.begin() as conn:
        conn.execute(delete(Site).where(Site.tenant_id == own))
    change_customer_lifecycle(app, principal, own, "retire", name, None)
    with owner.begin() as conn:
        timestamp = conn.scalar(select(Tenant.retired_at).where(Tenant.id == own))
    change_customer_lifecycle(app, principal, own, "delete", name, timestamp)
    with owner.begin() as conn:
        persisted = conn.execute(select(Tenant.name, Tenant.responsible_team, Tenant.deleted_at)
                                 .where(Tenant.id == own)).one()
    assert persisted.name == "Deleted customer" and persisted.responsible_team is None
    assert persisted.deleted_at is not None
    assert not msp_overview(app, principal, 50, 0, "", include_directory=True)["items"]
    with pytest.raises(PermissionError):
        create_site(app, principal, own, "Blocked on deleted customer")
    assert other != own


def test_pilot_workspace_directory_respects_grants(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (_principal_b, viewer_a) = tenant_context
    from beacon.msp_overview import msp_workspaces

    with owner.begin() as conn:
        conn.execute(update(Tenant).where(Tenant.id == tenant_a).values(cmdb_id="synthetic-cmdb-a"))
        conn.execute(update(Tenant).where(Tenant.id == tenant_b).values(cmdb_id="synthetic-cmdb-b"))
    assert msp_workspaces(app, principal_a, 100, 0)["items"] == [{
        "id": tenant_a, "name": "Synthetic Customer A", "customer_code": None,
        "cmdb_id": "synthetic-cmdb-a", "can_manage": True, "can_record": True,
    }]
    viewer_row, = msp_workspaces(app, viewer_a, 100, 0)["items"]
    assert viewer_row["cmdb_id"] == "synthetic-cmdb-a"
    assert viewer_row["can_manage"] is False
    assert viewer_row["can_record"] is False
    with owner.begin() as conn:
        conn.execute(insert(PrincipalGrant).values(
            tenant_id=tenant_b, principal_id=principal_a.id, role="analyst",
        ))
    first = msp_workspaces(app, principal_a, 1, 0)
    second = msp_workspaces(app, principal_a, 1, 1)
    assert first["has_more"]
    assert not second["has_more"]
    assert second["items"] == [{
        "id": tenant_b, "name": "Synthetic Customer B", "customer_code": None,
        "cmdb_id": "synthetic-cmdb-b", "can_manage": False, "can_record": True,
    }]


def test_asset_group_actions_are_atomic_and_customer_scoped(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, (principal_b, viewer_a) = tenant_context
    from beacon.inventory import AssetBatchTarget, change_asset_batch

    site_a = create_site(app, principal_a, tenant_a, "Synthetic origin")
    target_site = create_site(app, principal_a, tenant_a, "Synthetic destination")
    site_b = create_site(app, principal_b, tenant_b, "Different customer")
    assets = sorted(create_asset(app, principal_a, tenant_a, AssetInput(
        site_a, f"group-{i}.example", "fortinet", "fortimanager", "7.4.9",
    )) for i in range(2))
    snapshots = [get_asset_detail(app, principal_a, tenant_a, asset_id) for asset_id in assets]
    targets = [
        AssetBatchTarget(asset_id, snap["hostname"], site_a, "7.4.9", None)
        for asset_id, snap in zip(assets, snapshots, strict=True)
    ]
    stale = AssetBatchTarget(assets[1], targets[1].hostname, site_a, "7.4.99", None)
    with pytest.raises(AssetConflict):
        change_asset_batch(app, principal_a, tenant_a, [targets[0], stale], "move", destination=target_site)
    assert get_asset_detail(app, principal_a, tenant_a, assets[0])["site_id"] == site_a
    with pytest.raises(IntegrityError):
        change_asset_batch(app, principal_a, tenant_a, targets, "move", destination=site_b)
    with pytest.raises(PermissionError):
        change_asset_batch(app, viewer_a, tenant_a, targets, "retire")
    with pytest.raises(PermissionError):
        change_asset_batch(app, principal_b, tenant_a, targets, "retire")
    change_asset_batch(app, principal_a, tenant_a, targets, "edit", version="7.4.8", model="Synthetic model")
    edited = list_assets(app, principal_a, tenant_a)
    assert {(a["version"], a["model"]) for a in edited} == {("7.4.8", "Synthetic model")}
    pending = [AssetBatchTarget(a["id"], a["hostname"], site_a, a["version"], a["model"]) for a in edited]
    change_asset_batch(app, principal_a, tenant_a, pending, "move", destination=target_site)
    assert {a["site_id"] for a in list_assets(app, principal_a, tenant_a)} == {target_site}
    pending = [AssetBatchTarget(a.asset_id, a.hostname, target_site, a.version, a.model) for a in pending]
    change_asset_batch(app, principal_a, tenant_a, pending, "retire")
    assert list_assets(app, principal_a, tenant_a) == []
    with owner.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(Asset).where(
            Asset.tenant_id == tenant_a, Asset.retired_at.is_not(None),
        )) == 2


def test_change_customer_teams_rolls_back_if_one_customer_is_not_authorized(tenant_context):
    owner, app, tenant_a, tenant_b, principal_a, _ = tenant_context
    from beacon.directory_admin import DirectoryConflict, change_customer_teams

    selected = [(tenant_a, None), (tenant_b, None)]
    with pytest.raises(PermissionError):
        change_customer_teams(app, principal_a, selected, "Authorized team")
    with owner.begin() as conn:
        assert conn.scalar(select(Tenant.responsible_team).where(Tenant.id == tenant_a)) is None
        conn.execute(insert(PrincipalGrant).values(
            tenant_id=tenant_b, principal_id=principal_a.id, role="admin",
        ))
    with pytest.raises(DirectoryConflict):
        change_customer_teams(app, principal_a, [(tenant_a, None), (tenant_b, "Outdated")], "Authorized team")
    change_customer_teams(app, principal_a, selected, "Authorized team")
    with owner.connect() as conn:
        teams = conn.scalars(select(Tenant.responsible_team).order_by(Tenant.id)).all()
        assert teams == ["Authorized team"] * 2


def test_global_technician_can_assign_multiple_customer_teams_without_local_grants(tenant_context):
    from beacon.directory_admin import change_customer_teams
    from beacon.msp_overview import msp_overview

    owner, app, tenant_a, tenant_b, _, (_, viewer) = tenant_context
    technician = TrustedPrincipal(uuid4())
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=technician.id, role="analyst"))
    selected = [(tenant_a, None), (tenant_b, None)]
    with pytest.raises(PermissionError):
        change_customer_teams(app, viewer, selected, "Denied team")
    change_customer_teams(app, technician, selected, "Shared team")
    directory = msp_overview(app, technician, 25, 0, "", include_directory=True)["items"]
    affected = [row for row in directory if row["workspace_id"] in {tenant_a, tenant_b}]
    assert len(affected) == 2
    assert all(row["responsible_team"] == "Shared team" for row in affected)
    assert all(row["can_assign_customer_team"] and not row["can_manage"] for row in affected)


def test_repair_fortinet_scope_restores_legacy_findings_filter(tenant_context):
    from tools.repair_fortinet_scope import repair_fortinet_scope

    owner, app, tenant_id, _, principal, _ = tenant_context
    key = "FG-IR-26-247"
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    site = create_site(app, principal, tenant_id, "Synthetic scope repair")
    unrelated = create_asset(app, principal, tenant_id, AssetInput(
        site, "scope-unrelated.example", "fortinet", "fortios", "7.4.9",
    ))
    related = create_asset(app, principal, tenant_id, AssetInput(
        site, "scope-relevant.example", "fortinet", "fortimanager", "7.4.9",
    ))
    for asset in (unrelated, related):
        evaluate_asset(app, principal, tenant_id, asset, "fortinet", key)
    with owner.begin() as connection:
        connection.execute(text("DELETE FROM advisory_product_scopes WHERE vendor_advisory_id=:key"),
                           {"key": key})
        # Emulate an older, less explicit matcher without modifying the current parser.
        connection.execute(text("UPDATE findings SET reason='legacy UNKNOWN' WHERE asset_id=:id"),
                           {"id": unrelated})
    assert {r["asset_id"] for r in list_findings(app, principal, tenant_id)} == {unrelated, related}
    assert repair_fortinet_scope(owner, [key])[0]["status"] == "WOULD_REPAIR"
    assert repair_fortinet_scope(owner, [key], apply=True)[0]["status"] == "REPAIRED"
    assert {r["asset_id"] for r in list_findings(app, principal, tenant_id)} == {related}
    assert repair_fortinet_scope(owner, [key], apply=True)[0]["status"] == "ALREADY_INDEXED"
    with owner.begin() as connection:
        assert connection.scalar(text("SELECT count(*) FROM findings WHERE asset_id=:id"),
                                 {"id": unrelated}) == 1


def test_reviewed_exposure_rechecks_same_input_and_preserves_history(tenant_context, monkeypatch):
    from beacon import matching

    owner, app, tenant_id, _, principal, _ = tenant_context
    key = "FG-IR-26-247"
    document = json.loads(CSAF_RAW)
    entry = document["vulnerabilities"][0]
    document["vulnerabilities"] = [entry]
    entry["product_status"] = {"known_affected": ["FortiOS 7.4 all versions"]}
    entry["notes"] = [{"category": "general", "text": "Synthetic configuration condition."}]
    imported = import_csaf(owner, json.dumps(document).encode(), CSAF_URL)
    site = create_site(app, principal, tenant_id, "Synthetic reviewed exposure")
    asset = create_asset(app, principal, tenant_id, AssetInput(
        site, "scope-exposure.example", "fortinet", "fortios", "7.4.9",
    ))
    assert evaluate_asset(app, principal, tenant_id, asset, "fortinet", key)["match_state"] == "UNKNOWN"
    old = list_findings(app, principal, tenant_id)[0]
    monkeypatch.setattr(matching, "REVIEWED_EXPOSURE_CHECKS", {
        (key, imported["content_sha256"], "fortios"): "CHECK_SSL_VPN_WEB_MODE",
    })
    assert list_findings(app, principal, tenant_id)[0]["evaluation_stale"] is True
    assert evaluate_asset(app, principal, tenant_id, asset, "fortinet", key)["match_state"] == "AFFECTED"
    current = list_findings(app, principal, tenant_id)[0]
    assert current["evaluation_stale"] is False
    assert current["verification_action"] == "CHECK_SSL_VPN_WEB_MODE"
    assert current["exposure_state"] == "UNKNOWN"
    assert current["latest_asset_fingerprint"] != old["latest_asset_fingerprint"]
    with owner.begin() as conn:
        assert conn.scalar(text("SELECT count(*) FROM evaluation_history WHERE asset_id=:id"),
                           {"id": asset}) == 2


def test_site_ids_are_optional_normalized_and_unique_per_customer(tenant_context):
    from beacon.inventory import TrustedPrincipal

    owner, app, tenant, foreign, principal, (other, viewer) = tenant_context
    legacy = create_site(app, principal, tenant, "Legacy office")
    second = create_site(app, principal, tenant, "Another legacy office")
    created_foreign = create_site(app, other, foreign, "Other customer's office", "abc1234")
    url = os.environ["BEACON_APP_DATABASE_URL"]
    endpoint = "/api/sites"
    with TestClient(create_app(ApiSettings("development", True, url, tenant, principal.id))) as client:
        for i, bad in enumerate(("X" * 65, "A B", "å2", "ß", "A-1", "A_B", "A\n")):
            assert client.post(endpoint, json={"name": f"Invalid {i}", "site_code": bad}).status_code == 422
        new = client.post(endpoint, json={"name": "New office", "site_code": "aBc1234"})
        assert new.status_code == 201
        created = new.json()["id"]
        duplicate = client.post(endpoint, json={"name": "Duplicate ID", "site_code": "abc1234"})
        assert duplicate.status_code == 409
        assert duplicate.json()["detail"]["code"] == "SITE_ID_EXISTS"
        patch = {"action": "edit", "expected_name": "Legacy office", "expected_retired": False,
                 "name": "Legacy office", "expected_site_code": None, "site_code": "a9"}
        assert client.patch(f"{endpoint}/{legacy}", json=patch).status_code == 204
        assert client.patch(f"{endpoint}/{legacy}", json=patch).json()["detail"]["code"] == "SITE_CHANGED"
        stale = {**patch, "expected_site_code": "A9", "site_code": "abc1234"}
        assert client.patch(f"{endpoint}/{legacy}", json=stale).json()["detail"]["code"] == "SITE_ID_EXISTS"
        assert client.patch(f"{endpoint}/{legacy}", json={**patch, "expected_site_code": "A9",
                            "site_code": None}).status_code == 204
        legacy_rename = {"action": "edit", "expected_name": "New office", "expected_retired": False,
                         "name": "Renamed office"}
        assert client.patch(f"{endpoint}/{created}", json=legacy_rename).status_code == 204
        assert client.get(endpoint, params={"search": "abc1234"}).json()["items"] == [
            {"id": created, "name": "Renamed office", "site_code": "ABC1234"},
        ]
        rows = client.get("/api/msp/overview", params={"directory": True}).json()["items"]
        assert {row["site_id"]: row["site_code"] for row in rows} == {
            str(legacy): None, str(second): None, created: "ABC1234",
        }
        assert client.get("/api/msp/overview", params={"directory": True, "search": "ABC1234"}
                          ).json()["items"][0]["site_id"] == created
        assert client.patch(f"{endpoint}/{created_foreign}", json=patch).status_code == 404
        assert len(client.get("/api/audit", params={"action": "SITE_ID_CHANGED"}).json()["items"]) == 2
    with TestClient(create_app(ApiSettings("development", True, url, tenant, viewer.id))) as client:
        assert client.post(endpoint, json={"name": "Denied", "site_code": "1"}).status_code == 403
    with pytest.raises(DBAPIError, match="ck_site_code_format"), owner.begin() as conn:
        conn.execute(update(Site).where(Site.id == legacy).values(site_code="lower"))
    assert [row["site_code"] for row in list_sites(app, TrustedPrincipal(other.id), foreign)] == ["ABC1234"]


def test_fortinet_catalog_restores_ratings_using_revision_bound_psirt_evidence(tenant_context):
    from beacon.importer import import_cvrf
    from tools.backfill_fortinet_ratings import backfill_rating_evidence

    owner, _, tenant_a, _, principal_a, _ = tenant_context
    advisory_id = "FG-IR-21-165"
    source = "https://fortiguard.fortinet.com/psirt/" + advisory_id
    raw = (Path(__file__).resolve().parents[1]
           / "fixtures/fortinet-cvrf/synthetic-fg-ir-21-165.xml").read_bytes()
    raw = raw.replace(
        b"</Vulnerability>",
        b"<CVSSScoreSets><ScoreSetV3><BaseScoreV3>7.5</BaseScoreV3>"
        b"<TemporalScoreV3>6.7</TemporalScoreV3></ScoreSetV3></CVSSScoreSets></Vulnerability>",
    )
    cvrf_url = source.replace("/psirt/", "/psirt/cvrf/")
    revision = import_cvrf(owner, raw, cvrf_url)
    html = (
        b'<div lang="en" class="detail-item"><h2>Summary</h2>'
        b"<p>Synthetic source description with enough text to import safely.</p></div>"
        b'<table lang="en" class="table table-responsive table-borderless meta">'
        b"<tr><td>IR Number</td><td>FG-IR-21-165</td></tr>"
        b"<tr><td>Severity</td><td>Medium</td></tr>"
        b"<tr><td>CVSSv3 Score</td><td>7.5</td></tr></table>"
        b'<a href="/psirt/cvrf/FG-IR-21-165">CVRF</a>'
    )
    config = ApiSettings(
        "development", True, os.environ["BEACON_APP_DATABASE_URL"], tenant_a, principal_a.id,
    )
    with TestClient(create_app(config)) as client:
        def entry():
            return next(row for row in client.get("/api/advisories").json()["items"]
                        if row["advisory_id"] == advisory_id)

        before = entry()
        assert before["advisory_severity"] is None
        assert before["advisory_cvss_base_score"] == 7.5
        revision_hash = str(revision["content_sha256"])
        def fetch(url, kind):
            return {(source, "detail"): html, (cvrf_url, "cvrf"): raw}[url, kind]

        def changed_source(url, kind):
            return fetch(url, kind) + (b" " if kind == "cvrf" else b"")

        mismatch = backfill_rating_evidence(owner, advisory_id, fetch=changed_source, apply=True)
        assert mismatch == "REVISION_MISMATCH"
        assert backfill_rating_evidence(owner, advisory_id, fetch=fetch) == "WOULD_ATTACH"
        assert entry()["advisory_severity"] is None
        assert backfill_rating_evidence(owner, advisory_id, fetch=fetch, apply=True) == "ATTACHED"
        assert backfill_rating_evidence(owner, advisory_id, fetch=fetch, apply=True) == "ALREADY_PRESENT"
        after = entry()
        assert (after["advisory_severity"], after["advisory_cvss_base_score"]) == ("MEDIUM", 7.5)
        assert after["advisory_rating_sources"]["severity"]["source_url"] == source
        assert after["advisory_rating_sources"]["cvss_base_score"]["sha256"] == revision_hash
        filtered = client.get("/api/findings/overview?include_unassessed=true&severity=MEDIUM").json()
        assert any(row["advisory_id"] == advisory_id for row in filtered["items"])


def test_technician_can_edit_and_decommission_inventory_without_delete(tenant_context):
    from sqlalchemy.engine import make_url

    from beacon.directory_admin import DirectoryConflict, change_customer_lifecycle, rename_customer
    from beacon.inventory import (
        AssetConflict,
        change_asset_retirement,
        change_site,
        edit_asset_identity,
        remove_retired_inventory,
    )
    from beacon.msp_overview import msp_overview

    owner, app, own, other, admin, (_, viewer) = tenant_context
    tech = TrustedPrincipal(uuid4())
    name = "Synthetic Customer A"
    new_name = "Synthetic renamed customer"
    site = create_site(app, admin, own, "Before site")
    asset = create_asset(app, admin, own, AssetInput(
        site, "before.example.test", "fortinet", "fortios", "7.4.13",
    ))
    with owner.begin() as conn:
        login = make_url(os.environ["BEACON_APP_DATABASE_URL"]).username
        assert login
        role = conn.dialect.identifier_preparer.quote(login)
        conn.exec_driver_sql(f"GRANT UPDATE (customer_code, cmdb_id, retired_at) ON tenants TO {role}")
        conn.execute(insert(PrincipalGrant).values(tenant_id=own, principal_id=tech.id, role="analyst"))
    view = msp_overview(app, tech, 50, 0, "", include_directory=True)["items"]
    assert view and all(row["can_create"] and not row["can_manage"] for row in view)
    with pytest.raises(PermissionError):
        rename_customer(app, viewer, own, name, new_name)
    with pytest.raises(PermissionError):
        rename_customer(app, tech, other, "Synthetic Customer B", new_name)
    rename_customer(app, tech, own, name, new_name, customer_code="TECH", change_identity=True)
    change_site(app, tech, own, site, "edit", "Before site", False, "After site",
                site_code_change=(None, "TECH1"))
    edit_asset_identity(app, tech, own, asset, "before.example.test", site, "after.example.test", site)
    with pytest.raises(AssetConflict, match="ACTIVE_DEPENDENCIES"):
        change_site(app, tech, own, site, "retire", "After site", False)
    with pytest.raises(DirectoryConflict, match="ACTIVE_DEPENDENCIES"):
        change_customer_lifecycle(app, tech, own, "retire", new_name, None)
    change_asset_retirement(app, tech, own, asset, "retire")
    change_site(app, tech, own, site, "retire", "After site", False)
    change_customer_lifecycle(app, tech, own, "retire", new_name, None)
    with owner.begin() as conn:
        row = conn.execute(select(Tenant.name, Tenant.customer_code, Tenant.retired_at)
                           .where(Tenant.id == own)).one()
        s = conn.execute(select(Site.name, Site.site_code, Site.retired_at).where(Site.id == site)).one()
        a = conn.execute(select(Asset.hostname, Asset.retired_at).where(Asset.id == asset)).one()
    assert row[:2] == (new_name, "TECH") and row.retired_at
    assert s[:2] == ("After site", "TECH1") and s.retired_at
    assert a.hostname == "after.example.test" and a.retired_at
    with pytest.raises(PermissionError):
        change_customer_lifecycle(app, tech, own, "delete", new_name, row.retired_at)
    with pytest.raises(DirectoryConflict, match="DIRECTORY_CHANGED"):
        change_customer_lifecycle(app, admin, own, "delete", "Wrong name", row.retired_at)
    for kind, ident, retired, correct in (
        ("site", site, s.retired_at, "After site"),
        ("asset", asset, a.retired_at, a.hostname),
    ):
        with pytest.raises(PermissionError):
            remove_retired_inventory(app, tech, own, kind, ident, retired, correct)
        with pytest.raises(AssetConflict, match="OBJECT_CHANGED"):
            remove_retired_inventory(app, admin, own, kind, ident, retired, "Wrong name")
    change_customer_lifecycle(app, tech, own, "restore", new_name, row.retired_at)
    change_site(app, tech, own, site, "restore", "After site", True)
    change_asset_retirement(app, tech, own, asset, "restore")
    with owner.begin() as conn:
        assert conn.scalar(select(Tenant.retired_at).where(Tenant.id == own)) is None
        assert conn.scalar(select(Site.retired_at).where(Site.id == site)) is None
        assert conn.scalar(select(Asset.retired_at).where(Asset.id == asset)) is None


def test_managed_local_account_lifecycle_and_global_preset_roles(tenant_context):
    from beacon.db import ManagedLocalAccount
    from beacon.sessions import CSRF_COOKIE_NAME

    owner, _, tenant_a, tenant_b, operator, _ = tenant_context
    origin = "https://beacon.example"
    bootstrap_password = "1234567890123456"  # Legacy login must not be retroactively blocked.
    own_password = "synthetic-novel-account-secret-42"
    auth = LocalAuthSettings(origin, "synthetic-session-key-32-characters", "bootstrap-test",
                             hash_password(bootstrap_password), operator.id, tenant_a)
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], auth, True)
    with owner.begin() as connection:
        # Reset the installation-wide directory independently of the tenant fixture.
        connection.execute(text("TRUNCATE managed_local_accounts CASCADE"))
        connection.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
    app = create_production_app(settings)
    origin_header = {"Origin": origin}

    def login(client, username, password, new_password=None):
        data = {"username": username, "password": password}
        if new_password is not None:
            data["new_password"] = new_password
        return client.post("/auth/local/login", json=data, headers=origin_header)

    def csrf(client):
        return {**origin_header, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}

    with TestClient(app, base_url=origin) as admin, TestClient(app, base_url=origin) as managed:
        assert login(admin, auth.username, bootstrap_password).status_code == 204
        assert admin.get("/auth/session").json()["can_manage_accounts"]
        accounts = "/api/system/accounts"
        assert admin.post(accounts, json={"username": "synthetic-managed"}).status_code == 403
        too_long = admin.post(accounts, json={"username": "x" * 21}, headers=csrf(admin))
        assert too_long.status_code == 422
        assert too_long.json()["detail"]["code"] == "ACCOUNT_USERNAME_INVALID"
        created = admin.post(accounts, json={"username": "synthetic-managed"}, headers=csrf(admin))
        assert created.status_code == 201
        token = created.json()["temporary_password"]
        listing = admin.get(accounts)
        assert token not in listing.text
        target = next(row["id"] for row in listing.json()["items"] if row["username"] == "synthetic-managed")
        row_path = f"{accounts}/{target}"
        pending = login(managed, "synthetic-managed", token)
        assert pending.json() == {"login_state": "PASSWORD_SETUP_REQUIRED"}
        assert not managed.get("/auth/session").json()["authenticated"]
        blocked = login(managed, "synthetic-managed", token, "synthetic-managed2026")
        assert blocked.status_code == 422 and blocked.json() == {"error": {"code": "PASSWORD_BLOCKED"}}
        assert not managed.get("/auth/session").json()["authenticated"]
        assert login(managed, "synthetic-managed", token, own_password).status_code == 204
        assert login(managed, "synthetic-managed", token).status_code == 401
        assert managed.get(accounts).status_code == 403
        profile = row_path + "/profile"
        body = {"username": "Synthetic-Renamed", "comment": "Synthetic full name",
                "expected_username": "synthetic-managed", "expected_comment": None}
        assert managed.put(profile, json=body, headers=csrf(managed)).status_code == 403
        assert admin.put(profile, json=body).status_code == 403
        assert admin.put(
            f"{accounts}/{operator.id}/profile", json=body, headers=csrf(admin)
        ).status_code == 409
        assert admin.put(
            profile, json={**body, "password": "forbidden"}, headers=csrf(admin)
        ).status_code == 422
        reserved = admin.put(profile, json={**body, "username": auth.username}, headers=csrf(admin))
        assert reserved.status_code == 409
        assert reserved.json()["detail"]["code"] == "ACCOUNT_USERNAME_TAKEN"
        invalid_name = admin.put(profile, json={**body, "username": "invalid@name"}, headers=csrf(admin))
        assert invalid_name.status_code == 422
        assert invalid_name.json()["detail"]["code"] == "ACCOUNT_USERNAME_INVALID"
        unicode_name = admin.put(profile, json={**body, "username": "name-K"}, headers=csrf(admin))
        assert unicode_name.status_code == 422
        assert unicode_name.json()["detail"]["code"] == "ACCOUNT_USERNAME_INVALID"
        invalid_note = admin.put(profile, json={**body, "comment": "bad\x07comment"}, headers=csrf(admin))
        assert invalid_note.status_code == 422
        assert invalid_note.json()["detail"]["code"] == "ACCOUNT_COMMENT_INVALID"
        long_name = admin.put(profile, json={**body, "username": "x" * 21}, headers=csrf(admin))
        assert long_name.status_code == 422
        assert long_name.json()["detail"]["code"] == "ACCOUNT_USERNAME_INVALID"
        long_note = admin.put(profile, json={**body, "comment": "x" * 81}, headers=csrf(admin))
        assert long_note.status_code == 422
        assert long_note.json()["detail"]["code"] == "ACCOUNT_COMMENT_INVALID"
        assert admin.put(profile, json={**body, "username": "x" * 20, "comment": "x" * 80},
                         headers=csrf(admin)).status_code == 204
        with owner.connect() as conn:
            assert conn.scalar(text("SELECT failures FROM local_login_attempts WHERE username=:name"),
                               {"name": "x" * 20}) == 1
        assert admin.put(profile, json={"username": "synthetic-managed", "comment": None,
                         "expected_username": "x" * 20, "expected_comment": "x" * 80},
                         headers=csrf(admin)).status_code == 204
        # Older local accounts must remain usable and permit either field to be
        # corrected independently without discarding the other existing value.
        legacy_name, legacy_note = "legacy-account-" + "x" * 15, "Legacy note " + "x" * 95
        with owner.begin() as conn:
            conn.execute(update(ManagedLocalAccount).where(
                ManagedLocalAccount.principal_id == UUID(target),
            ).values(username=legacy_name, comment=legacy_note))
        assert login(managed, legacy_name, own_password).status_code == 204
        legacy = {"username": legacy_name, "comment": legacy_note,
                  "expected_username": legacy_name, "expected_comment": legacy_note}
        assert admin.put(
            profile, json={**legacy, "username": "short-legacy"}, headers=csrf(admin)
        ).status_code == 204
        current = next(row for row in admin.get(accounts).json()["items"] if row["id"] == target)
        assert current["comment"] == legacy_note
        with owner.begin() as conn:
            conn.execute(update(ManagedLocalAccount).where(
                ManagedLocalAccount.principal_id == UUID(target),
            ).values(username=legacy_name))
        assert admin.put(
            profile, json={**legacy, "comment": "Short note"}, headers=csrf(admin)
        ).status_code == 204
        assert login(managed, legacy_name, own_password).status_code == 204
        assert admin.put(profile, json={"username": "synthetic-managed", "comment": None,
                         "expected_username": legacy_name, "expected_comment": "Short note"},
                         headers=csrf(admin)).status_code == 204
        assert admin.put(profile, json=body, headers=csrf(admin)).status_code == 204
        assert admin.put(profile, json=body, headers=csrf(admin)).status_code == 409
        renamed = next(row for row in admin.get(accounts).json()["items"] if row["id"] == target)
        assert renamed["username"] == "synthetic-renamed"
        assert renamed["comment"] == "Synthetic full name"
        assert renamed["roles"] == ["viewer"]
        assert login(managed, "synthetic-renamed", own_password).status_code == 204
        assert admin.put(profile, headers=csrf(admin), json={
            "username": "synthetic-managed", "comment": None,
            "expected_username": "synthetic-renamed", "expected_comment": "Synthetic full name",
        }).status_code == 204
        assert login(managed, "synthetic-managed", own_password).status_code == 204
        workspaces = managed.get("/api/msp/workspaces").json()["items"]
        assert {row["id"] for row in workspaces} == {str(tenant_a), str(tenant_b)}
        assert not any(row["can_record"] for row in workspaces)
        assert managed.post("/api/sites", params={"workspace_id": tenant_b},
                            json={"name": "Denied Viewer"}, headers=csrf(managed)).status_code == 403
        models = "/api/device-models"
        workspace = {"workspace_id": tenant_b}
        model = {"vendor": "fortinet", "family": "fortios", "name": "Synthetic managed role model"}
        assert not managed.get(models, params={**workspace, "vendor": "fortinet", "family": "fortios"}
                               ).json()["can_edit"]
        assert managed.post(models, params=workspace, json=model, headers=csrf(managed)).status_code == 403
        roles = row_path + "/roles"
        assert managed.put(roles, json={"roles": ["operator"]}, headers=csrf(managed)).status_code == 403
        custom = admin.post("/api/system/roles", headers=csrf(admin), json={
            "name": "Synthetic device editor", "permissions": ["edit_devices"],
        })
        assert custom.status_code == 201
        custom_id = custom.json()["id"]
        assert admin.put(roles, json={"roles": ["viewer", custom_id]}, headers=csrf(admin)).status_code == 204
        _, db_app, *_ = tenant_context
        site = create_site(db_app, operator, tenant_b, "Synthetic Site for Permission Test")
        asset = create_asset(db_app, operator, tenant_b, AssetInput(
            site, "synthetic-editor-device", "fortinet", "fortios", "7.4.9",
        ))
        asset_url = f"/api/assets/{asset}"
        assert managed.patch(
            asset_url + "/version", params={"workspace_id": tenant_b},
            json={"expected_version": "7.4.9", "new_version": "7.4.10"}, headers=csrf(managed),
        ).status_code == 200
        assert managed.patch(
            asset_url + "/retirement", params={"workspace_id": tenant_b},
            json={"action": "retire"}, headers=csrf(managed),
        ).status_code == 403
        assert managed.post(models, params=workspace, json=model, headers=csrf(managed)).status_code == 403
        assigned = admin.put(roles, json={"roles": ["viewer", "technician"]}, headers=csrf(admin))
        assert assigned.status_code == 204
        assert managed.post("/api/sites", params={"workspace_id": tenant_b},
                            json={"name": "Global Technician Site"}, headers=csrf(managed)).status_code == 201
        assert managed.get(accounts).status_code == 403
        created_model = managed.post(models, params=workspace, json=model, headers=csrf(managed))
        assert created_model.status_code == 200
        model_path = f"{models}/{created_model.json()['id']}"
        assert managed.patch(model_path, params=workspace, headers=csrf(managed), json={
            **model, "expected": model["name"], "name": "Synthetic renamed by Technician",
        }).status_code == 200
        new_device = managed.post("/api/assets", params=workspace, headers=csrf(managed), json={
            "site_id": str(site), "hostname": "synthetic-technician.example", "vendor": "fortinet",
            "product": "fortios", "version": "7.4.11", "model": model["name"],
        })
        assert new_device.status_code == 201
        created_device = managed.get(f"/api/assets/{new_device.json()['id']}", params=workspace).json()
        assert created_device["model"] == "Synthetic renamed by Technician"
        assert created_device["version"] == "7.4.11"
        reset = admin.post(row_path + "/reset", headers=csrf(admin))
        assert reset.status_code == 200
        reset_token = reset.json()["temporary_password"]
        assert not managed.get("/auth/session").json()["authenticated"]
        assert login(managed, "synthetic-managed", reset_token, own_password).status_code == 204
        assert admin.post(row_path + "/block", headers=csrf(admin)).status_code == 204
        assert managed.post("/auth/local/activity", json={}, headers=csrf(managed)).status_code == 401
        assert not managed.get("/auth/session").json()["authenticated"]
        assert login(managed, "synthetic-managed", own_password).status_code == 401
        assert admin.post(f"{accounts}/{operator.id}/block", headers=csrf(admin)).status_code == 409
        audit = admin.get("/api/audit").json()["items"]
        assert any(event["action"] == "ACCOUNT_ROLE_CREATED"
                   and event["record_label"] == "Synthetic device editor" for event in audit)
        account_events = [event for event in audit if event.get("record_type") == "Account"]
        assert {event["action"] for event in account_events} == {
            "ACCOUNT_CREATED", "ACCOUNT_PASSWORD_CHANGED", "ACCOUNT_ROLES_CHANGED",
            "ACCOUNT_BLOCKED", "ACCOUNT_EDITED", "ACCOUNT_PASSWORD_RESET",
        }
        assert all(event["record_label"] == "synthetic-managed" for event in account_events)
        assert any(event["actor_label"] == "synthetic-managed" for event in account_events)


def test_concurrent_block_and_downgrade_preserve_one_usable_operator(tenant_context):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from alembic import command
    from alembic.config import Config

    from beacon.db import ManagedLocalAccount
    from beacon.sessions import CSRF_COOKIE_NAME

    owner, _, tenant, _, bootstrap, _ = tenant_context
    origin = "https://beacon.example"
    configured = LocalAuthSettings(
        origin, "synthetic-operator-concurrency-key", "bootstrap-concurrency",
        hash_password("synthetic-bootstrap-concurrency"), bootstrap.id, tenant,
    )
    settings = ProductionApiSettings(
        "production", os.environ["BEACON_APP_DATABASE_URL"], configured, True,
    )
    ids = [uuid4(), uuid4()]
    names = [f"synthetic-{identifier.hex}" for identifier in ids]
    password = "synthetic-concurrent-account-password"
    with owner.begin() as connection:
        connection.execute(insert(ManagedLocalAccount), [
            {"principal_id": identifier, "username": name, "password_hash": hash_password(password),
             "roles": ["operator"]}
            for identifier, name in zip(ids, names, strict=True)
        ])

    start = Barrier(2, timeout=10)
    # Both sessions must be authenticated before either account can be blocked.
    def simultaneous(index):
        with TestClient(create_production_app(settings), base_url=origin) as client:
            login = client.post("/auth/local/login", json={"username": names[index], "password": password},
                                headers={"Origin": origin})
            assert login.status_code == 204
            start.wait()
            headers = {"Origin": origin, "X-CSRF-Token": client.cookies[CSRF_COOKIE_NAME]}
            path = f"/api/system/accounts/{ids[index]}"
            if index == 0:
                return client.post(path + "/block", headers=headers).status_code
            return client.put(path + "/roles", headers=headers, json={"roles": ["viewer"]}).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(simultaneous, range(2))) == [204, 409]
    with owner.connect() as connection:
        count = connection.scalar(select(func.count()).select_from(ManagedLocalAccount).where(
            ManagedLocalAccount.principal_id.in_(ids), ManagedLocalAccount.blocked_at.is_(None),
            ManagedLocalAccount.roles.contains(["operator"]),
        ))
        assert count == 1
    # The current migration requires recovery from a verified backup
    # instead of destructive schema downgrade. Verify that guard and the operator.
    with pytest.raises(
        RuntimeError, match=r"Restore a verified pre-upgrade backup before downgrading\."
    ):
        command.downgrade(Config("alembic.ini"), "0042_long_site_code")
    with owner.connect() as connection:
        assert connection.scalar(text("SELECT version_num FROM alembic_version")) == EXPECTED_MIGRATION


def test_device_model_choices_include_authorized_inventory_without_publication(tenant_context):
    from beacon.device_models import list_models

    owner, app, tenant_a, tenant_b, operator_a, (operator_b, viewer_a) = tenant_context
    site_a = create_site(app, operator_a, tenant_a, "Synthetic Site A")
    site_b = create_site(app, operator_b, tenant_b, "Synthetic Site B")
    for tenant, principal, site, host, product, model in (
        (tenant_a, operator_a, site_a, "fw-a", "fortios", "FortiGate Synthetic 60F"),
        (tenant_a, operator_a, site_a, "fw-b", "fortios", "fORTIGATE   synthetic 60f"),
        (tenant_a, operator_a, site_a, "manager-a", "fortimanager", "Synthetic Manager 60F"),
        (tenant_b, operator_b, site_b, "fw-c", "fortios", "Synthetic private 60F"),
    ):
        create_asset(app, principal, tenant, AssetInput(
            site, host, "fortinet", product, "7.4.11", model=model,
        ))
    scope = ("fortinet", "FortiGate")
    own = list_models(app, viewer_a, tenant_a, scope, "60f")
    assert [item["name"] for item in own["items"]] == ["FortiGate Synthetic 60F"]
    assert isinstance(own["items"][0]["id"], UUID)
    assert own["can_edit"] is False
    global_operator = TrustedPrincipal(uuid4())
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=global_operator.id, role="admin"))
    global_items = list_models(app, global_operator, tenant_a, scope, "60F")
    requested = [item for item in global_items["items"] if "synthetic" in item["name"].lower()]
    assert [item["name"] for item in requested] == [
        "FortiGate Synthetic 60F", "Synthetic private 60F",
    ]
    assert requested[0]["id"] == own["items"][0]["id"]
    assert list_models(app, operator_b, tenant_b, scope, "FortiGate Synthetic")["items"] == []


def test_device_model_casing_is_canonical_on_create_rename_and_read(tenant_context):
    from beacon.db import DeviceModel, DeviceModelName
    from beacon.device_models import list_models, save_model

    owner, app, tenant_id, _, operator, _ = tenant_context
    scope = ("fortinet", "FortiGate")
    old_id = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(insert(DeviceModel).values(
            vendor=scope[0], family=scope[1], id=old_id, name="FoRTiGate 200e",
        ))
        conn.execute(insert(DeviceModelName).values(
            vendor=scope[0], family=scope[1], model_id=old_id, name="FoRTiGate 200e",
        ))
    assert list_models(app, operator, tenant_id, scope, "200e")["items"] == [
        {"id": old_id, "name": "FortiGate 200E"},
    ]
    assert save_model(app, operator, tenant_id, scope, "fortigate 200e") == {
        "id": old_id, "name": "FortiGate 200E",
    }
    assert save_model(app, operator, tenant_id, scope, "fORtIGATE 200e",
                      model_id=old_id, expected="FortiGate 200E")["name"] == "FortiGate 200E"
    assert save_model(app, operator, tenant_id, scope, "fortigate 201f",
                      model_id=old_id, expected="FortiGate 200E")["name"] == "FortiGate 201F"
    created = save_model(app, operator, tenant_id, scope, " FoRTiGate  80f-POE ")
    assert created["name"] == "FortiGate 80F-POE"
    assert save_model(app, operator, tenant_id, scope, "fortigate 80F-poe") == created
    custom = save_model(app, operator, tenant_id, scope, "Synthetic custom Label")
    assert custom["name"] == "Synthetic custom Label"
    assert list_models(app, operator, tenant_id, scope, "200e")["items"] == [
        {"id": old_id, "name": "FortiGate 201F"},
    ]


def test_inventory_model_is_catalogued_without_leaking_customer_labels(tenant_context):
    from beacon.device_models import list_models

    _, app, tenant_a, tenant_b, operator_a, (operator_b, viewer_a) = tenant_context
    site = create_site(app, operator_a, tenant_a, "Synthetic Site A")
    create_asset(app, operator_a, tenant_a, AssetInput(
        site, "cust-model-a", "fortinet", "fortios", "7.4.11",
        model="FortiGate Synthetic Private Model",
    ))
    scope = ("fortinet", "FortiGate")
    result = list_models(app, viewer_a, tenant_a, scope, "Synthetic Private Model")
    assert len(result["items"]) == 1
    assert isinstance(result["items"][0]["id"], UUID)
    assert list_models(app, operator_b, tenant_b, scope, "Synthetic Private Model")["items"] == []



def test_operator_model_replacement_is_atomic_and_keeps_firmware(tenant_context):
    from beacon.device_model_admin import (
        catalog_for_operator,
        catalogue_device_page,
        remove_catalog_model,
    )
    from beacon.device_models import list_models, recorded_model, save_model

    owner, app, tenant_a, tenant_b, operator_a, (operator_b, viewer_a) = tenant_context
    technician = TrustedPrincipal(uuid4())
    with owner.begin() as conn:
        conn.execute(insert(MspGrant), [
            {"principal_id": operator_a.id, "role": "admin"},
            {"principal_id": technician.id, "role": "analyst"},
        ])
    scope = ("fortinet", "FortiGate")
    label = "Synthetic incorrect model"
    asset_ids = []
    for tenant, principal, version in ((tenant_a, operator_a, "7.4.11"), (tenant_b, operator_b, "7.6.6")):
        site = create_site(app, principal, tenant, "Synthetic Site")
        asset_ids.append((tenant, create_asset(app, principal, tenant, AssetInput(
            site, "model-test", "fortinet", "fortios", version, model=label,
        )), version))
    items = catalog_for_operator(app, operator_a, tenant_a)
    for actor in (operator_a, technician, viewer_a):
        config = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                             tenant_a, actor.id)
        with TestClient(create_app(config)) as client:
            response = client.get("/api/model-catalogue?count_only=true")
            if actor == operator_a:
                assert response.json() == {"total": len(items)}
            else:
                assert response.status_code == 403
    old = next(row for row in items if row["name"] == label)
    assert old["devices"] == 2
    # The drilldown has exactly the same membership as the model count.
    with owner.begin() as conn:
        conn.execute(update(Asset).where(Asset.id == asset_ids[1][1]).values(retired_at=datetime.now(UTC)))
        conn.execute(update(Tenant).where(Tenant.id == tenant_b).values(retired_at=datetime.now(UTC)))
    first = catalogue_device_page(app, operator_a, tenant_a, old["id"], limit=1, offset=0)
    second = catalogue_device_page(app, operator_a, tenant_a, old["id"], limit=1, offset=1)
    assert old["active_devices"] == 2
    assert first["model"] == {**old, "active_devices": 1} and first["total"] == second["total"] == 2
    with owner.begin() as conn:
        conn.execute(update(Asset).where(Asset.id == asset_ids[0][1]).values(retired_at=datetime.now(UTC)))
    retired = next(row for row in catalog_for_operator(app, operator_a, tenant_a) if row["id"] == old["id"])
    assert retired["active_devices"] == 0 and retired["devices"] == 2
    with owner.begin() as conn:
        conn.execute(update(Asset).where(Asset.id == asset_ids[0][1]).values(retired_at=None))
    assert first["has_more"] and not second["has_more"]
    assert {row["id"] for row in first["items"] + second["items"]} == {item[1] for item in asset_ids}
    assert sum(row["retired_at"] is not None for row in first["items"] + second["items"]) == 1
    with pytest.raises(PermissionError):
        catalogue_device_page(app, viewer_a, tenant_a, old["id"], limit=100, offset=0)
    with pytest.raises(LookupError):
        catalogue_device_page(app, operator_a, tenant_a, uuid4(), limit=100, offset=0)
    with owner.begin() as conn:
        conn.execute(update(Asset).where(Asset.id == asset_ids[1][1]).values(retired_at=None))
        conn.execute(update(Tenant).where(Tenant.id == tenant_b).values(retired_at=None))
    new = save_model(app, operator_a, tenant_a, scope, "Synthetic corrected model")["id"]
    wrong_family = save_model(app, operator_a, tenant_a, ("fortinet", "FortiManager"), "Other model")["id"]
    payload = {"expected_name": label, "expected_devices": 2}
    with pytest.raises(PermissionError):
        catalog_for_operator(app, viewer_a, tenant_a)
    with pytest.raises(PermissionError):
        remove_catalog_model(app, technician, tenant_a, old["id"], replacement_id=new, **payload)
    with pytest.raises(AssetConflict, match="MODEL_IN_USE"):
        remove_catalog_model(app, operator_a, tenant_a, old["id"], **payload)
    with pytest.raises(AssetConflict, match="MODEL_CATALOGUE_CHANGED"):
        remove_catalog_model(app, operator_a, tenant_a, old["id"], replacement_id=new,
                             expected_name=label, expected_devices=1)
    with pytest.raises(ValueError, match="invalid replacement"):
        remove_catalog_model(app, operator_a, tenant_a, old["id"], replacement_id=wrong_family, **payload)
    for tenant, asset_id, version in asset_ids:
        entry = get_asset(app, operator_a, tenant, asset_id)
        assert (entry["model"], entry["version"]) == (label, version)
    assert remove_catalog_model(app, operator_a, tenant_a, old["id"], replacement_id=new, **payload) == {
        "updated_devices": 2,
    }
    for tenant, asset_id, version in asset_ids:
        entry = get_asset(app, operator_a, tenant, asset_id)
        assert (entry["model"], entry["version"]) == ("Synthetic corrected model", version)
    with app.begin() as conn:
        assert recorded_model(conn, "fortinet", "fortios", label) == "Synthetic corrected model"
    assert list_models(app, viewer_a, tenant_a, scope, label)["items"] == []
    after = catalog_for_operator(app, operator_a, tenant_a)
    assert all(item["id"] != old["id"] for item in after)
    assert next(item for item in after if item["id"] == new)["devices"] == 2
    assert remove_catalog_model(app, operator_a, tenant_a, wrong_family,
                                expected_name="Other model", expected_devices=0) == {"updated_devices": 0}
    audit = list_audit(app, operator_a, tenant_a, action="DEVICE_MODEL_REPLACED")
    assert [row["object_id"] for row in audit] == [new]


def test_overview_separates_verified_fixes_from_never_affected(tenant_context):
    from beacon.inventory import update_asset_version

    owner, app, tenant_a, _tenant_b, principal_a, _others = tenant_context
    document = json.loads(CSAF_RAW)
    # FortiAnalyzer has a plain explicit exclusion but no source fix threshold.
    document["vulnerabilities"][0]["remediations"] = []
    raw = json.dumps(document).encode()
    import_csaf(owner, raw, CSAF_URL)
    site = create_site(app, principal_a, tenant_a, "Synthetic completion scope")
    advisory = "FG-IR-26-247"
    fixed = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "verified-fix.example", "fortinet", "fortimanager", "7.4.13",
    ))
    excluded = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "never-affected.example", "fortinet", "fortianalyzer", "7.4.12",
    ))
    closed = create_asset(app, principal_a, tenant_a, AssetInput(
        site, "closed-decision.example", "fortinet", "fortimanager", "7.4.9",
    ))
    for reference in (fixed,excluded,closed):
        evaluate_asset(app, principal_a, tenant_a, reference, "fortinet", advisory)
    rows = {r["asset_id"]:r for r in list_findings(app, principal_a, tenant_a)}
    assert rows[fixed]["fixed_firmware_from"] == "7.4.12"
    assert rows[excluded]["match_state"] == "NOT_AFFECTED"
    assert "fixed_firmware_from" not in rows[excluded]
    assert "fortinet_first_fixed" not in rows[excluded]
    assert "fixed_firmware_from" not in rows[closed]
    assert rows[closed]["fortinet_first_fixed"]["version"] == "7.4.12"
    assert rows[closed]["fortinet_first_fixed"]["revision"] == rows[closed]["latest_revision_sha256"]
    assert rows[closed]["match_state"] == "AFFECTED"
    change_workflow(app, principal_a, tenant_a, closed, "fortinet", advisory, WorkflowChange(
        "NOT_APPLICABLE", "Synthetic configuration check", None, rows[closed]["latest_revision_sha256"],
        rows[closed]["latest_asset_fingerprint"],
    ))
    totals = finding_overview(app, principal_a, tenant_a, include_unresolved=True)["items"][0]
    assert (
        totals["verified_fixed_assets"],
        totals["completed_decisions"],
        totals["not_affected_assets"],
    ) == (1, 1, 2)
    update_asset_version(app, principal_a, tenant_a, fixed, "7.4.13", "7.4.9")
    stale_row = next(row for row in list_findings(app, principal_a, tenant_a) if row["asset_id"] == fixed)
    assert stale_row["evaluation_stale"]
    assert "fixed_firmware_from" not in stale_row and "fortinet_first_fixed" not in stale_row
    totals = finding_overview(app, principal_a, tenant_a, include_unresolved=True)["items"][0]
    assert (
        totals["verified_fixed_assets"],
        totals["completed_decisions"],
        totals["pending_recheck"],
    ) == (0, 1, 1)
    assert_status_parity(app, principal_a, tenant_a)


def _clear_test_catalogue_entries(connection, vendor, family, *keys):
    """Clear only non-seed models shared by these cases in the disposable test database."""
    from beacon.db import DeviceModel, DeviceModelName

    model_scope = (DeviceModel.vendor == vendor, DeviceModel.family == family)
    alias_scope = (DeviceModelName.vendor == vendor, DeviceModelName.family == family)
    ids = list(connection.scalars(select(DeviceModel.id).where(
        *model_scope, (DeviceModel.key.in_(keys) | DeviceModel.id.in_(
            select(DeviceModelName.model_id).where(*alias_scope, DeviceModelName.key.in_(keys))
        )),
    )))
    if ids:
        connection.execute(delete(DeviceModelName).where(*alias_scope, DeviceModelName.model_id.in_(ids)))
        connection.execute(delete(DeviceModel).where(*model_scope, DeviceModel.id.in_(ids)))


def test_inventory_model_display_tracks_catalogue_without_rewriting_observations(tenant_context):
    from beacon.device_model_admin import catalogue_device_page
    from beacon.device_models import list_models, save_model

    owner, app, tenant, _, operator, (_, viewer) = tenant_context
    with owner.begin() as conn:
        _clear_test_catalogue_entries(conn, "fortinet", "FortiGate", "fortigate 200e", "fortigate 401f")
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
    site = create_site(app, operator, tenant, "Synthetic model lab")
    scope = ("fortinet", "FortiGate")
    pairs = [("FoRTiGate 200e", "FortiGate 200E"), ("Fortigate 401f", "FortiGate 401F"),
             ("fortigate  91g", "FortiGate 91G")]
    ids = []
    for index, (raw, label) in enumerate(pairs + pairs[:2]):
        asset = create_asset(app, operator, tenant, AssetInput(
            site, f"legacy-{index}.example", "fortinet", "fortios", "7.4.13", model=raw,
        ))
        assert get_asset(app, operator, tenant, asset)["model"] == label
        with owner.begin() as conn:
            conn.execute(update(Asset).where(Asset.tenant_id == tenant, Asset.id == asset).values(model=raw))
        ids.append(asset)
    before = [get_asset(app, operator, tenant, asset) for asset in ids]
    for actor in (operator, viewer):
        rows = list_assets(app, actor, tenant)
        assert [row["model_display"] for row in rows] == [label for _, label in pairs + pairs[:2]]
        assert [row["model"] for row in rows] == [raw for raw, _ in pairs + pairs[:2]]
    for index, (raw, label) in enumerate(pairs):
        entry = list_models(app, operator, tenant, scope, label)["items"][0]
        assert entry["name"] == label
        linked = catalogue_device_page(app, operator, tenant, entry["id"], limit=100, offset=0)
        assert {row["id"] for row in linked["items"]} == set(ids[index::3])
    assert [get_asset(app, operator, tenant, asset) for asset in ids] == before
    for cmdb in (False, True):
        data = csv_rows(site) + (
            f"{site},csv-{cmdb}.example,fortinet,fortios,7.4.13,,,Fortigate 401f\n"
        ).encode()
        if cmdb:
            preview = preview_cmdb_csv(app, operator, tenant, data)
            commit_cmdb_csv(app, operator, tenant, data, preview.sha256, preview.state_sha256)
            assert preview_cmdb_csv(app, operator, tenant, data).unchanged_count == 1
        else:
            token = preview_asset_csv(app, operator, tenant, data).sha256
            commit_asset_csv(app, operator, tenant, data, token)
    imported = [row for row in list_assets(app, viewer, tenant) if row["hostname"].startswith("csv-")]
    assert len(imported) == 2
    assert all(row["model_display"] == "FortiGate 401F" and row["version"] == "7.4.13" for row in imported)
    private = create_asset(app, operator, tenant, AssetInput(
        site, "alias.example", "fortinet", "fortios", "7.4.13", model="Synthetic private original",
    ))
    entry = list_models(app, operator, tenant, scope, "Synthetic private original")["items"][0]
    save_model(app, operator, tenant, scope, "Synthetic private target",
               model_id=entry["id"], expected=entry["name"])
    assert get_asset_detail(app, operator, tenant, private)["model_display"] == "Synthetic private target"
    assert get_asset_detail(app, viewer, tenant, private)["model_display"] == "Synthetic private original"


def test_cisco_catalog_cvss_requires_one_cve_and_complete_agreement(tenant_context):
    owner, _app, tenant, _other, principal, _others = tenant_context
    source = (ROOT / "tests/fixtures/cisco/synthetic-cisco-firewall.json").read_bytes()
    checks = [
        ("consistent", 10.0), ("absent", None), ("conflict", None),
        ("partial", None), ("multicve", None),
    ]
    for suffix, _ in checks:
        doc = json.loads(source)
        name = f"cisco-sa-catalog-{suffix}"
        doc["document"]["tracking"]["id"] = name
        entry = doc["vulnerabilities"][0]
        all_affected = entry["product_status"]["known_affected"]
        metric = {"version": "3.1", "baseSeverity": "CRITICAL", "baseScore": 10.0}
        entry["scores"] = [{"products": list(all_affected), "cvss_v3": metric}]
        if suffix == "absent":
            entry["scores"][0]["cvss_v3"] = {k: v for k, v in metric.items() if k != "baseScore"}
        elif suffix == "conflict":
            entry["scores"] += [{"products": all_affected[:1],
                                 "cvss_v3": {**metric, "baseScore": 9.8}}]
        elif suffix == "partial":
            entry["scores"][0]["products"] = all_affected[:1]
        elif suffix == "multicve":
            doc["vulnerabilities"].append({**entry, "cve": "CVE-2099-8765"})
        raw = json.dumps(doc).encode()
        checksum = f"{hashlib.sha512(raw).hexdigest()}  {name}.json".encode()
        assert import_cisco(owner, raw, checksum, f"2026/{name}.json")["new_revision"] is True
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant, principal.id)
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/advisories")
        assert response.status_code == 200
        items = {item["advisory_id"]: item for item in response.json()["items"]}
        for suffix, expected in checks:
            item = items[f"cisco-sa-catalog-{suffix}"]
            assert item["advisory_cvss_base_score"] == expected
            assert item["advisory_severity"] == "CRITICAL"


def test_reviewed_cisco_routing_only_hides_legacy_wrong_family(tenant_context, monkeypatch):
    from beacon import cisco_product_scope

    owner, app, tenant, _other, principal, _others = tenant_context
    source = (ROOT / "tests/fixtures/cisco/synthetic-cisco-firewall.json").read_bytes()
    name = json.loads(source)["document"]["tracking"]["id"]
    path = f"2026/{name.lower()}.json"

    def ingest(raw):
        checksum = f"{hashlib.sha512(raw).hexdigest()}  {Path(path).name}".encode()
        return import_cisco(owner, raw, checksum, path)

    assert ingest(source)["new_revision"] is True
    site = create_site(app, principal, tenant, "Synthetic firewall routing")
    asa = create_asset(app, principal, tenant,
                       AssetInput(site, "asa.example", "cisco", "asa", "9.20.3.4", model="FPR-1010"))
    ios = create_asset(app, principal, tenant,
                       AssetInput(site, "ios.example", "cisco", "ios_xe", "17.9.1"))
    for asset in (asa, ios):
        assert evaluate_asset(app, principal, tenant, asset, "cisco", name,
                              require_candidate=True)["match_state"] == "UNKNOWN"
    # Both raw UNKNOWN assessments are retained. The current reader suppresses
    # source-only ASA revision uncertainty until a reviewed scope establishes
    # that the advisory actually covers that family.
    with owner.begin() as conn:
        recorded = set(conn.scalars(select(Finding.asset_id).where(
            Finding.tenant_id == tenant, Finding.vendor_advisory_id == name,
        )))
    assert recorded == {asa, ios}
    initial = list_findings(app, principal, tenant, advisory_id=name)
    assert [(row["product"], row["match_state"]) for row in initial] == [("ios_xe", "UNKNOWN")]

    monkeypatch.setattr(cisco_product_scope, "_REVIEWED_ASA_FTD_ROUTING_ONLY",
                        {(name, hashlib.sha256(source).hexdigest())})
    assert ingest(source)["new_revision"] is False
    assert evaluate_asset(app, principal, tenant, ios, "cisco", name,
                          require_candidate=True) == {"skipped_scope": True}
    assert evaluate_asset(app, principal, tenant, asa, "cisco", name,
                          require_candidate=True)["match_state"] == "UNKNOWN"
    assert [row["product"] for row in list_findings(app, principal, tenant, advisory_id=name)] == ["asa"]
    assert cisco_product_scope.derive_cisco_scope(name, source + b"\n") is None


def test_directory_import_keeps_unrecognized_model_and_allows_later_mapping(tenant_context):
    from beacon.db import DeviceModel
    from beacon.directory_csv import commit_directory_csv, preview_directory_csv
    from beacon.inventory import edit_asset_identity

    owner, app, own, _, principal, _ = tenant_context
    with owner.begin() as conn:
        conn.execute(update(Tenant).where(Tenant.id == own).values(customer_code="CSVLAB"))
    site = create_site(app, principal, own, "CSV Lab")
    header = "customer_code,customer_name,site_name,hostname,vendor,product,version,model,external_id\n"
    source = header + (
        "CSVLAB,Synthetic Customer A,CSV Lab,a.example.test,cisco,asa,9.12(4)62,ASA 5512-X,S100\n"
        "CSVLAB,Synthetic Customer A,CSV Lab,b.example.test,cisco,asa,9.12(4)62,,S101\n"
        "CSVLAB,Synthetic Customer A,CSV Lab,c.example.test,cisco,asa,asa-old.bin,ASA 5512-X,S102\n"
    )
    plan = preview_directory_csv(app, principal, source, {}, {}, pilot_import=True)
    assert [row["issue"] for row in plan["rows"]] == [None, None, "UNSUPPORTED_VERSION_FORMAT"]
    valid = source.rsplit("\n", 2)[0] + "\n"
    plan = preview_directory_csv(app, principal, valid, {}, {}, pilot_import=True)
    assert commit_directory_csv(app, principal, valid, {}, {}, plan["sha256"],
                                set(), set(), pilot_import=True)["imported_count"] == 2
    with owner.begin() as conn:
        asset = conn.execute(select(Asset.id, Asset.model, Asset.version).where(
            Asset.tenant_id == own, Asset.external_id == "S100",
        )).one()
        assert asset.model == "ASA 5512-X"
        assert (
            conn.scalar(select(DeviceModel.name).where(DeviceModel.name == "ASA 5512-X"))
            == "ASA 5512-X"
        )
        assert (
            conn.scalar(
                select(Asset.model).where(Asset.tenant_id == own, Asset.external_id == "S101")
            )
            is None
        )
    edit_asset_identity(
        app,
        principal,
        own,
        asset.id,
        "a.example.test",
        site,
        "a.example.test",
        site,
        model=("ASA 5512-X", "FPR-1010"),
    )
    with owner.begin() as conn:
        assert conn.execute(select(Asset.model, Asset.version).where(
            Asset.tenant_id == own, Asset.id == asset.id,
        )).one() == ("FPR-1010", "9.12(4)62")


def test_native_cmdb_cisco_csv_can_partially_import_without_manual_vendor_edit(tenant_context):
    from beacon.directory_csv import commit_directory_csv, preview_directory_csv

    owner, app, own, _, principal, _ = tenant_context
    with owner.begin() as conn:
        conn.execute(update(Tenant).where(Tenant.id == own).values(customer_code="CSVLAB"))
    create_site(app, principal, own, "CSV Lab")
    source = (
        "ID,Kund ID,Kund,Kundsite,FQDN,Modell,OS,OS-Utgåva\n"
        "S001,CSVLAB,Synthetic Customer A,CSV Lab,a.example.test,ASA 5512-X,"
        "Cisco ASA,9.12(4)62 - 24 April 2024\n"
        'S002,CSVLAB,Synthetic Customer A,CSV Lab,b.example.test,ASAv50,'
        'Cisco ASAv,"9.20(4)50 - November 18, 2021"\n'
        "S003,CSVLAB,Synthetic Customer A,CSV Lab,c.example.test,ASAv50,Cisco ASAv,asa-old.bin\n"
        "S004,CSVLAB,Synthetic Customer A,CSV Lab,d.example.test,ASAv50,Cisco ASAv,9.20(4)50 - unverified\n"
        "S005,CSVLAB,Synthetic Customer A,CSV Lab,e.example.test,FPR1010,ASA,9.20(4)50\n"
        "S006,CSVLAB,Synthetic Customer A,CSV Lab,f.example.test,FPR1010,"
        "Cisco ASA,9.20(4)50 - November 18, 2021\n"
    )
    plan = preview_directory_csv(app, principal, source, {}, {}, pilot_import=True)
    assert [row["issue"] for row in plan["rows"]] == [
        None, None, "UNSUPPORTED_VERSION_FORMAT", "UNSUPPORTED_VERSION_FORMAT",
        None, "INVALID_COLUMN_COUNT",
    ]
    assert [row["version"] for row in plan["rows"][:2]] == ["9.12(4)62", "9.20(4)50"]
    assert commit_directory_csv(app, principal, source, {}, {}, plan["sha256"],
                                set(), set(), pilot_import=True)["imported_count"] == 3
    with owner.begin() as conn:
        assert conn.execute(select(Asset.external_id, Asset.vendor, Asset.product, Asset.version)
                            .where(Asset.tenant_id == own).order_by(Asset.external_id)).all() == [
            ("S001", "cisco", "asa", "9.12(4)62"), ("S002", "cisco", "asa", "9.20(4)50"),
            ("S005", "cisco", "asa", "9.20(4)50"),
        ]


def test_pilot_worker_discovers_authorized_customers_and_services_one_job_each(tenant_context):
    from beacon.db import EvaluationJob, PrincipalGrant
    from tools.run_prod_worker import authorized_customer_ids, run_customer_round

    owner, app, own, other, principal, _ = tenant_context
    denied, retired = uuid4(), uuid4()
    with owner.begin() as conn:
        conn.execute(insert(Tenant), [
            {"id": denied, "name": "Viewer-only", "retired_at": None},
            {"id": retired, "name": "Retired", "retired_at": datetime.now(UTC)},
        ])
        conn.execute(insert(PrincipalGrant), [
            {"tenant_id": other, "principal_id": principal.id, "role": "analyst"},
            {"tenant_id": denied, "principal_id": principal.id, "role": "viewer"},
            {"tenant_id": retired, "principal_id": principal.id, "role": "admin"},
        ])
    assert set(authorized_customer_ids(app, principal)) == {own, other}
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    for i, tenant in enumerate((own, own, other)):
        site = create_site(app, principal, tenant, f"Queue Lab {i}")
        create_asset(app, principal, tenant,
                     AssetInput(site, f"queue-{i}.example.test", "fortinet", "fortimanager", "7.4.9"))
    states = {}
    customer_ids = authorized_customer_ids(app, principal)
    assert run_customer_round(app, principal, customer_ids, states, 5.0)
    with owner.begin() as conn:
        done = dict(conn.execute(select(EvaluationJob.tenant_id, func.count()).where(
            EvaluationJob.status == "DONE",
        ).group_by(EvaluationJob.tenant_id)).all())
        assert done == {own: 1, other: 1}
        assert conn.scalar(select(func.count()).select_from(EvaluationJob).where(
            EvaluationJob.status == "PENDING", EvaluationJob.tenant_id == own,
        )) == 1
    assert set(states) == {own, other}
    assert run_customer_round(app, principal, customer_ids, states, 6.0)
    with owner.begin() as conn:
        assert conn.scalar(select(func.count()).select_from(EvaluationJob).where(
            EvaluationJob.status == "DONE", EvaluationJob.tenant_id == own,
        )) == 2


def test_evaluation_queue_snapshot_uses_real_states_and_tenant_scope(tenant_context):
    owner, app, a, b, principal, (other, viewer) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    first = create_site(app, principal, a, "Synthetic assessment queue")
    second = create_site(app, other, b, "Other synthetic assessment queue")
    statuses = (
        ("PENDING", None, 0), ("RUNNING", 10, 1),
        ("RUNNING", -10, 1), ("RUNNING", -10, 3),
        ("FAILED", None, 3), ("DONE", None, 1),
    )
    now = datetime.now(UTC)
    for i, (state, lease, attempts) in enumerate(statuses):
        asset_id = create_asset(app, principal, a, AssetInput(
            first, f"queue-{i}.example", "fortinet", "fortimanager", "7.4.9",
        ))
        with owner.begin() as connection:
            changed = connection.execute(update(EvaluationJob).where(
                EvaluationJob.tenant_id == a, EvaluationJob.asset_id == asset_id,
            ).values(status=state, attempts=attempts, lease_until=(
                now + timedelta(minutes=lease) if lease is not None else None
            )))
            assert changed.rowcount == 1
    create_asset(app, other, b, AssetInput(
        second, "not-visible.example", "fortinet", "fortimanager", "7.4.9",
    ))
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           a, viewer.id)
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/evaluation-jobs")
        assert response.status_code == 200
        data = response.json()
        assert data["totals"] == {"PENDING": 2, "RUNNING": 1}
        by_host = {item["hostname"]: item["status"] for item in data["items"]}
        assert by_host == {
            "queue-0.example": "PENDING", "queue-1.example": "RUNNING",
            "queue-2.example": "PENDING",
        }
        assert {item["customer"] for item in data["items"]} == {"Synthetic Customer A"}
        assert client.get("/api/evaluation-jobs", params={"workspace_id": str(b)}).status_code == 403
        history = client.get("/api/evaluation-jobs", params={"history": "true"}).json()
        assert history["totals"] == {"FAILED": 1, "DONE": 1}
        assert {item["hostname"] for item in history["items"]} == {"queue-4.example", "queue-5.example"}

    from beacon.db import MspGrant

    with owner.begin() as connection:
        connection.execute(insert(Tenant), [
            {"id": uuid4(), "name": f"Bystander {i:03d}"} for i in range(101)
        ])
        connection.execute(insert(MspGrant).values(principal_id=principal.id, role="admin"))
    admin = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                        a, principal.id)
    with TestClient(create_app(admin)) as client:
        response = client.get("/api/evaluation-jobs")
        assert response.status_code == 200
        data = response.json()
        assert data["totals"] == {"PENDING": 3, "RUNNING": 1}
        assert {item["customer"] for item in data["items"]} == {
            "Synthetic Customer A", "Synthetic Customer B",
        }
        assert client.get("/api/evaluation-jobs", params={"workspace_id": str(b)}).json()["totals"] == {
            "PENDING": 1, "RUNNING": 0,
        }


def test_cisco_linked_asa_floor_updates_assessment_and_findings_api(tenant_context, monkeypatch):
    from beacon.cisco_matching import cisco_finding_metadata
    from beacon.fix_versions import VERIFIED_RELEASE_FIX

    owner, app, a, _b, principal, _others = tenant_context
    fixture = json.loads(
        (Path(__file__).parents[1] / "fixtures/cisco/synthetic-cisco-firewall.json").read_bytes()
    )
    aid = fixture["document"]["tracking"]["id"]
    linked = "cisco-sa-synthetic-linked-fixes"
    url = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/" + linked
    reference = json.loads(json.dumps(fixture))
    reference["document"]["tracking"]["id"] = linked
    for value in (fixture, reference):
        value["document"]["tracking"]["current_release_date"] = "2026-01-03T00:00:00Z"
    fixture["document"]["notes"] = [{
        "category": "general", "title": "Fixed Software",
        "text": ("Note: The vulnerability that is described in this advisory is fixed in the "
                 'first fixed releases that are listed in the security hardening advisory Synthetic ["'
                 + url + '"].'),
    }]
    fixture["document"]["references"] = [{"category": "external", "url": url, "summary": "Synthetic"}]
    reference["document"]["notes"] = [{
        "category": "general", "title": "Fixed Software",
        "text": "        Cisco Secure Firewall ASA Software Release  Affected Hot Fix Release"
                "  First Fixed Release          9.20  9.20.3.135  9.20.3.6",
    }]
    source = json.dumps(fixture).encode()
    companion = json.dumps(reference).encode()
    digest = hashlib.sha256(source).hexdigest()
    assert cisco_finding_metadata(source, aid).first_fixed_reference == linked
    assert cisco_finding_metadata(companion, linked).branch_fixes
    for module in ("cisco_matching", "cisco_product_scope"):
        monkeypatch.setattr("beacon." + module + ".REVIEWED_FIREWALL_REVISIONS", {(aid, digest)})
    for name, body in ((aid, source), (linked, companion)):
        import_cisco(
            owner,
            body,
            f"{hashlib.sha512(body).hexdigest()}  {name}.json".encode(),
            f"2026/{name}.json",
        )
    site = create_site(app, principal, a, "Synthetic ASA linked fix")
    for hostname, installed in (("patched.example", "9.20(3)7"), ("below.example", "9.20(3)4"),
                                ("exception.example", "9.20(3)135"), ("legacy.example", "9.2(4)33")):
        model = "ASA 5505" if hostname == "legacy.example" else "FPR1140"
        create_asset(app, principal, a, AssetInput(site, hostname, "cisco", "asa", installed, model=model))
    with owner.begin() as connection:
        from beacon.db import DeviceModel

        connection.execute(update(DeviceModel).where(DeviceModel.name == "ASA 5505").values(
            lifecycle_lookup_after=datetime.now(UTC) - timedelta(minutes=1),
        ))
    while process_one(app, principal, a):
        pass
    items = list_findings(app, principal, a, advisory_id=aid)
    results = {row["version"]: row for row in items}
    assert results["9.20(3)7"]["reason"] == VERIFIED_RELEASE_FIX
    assert results["9.20(3)7"]["fixed_firmware_from"] == "9.20.3.6"
    assert results["9.20(3)4"]["match_state"] == "AFFECTED"
    assert results["9.20(3)135"]["match_state"] == "UNKNOWN"
    assert results["9.2(4)33"]["match_state"] == "UNKNOWN"
    assert results["9.2(4)33"]["model_lifecycle"]["last_train"] == "9.2"
    assert results["9.2(4)33"]["lifecycle_action"] == "NO_COMPATIBLE_VENDOR_FIX_LISTED"
    assert results["9.2(4)33"]["cisco_vendor_fix_reference"] == {"version": "9.20.3.6", "source_url": url}
    assert "cisco_first_fixed" not in results["9.2(4)33"]
    assert results["9.20(3)4"]["cisco_first_fixed"]["version"] == "9.20.3.6"
    assert all("cisco_vendor_fix_reference" not in results[version]
               for version in ("9.20(3)7", "9.20(3)4", "9.20(3)135"))



def test_cisco_lifecycle_delay_and_catalogue_metadata(tenant_context):
    from beacon.db import DeviceModel, MspGrant

    owner, app, a, _b, principal, _others = tenant_context
    with owner.begin() as connection:
        _clear_test_catalogue_entries(connection, "cisco", "Cisco ASA", "asa 5505")
        connection.execute(insert(MspGrant).values(principal_id=principal.id, role="admin"))
    settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           a, principal.id)
    with TestClient(create_app(settings)) as client:
        created = client.post(
            "/api/device-models",
            json={"vendor": "cisco", "family": "Cisco ASA", "name": "ASA 5505"},
        )
        assert created.status_code == 200
        model_id = UUID(created.json()["id"])
        def catalogue():
            return next(row for row in client.get("/api/model-catalogue").json()["items"]
                        if row["id"] == str(model_id))
        assert catalogue()["lifecycle"]["state"] == "pending"
        with owner.begin() as connection:
            connection.execute(update(DeviceModel).where(DeviceModel.id == model_id).values(
                lifecycle_lookup_after=datetime.now(UTC) - timedelta(minutes=1),
            ))
        lifecycle = catalogue()["lifecycle"]
        assert lifecycle["state"] == "end_of_support"
        assert lifecycle["end_of_support"] == "2022-08-31"
        assert lifecycle["last_train"] == "9.2"


def test_customer_advisory_response_scope_and_counts(tenant_context):
    owner, app, tenant, other_tenant, operator, (other_operator, viewer) = tenant_context
    document = json.loads(CSAF_RAW)
    document["vulnerabilities"][0]["remediations"] = []
    import_csaf(owner, json.dumps(document).encode(), CSAF_URL)
    site = create_site(app, operator, tenant, "Stockholm", "STH01")
    second_site = create_site(app, operator, tenant, "Västerås", "VST02")
    private_site = create_site(app, other_operator, other_tenant, "OTHER CUSTOMER SITE")
    create_asset(app, other_operator, other_tenant, AssetInput(
        private_site, "private-other.example", "fortinet", "fortianalyzer", "7.4.12",
    ))
    advisory = "FG-IR-26-247"
    assets = {}
    for kind, version, product in (
        ("fixed", "7.4.13", "fortimanager"),
        ("outstanding", "7.4.9", "fortimanager"),
        ("review", "unreadable", "fortimanager"),
        ("unassessed", "7.4.9", "fortimanager"),
        ("accepted", "7.4.9", "fortimanager"),
        ("not-affected", "7.4.12", "fortianalyzer"),
    ):
        assets[kind] = create_asset(
            app,
            operator,
            tenant,
            AssetInput(
                second_site if kind in {"fixed", "unassessed"} else site,
                f"device-{kind}.example",
                "fortinet",
                product,
                version,
            ),
        )
        if kind != "unassessed":
            evaluate_asset(app, operator, tenant, assets[kind], "fortinet", advisory)
    rows = {r["asset_id"]: r for r in list_findings(app, operator, tenant)}
    accepted = rows[assets["accepted"]]
    change_workflow(app, operator, tenant, assets["accepted"], "fortinet", advisory, WorkflowChange(
        "ACCEPTED_RISK", "PRIVATE-REASON", None, accepted["latest_revision_sha256"],
        accepted["latest_asset_fingerprint"], expires_at=datetime.now(UTC) + timedelta(days=2),
    ))
    with owner.begin() as conn:
        conn.execute(update(Tenant).where(Tenant.id == tenant)
                     .values(name="Synthetic & <Customer>"))
        conn.execute(insert(PrincipalGrant).values(
            tenant_id=tenant, principal_id=other_operator.id, role="analyst",
        ))
    def request(principal, customer, identifier=advisory, *, legacy=False):
        settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                               tenant, principal.id)
        with TestClient(create_app(settings)) as client:
            suffix = "meeting-report" if legacy else "advisory-response"
            return client.get(f"/api/customers/{customer}/{suffix}", params={
                "vendor": "fortinet", "advisory_id": identifier,
            })

    response = request(operator, tenant)
    assert response.status_code == request(other_operator, tenant).status_code == 200
    assert request(viewer, tenant).status_code == request(operator, other_tenant).status_code == 403
    assert request(operator, tenant, "unknown-advisory").status_code == 404
    assert request(operator, tenant, legacy=True).status_code == 404
    assert response.headers["cache-control"] == "no-store"
    report = response.json()
    assert "rows" not in report and report["asset_count"] == 6
    summary = report["summary"]
    assert report["counts"] == {"affected_firmware": 2, "unresolved": 1, "needs_review": 1,
                                 "unassessed": 1, "completed": 2, "fixed": 1,
                                 "risk_accepted": 1, "not_affected": 1}
    assert "Synthetic & <Customer>" in summary
    assert "2 of 6 registered devices are running affected software." in summary
    assert report["summaries"]["en"] == summary
    assert "2 av 6 registrerade enheter kör en sårbar version." in report["summaries"]["sv"]
    assert report["customer_uncertain_count"] == 2
    assert sum(group["count"] for group in report["remediation_targets"]) == 2
    assert "2 devices could not be assessed with certainty." in summary
    assert "För 2 enheter saknas en säker bedömning." in report["summaries"]["sv"]
    assert "accepterad risk" not in summary and "Kvar att åtgärda" not in summary
    for secret in (
        "device-not-affected.example", "device-outstanding.example", "device-fixed.example",
        "device-review.example", "device-unassessed.example", "device-accepted.example",
        "PRIVATE-REASON", "Stockholm", "Västerås", "OTHER CUSTOMER SITE",
        "private-other.example",
    ):
        assert secret not in response.text
    other = request(other_operator, other_tenant)
    assert other.status_code == 200
    assert "Synthetic & <Customer>" not in other.text
    assert "private-other.example" not in other.text
    assert "1 device could not be assessed with certainty" in other.json()["summary"]
    assert "För 1 enhet saknas en säker bedömning" in other.json()["summaries"]["sv"]
    with owner.begin() as conn:
        conn.execute(
            update(Asset)
            .where(Asset.tenant_id == other_tenant)
            .values(retired_at=datetime.now(UTC))
        )
    empty = request(other_operator, other_tenant)
    assert empty.status_code == 200
    assert "Your exposure cannot be determined" in empty.json()["summary"]
    assert "Det går därför inte att avgöra om ni är berörda" in empty.json()["summaries"]["sv"]


def test_internal_advisory_report_320_devices_scope_and_states(tenant_context):
    from collections import Counter

    owner, app, tenant_a, tenant_b, operator, (other, viewer) = tenant_context
    technician = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(PrincipalGrant).values(
            tenant_id=tenant_a, principal_id=technician, role="analyst",
        ))
        conn.execute(insert(PrincipalGrant).values(
            tenant_id=tenant_b, principal_id=technician, role="viewer",
        ))
    doc = json.loads(CSAF_RAW)
    doc["vulnerabilities"][0]["remediations"] = []
    import_csaf(owner, json.dumps(doc).encode(), CSAF_URL)
    advisory = "FG-IR-26-247"
    site = create_site(app, operator, tenant_a, "Synthetic Site")
    site_b = create_site(app, other, tenant_b, "Forbidden Site")
    samples = {
        "fixed": ("fortimanager", "7.4.13"), "outstanding": ("fortimanager", "7.4.9"),
        "review": ("fortimanager", "unreadable"), "closed": ("fortimanager", "7.4.9"),
        "not-affected": ("fortianalyzer", "7.4.12"),
    }
    devices = {}
    for kind, (product, version) in samples.items():
        devices[kind] = create_asset(app, operator, tenant_a, AssetInput(
            site, f"{kind}.example", "fortinet", product, version,
        ))
        evaluate_asset(app, operator, tenant_a, devices[kind], "fortinet", advisory)
    rows = {r["asset_id"]: r for r in list_findings(app, operator, tenant_a)}
    closed = rows[devices["closed"]]
    change_workflow(app, operator, tenant_a, devices["closed"], "fortinet", advisory, WorkflowChange(
        "ACCEPTED_RISK", "private comment", None, closed["latest_revision_sha256"],
        closed["latest_asset_fingerprint"], expires_at=datetime.now(UTC) + timedelta(days=2),
    ))
    with owner.begin() as conn:
        fixed_at = datetime.now(UTC)
        conn.execute(insert(Asset), [
            {"tenant_id": tenant_a, "site_id": site, "id": uuid4(), "hostname": f"pending-{i}.example",
             "vendor": "fortinet", "product": "fortimanager", "version": "7.4.9",
             "last_verified_at": fixed_at}
            for i in range(315)
        ])
        conn.execute(insert(Asset).values(
            tenant_id=tenant_b, site_id=site_b, id=uuid4(), hostname="forbidden.example",
            vendor="fortinet", product="fortimanager", version="7.4.9", last_verified_at=fixed_at,
        ))

    def preview(principal, name=advisory):
        settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                               tenant_a, principal)
        with TestClient(create_app(settings)) as client:
            return client.get("/api/internal-advisory-report", params={
                "vendor": "fortinet", "advisory_id": name, "team_scope": "ignored",
                "limit": 1, "offset": 100,
            })

    response = preview(technician)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["customer_count"] == 1
    assert len({row["device"] for row in data["rows"]}) == len(data["rows"]) == 320
    expected = {"Completed": 2, "Unresolved": 1, "Needs review": 1,
                "Not affected": 1, "Unassessed": 315}
    assert Counter(row["bucket"] for row in data["rows"]) == expected
    assert data["counts"]["fixed"] == data["counts"]["risk_accepted"] == 1
    assert data["remediation_targets"] == [{"product": "FortiManager",
        "installed_version": "7.4.9", "fix": "7.4.12", "count": 1}]
    assert "Not assessed: 315" in data["summary"]
    assert "private comment" not in response.text and "forbidden.example" not in response.text
    assert response.headers["cache-control"] == "no-store"
    assert preview(operator.id).status_code == 200
    assert preview(viewer.id).status_code == 403
    assert preview(operator.id, "unknown-advisory").status_code == 404

def test_light_table_projections_keep_inventory_and_directory_scope(tenant_context):

    owner, app, tenant_a, tenant_b, operator, (other, viewer) = tenant_context
    site_a = create_site(app, operator, tenant_a, "Alpha", "ALPHA")
    site_b = create_site(app, other, tenant_b, "Beta", "BETA")
    a = create_asset(app, operator, tenant_a, AssetInput(
        site_a, "first.example", "fortinet", "fortimanager", "7.4.9",
    ))
    create_asset(app, other, tenant_b, AssetInput(
        site_b, "hidden.example", "fortinet", "fortimanager", "7.4.9",
    ))
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    evaluate_asset(app, operator, tenant_a, a, "fortinet", "FG-IR-26-247")
    for principal in (operator, viewer):
        settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                               tenant_a, principal.id)
        with TestClient(create_app(settings)) as client:
            full = client.get("/api/assets?include_retired=true")
            light = client.get("/api/assets?include_retired=true&include_assessment=false")
            assert full.status_code == light.status_code == 200
            data = full.json()
            assert data["items"][0]["assessment"]["affected"] == 1
            for row in data["items"]:
                row.pop("assessment")
                row.pop("handling")
            assert data == light.json()
            assert client.get("/api/assets", params={
                "workspace_id": str(tenant_b), "include_assessment": "false",
            }).status_code == 403
            d1 = client.get("/api/msp/overview?directory=true")
            d2 = client.get("/api/msp/overview?directory=true&include_finding_impact=false")
            assert d1.status_code == d2.status_code == 200
            payload = d1.json()
            assert payload["items"][0]["assets"] == 1
            assert payload["items"][0]["affected_assets"] == 1
            for row in payload["items"]:
                for key in ("affected_assets", "open_findings", "uncertain_assets"):
                    row.pop(key)
            assert payload == d2.json()
            assert "Beta" not in d2.text


def test_standalone_team_registry_keeps_operator_and_inventory_scope(tenant_context):
    from concurrent.futures import ThreadPoolExecutor

    from beacon.db import ManagedLocalAccount
    from beacon.sessions import COOKIE_NAME, complete_local_login

    owner, app, first, second, operator, (scoped, viewer) = tenant_context
    origin = "https://teams.example.test"
    key = "synthetic-standalone-team-session-key"
    name = "Synthetic standalone team"
    technician_id = uuid4()
    config = LocalAuthSettings(
        origin, key, "synthetic-operator", hash_password("synthetic-operator-only-password"),
        operator.id, first,
        observer=LocalObserver(
            "synthetic-viewer", hash_password("synthetic-viewer-only-password"), viewer.id,
        ),
        operators=(LocalOperator("synthetic-scoped", hash_password("synthetic-scoped-password"),
                                 scoped.id, second),),
    )
    settings = ProductionApiSettings(
        "production", os.environ["BEACON_APP_DATABASE_URL"], config, True,
    )
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=technician_id, username="standalone-team-test-tech",
                password_hash=config.password_hash, roles=["technician"],
            )
        )
        conn.execute(text("UPDATE tenants SET responsible_team='First Legacy' WHERE id=:tenant"),
                     {"tenant": first})
        conn.execute(text("UPDATE tenants SET responsible_team='Second Legacy' WHERE id=:tenant"),
                     {"tenant": second})
    path = "/api/settings/teams"
    options = "/api/teams?all_workspaces=true"
    zero_counts = {"customers": 0, "devices": 0, "retained_customers": 0, "retained_devices": 0}


    def client_session(browser, principal_id, workspace):
        session = complete_local_login(app, key, principal_id, workspace)
        browser.cookies.set(COOKIE_NAME, session.cookie)
        return {"Origin": origin, "X-CSRF-Token": session.csrf}

    def create(team_name):
        with TestClient(create_app(settings), base_url=origin) as browser:
            headers = client_session(browser, operator.id, first)
            return browser.post(path, headers=headers, json={"name": team_name})

    try:
        with TestClient(create_app(settings), base_url=origin) as browser:
            assert browser.get(path).status_code == 403
            headers = client_session(browser, operator.id, first)
            assert browser.get(path).json() == {"items": [], "counts": {}}
            assert browser.post(path, json={"name": name}).status_code == 403
            assert browser.post(path, headers=headers, json={"name": "  "}).status_code == 422
            denied_legacy = browser.post(path, headers=headers, json={"name": "first legacy"})
            assert denied_legacy.status_code == 409
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(create, (name, name.upper())))
        assert sorted(response.status_code for response in responses) == [201, 409]
        winner = next(response.json()["name"] for response in responses if response.status_code == 201)
        with owner.begin() as conn:
            assert conn.execute(text("SELECT name,created_by FROM team_registry")).one() == (
                winner, operator.id,
            )
            assert conn.scalar(text("SELECT count(*) FROM tenants")) == 2
            assert conn.scalar(text("SELECT count(*) FROM assets")) == 0
        # A fresh app and its independent database pool observe the same team.
        with TestClient(create_app(settings), base_url=origin) as browser:
            headers = client_session(browser, operator.id, first)
            assert browser.get(path).json() == {"items": [winner], "counts": {winner: zero_counts}}
            assert browser.get(options).json()["items"] == sorted(["First Legacy", "Second Legacy", winner])
            assigned = browser.post("/api/customers/team/batch", headers=headers, json={
                "items": [{"customer_id": str(first), "expected_team": "First Legacy"}], "team": winner,
            })
            assert assigned.status_code == 204
            first_site = create_site(app, operator, first, "Counted device site")
            create_asset(app, operator, first, AssetInput(
                first_site, "count-inherited.example.test", "fortinet", "fortios", "7.4.8",
            ))
            explicit = create_asset(app, operator, first, AssetInput(
                first_site, "count-explicit.example.test", "fortinet", "fortios", "7.4.8",
            ))
            overridden = create_asset(app, operator, first, AssetInput(
                first_site, "count-override.example.test", "fortinet", "fortios", "7.4.8",
            ))
            with owner.begin() as conn:
                conn.execute(
                    update(Asset).where(Asset.id == explicit).values(responsible_team=winner.swapcase()),
                )
                conn.execute(
                    update(Asset).where(Asset.id == overridden).values(responsible_team="Second Legacy"),
                )
            names = browser.get(options).json()["items"]
            assert winner in names
            assert "Second Legacy" in names
            # A rename is atomic across workspaces, must preserve raw inheritance,
            # and cannot merge two responsibility labels or be performed without CSRF.
            renamed = "Renamed synthetic ownership team"
            payload = {"name": winner, "new_name": renamed}
            assert browser.patch(path, json=payload).status_code == 403
            assert browser.patch(path, headers=headers, json={
                "name": winner, "new_name": "Second Legacy",
            }).status_code == 409
            with owner.begin() as conn:
                stamp = conn.execute(text("SELECT created_by, created_at FROM team_registry")).one()
            result = browser.patch(path, headers=headers, json=payload)
            assert result.status_code == 200, result.text
            assert result.json() == {"name": renamed}
            assert browser.get(path).json() == {
                "items": [renamed], "counts": {renamed: {**zero_counts, "customers": 1, "devices": 2}},
            }
            assert winner not in browser.get(options).json()["items"]
            with owner.begin() as conn:
                assert conn.execute(text("SELECT created_by, created_at FROM team_registry")).one() == stamp
                assert conn.scalar(select(Tenant.responsible_team).where(Tenant.id == first)) == renamed
                assert conn.scalar(select(Asset.responsible_team).where(Asset.id == explicit)) == renamed
                assert conn.scalar(select(Asset.responsible_team).where(
                    Asset.id == overridden,
                )) == "Second Legacy"
                assert conn.scalar(select(Asset.responsible_team).where(
                    Asset.hostname == "count-inherited.example.test",
                )) is None
            assert browser.patch(path, headers=headers, json=payload).status_code == 404
            assert browser.patch(path, headers=headers, json={
                "name": renamed, "new_name": renamed.upper(),
            }).status_code == 200
            assert browser.patch(path, headers=headers, json={
                "name": renamed.upper(), "new_name": winner,
            }).status_code == 200
            target = {"name": winner, "confirmation": winner}
            assert browser.request("DELETE", path, json=target).status_code == 403
            assert browser.request("DELETE", path, headers=headers, json={
                **target, "confirmation": winner.swapcase(),
            }).status_code == 422
            denied = browser.request("DELETE", path, headers=headers, json=target)
            assert denied.status_code == 409
            assert denied.json()["detail"]["code"] == "TEAM_IN_USE"
            assert browser.get(path).json() == {
                "items": [winner], "counts": {winner: {**zero_counts, "customers": 1, "devices": 2}},
            }
            legacy = browser.request("DELETE", path, headers=headers, json={
                "name": "Second Legacy", "confirmation": "Second Legacy",
            })
            assert legacy.status_code == 404
        with owner.begin() as conn:
            conn.execute(
                update(Asset).where(Asset.id.in_((explicit, overridden))).values(responsible_team=None),
            )

        for identity, scope, visible in (
            (viewer.id, first, [winner]), (scoped.id, second, ["Second Legacy", winner]),
            (technician_id, first, ["Second Legacy", winner]),
        ):
            with TestClient(create_app(settings), base_url=origin) as browser:
                headers = client_session(browser, identity, scope)
                assert browser.get(path).status_code == 403
                assert browser.post(path, headers=headers, json={"name": "Forbidden team"}).status_code == 403
                assert browser.patch(path, headers=headers, json={
                    "name": winner, "new_name": "Forbidden rename",
                }).status_code == 403
                assert browser.get(options).json()["items"] == sorted(visible)
                assert browser.request("DELETE", path, headers=headers, json={
                    "name": winner, "confirmation": winner,
                }).status_code == 403
        with TestClient(create_app(settings), base_url=origin) as browser:
            headers = client_session(browser, operator.id, first)
            target = {"name": winner, "confirmation": winner}
            site = create_site(app, scoped, second, "Retired device site")
            asset = create_asset(app, scoped, second, AssetInput(
                site, "archived.example.test", "fortinet", "fortios", "7.4.8",
            ))
            with owner.begin() as conn:
                conn.execute(update(Tenant).where(Tenant.id == first).values(responsible_team=None))
                conn.execute(update(Tenant).where(Tenant.id == second).values(
                    responsible_team=winner.swapcase(), retired_at=datetime.now(UTC),
                ))
            assert browser.get(path).json()["counts"][winner] == {**zero_counts, "retained_customers": 1}
            assert browser.request("DELETE", path, headers=headers, json=target).status_code == 409
            with owner.begin() as conn:
                conn.execute(update(Tenant).where(Tenant.id == second).values(responsible_team=None))
                conn.execute(update(Asset).where(Asset.id == asset).values(
                    responsible_team=winner.swapcase(), retired_at=datetime.now(UTC),
                ))
            assert browser.get(path).json()["counts"][winner] == {**zero_counts, "retained_devices": 1}
            assert browser.request("DELETE", path, headers=headers, json=target).status_code == 409
            assert browser.patch(path, headers=headers, json={
                "name": winner, "new_name": renamed,
            }).status_code == 200
            assert browser.get(path).json()["counts"][renamed] == {**zero_counts, "retained_devices": 1}
            assert browser.patch(path, headers=headers, json={
                "name": renamed, "new_name": winner,
            }).status_code == 200
            with owner.begin() as conn:
                actual = conn.scalar(select(Asset.responsible_team).where(Asset.id == asset))
                assert actual == winner
                conn.execute(update(Asset).where(Asset.id == asset).values(responsible_team=None))
            assert browser.request("DELETE", path, headers=headers, json=target).status_code == 204
            assert browser.get(path).json() == {"items": [], "counts": {}}
            assert winner not in browser.get(options).json()["items"]
    finally:
        with owner.begin() as conn:
            conn.execute(text("DELETE FROM team_registry"))
            conn.execute(text("DELETE FROM msp_grants WHERE principal_id=:id"), {"id": operator.id})
            conn.execute(text("DELETE FROM managed_local_accounts WHERE principal_id=:id"),
                         {"id": technician_id})


def test_directory_csv_distinguishes_new_site_codes_from_names(tenant_context):
    from beacon.db import Site

    owner, _, tenant, _, _, _ = tenant_context
    admin = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=admin, role="admin"))
        conn.execute(update(Tenant).where(Tenant.id == tenant).values(customer_code="LAB"))
    data = {"csv": (
        "customer_code,site_name,site_code,hostname,vendor,product,version\n"
        "LAB,Main office,SITE01,edge.example,fortinet,fortimanager,7.4.9\n"
        "LAB,SITE01,,edge.example,fortinet,fortimanager,7.4.9\n"
    )}
    url = os.environ["BEACON_APP_DATABASE_URL"]
    try:
        with TestClient(create_app(ApiSettings("development", True, url, tenant, admin))) as browser:
            preview = browser.post("/api/assets/import/directory/preview", json=data).json()
            assert [row["issue"] for row in preview["rows"]] == [None, None]
            keys = [proposal["key"] for proposal in preview["site_proposals"]]
            assert len(set(keys)) == 2
            assert [(item["name"], item["site_code"]) for item in preview["site_proposals"]] == [
                ("Main office", "SITE01"), ("SITE01", None),
            ]
            response = browser.post("/api/assets/import/directory/commit", json={
                **data, "sha256": preview["sha256"], "approved_sites": keys,
            })
            assert response.status_code == 200 and response.json()["sites_created"] == 2
        with owner.begin() as conn:
            saved = conn.execute(select(Site.name, Site.site_code, Asset.hostname).join(
                Asset, (Asset.tenant_id == Site.tenant_id) & (Asset.site_id == Site.id),
            ).where(Site.tenant_id == tenant).order_by(Site.name)).all()
            assert saved == [("Main office", "SITE01", "edge.example"), ("SITE01", None, "edge.example")]
    finally:
        with owner.begin() as conn:
            conn.execute(text("DELETE FROM msp_grants WHERE principal_id=:id"), {"id": admin})


def test_directory_csv_explicitly_updates_matched_devices_in_place(tenant_context):
    from concurrent.futures import ThreadPoolExecutor

    from beacon.db import AssetObservation, EvaluationJob

    owner, app, tenant, other_tenant, principal, (other, viewer) = tenant_context
    admin = uuid4()
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=admin, role="admin"))
        conn.execute(update(Tenant).where(Tenant.id == tenant).values(customer_code="UPDATE"))
        conn.execute(update(Tenant).where(Tenant.id == other_tenant).values(customer_code="FOREIGN"))
    site = create_site(app, principal, tenant, "Main")
    other_site = create_site(app, principal, tenant, "Other")
    foreign_site = create_site(app, other, other_tenant, "Main")
    existing = create_asset(app, principal, tenant, AssetInput(
        site, "existing.example", "fortinet", "fortimanager", "7.4.8",
        model="FortiManager VM", external_id="CMDB-1",
    ))
    _different_site = create_asset(app, principal, tenant, AssetInput(
        other_site, "different.example", "fortinet", "fortimanager", "7.4.8", external_id="CMDB-2",
    ))
    retired = create_asset(app, principal, tenant, AssetInput(
        site, "retired.example", "fortinet", "fortimanager", "7.4.8", external_id="CMDB-3",
    ))
    create_asset(app, other, other_tenant, AssetInput(
        foreign_site, "existing.example", "fortinet", "fortimanager", "7.4.8", external_id="CMDB-1",
    ))
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    token = uuid4()
    with owner.begin() as conn:
        conn.execute(update(Asset).where(Asset.id == retired).values(retired_at=datetime.now(UTC)))
        conn.execute(update(Asset).where(Asset.id == existing).values(responsible_team="Operations"))
        conn.execute(insert(EvaluationJob).values(
            tenant_id=tenant, id=token, asset_id=existing, vendor="fortinet",
            vendor_advisory_id="FG-IR-26-247", status="DONE", attempts=1,
        ))
    url = os.environ["BEACON_APP_DATABASE_URL"]
    preview_path = "/api/assets/import/directory/preview"
    commit_path = "/api/assets/import/directory/commit"
    header = "customer_code,site_name,hostname,vendor,product,version,model,external_id\n"
    original_row = "UPDATE,Main,existing.example,fortinet,fortimanager,7.4.9,,CMDB-1\n"
    selected = {"csv": header + original_row, "update_existing_rows": [2]}
    try:
        for actor in (principal.id, viewer.id):
            with TestClient(create_app(ApiSettings("development", True, url, tenant, actor))) as denied:
                assert denied.post(preview_path, json=selected).status_code == 403
        with TestClient(create_app(ApiSettings("development", True, url, tenant, admin))) as browser:
            skipped = browser.post(preview_path, json={"csv": selected["csv"]}).json()
            old = skipped["rows"][0]
            assert old["can_update_existing"] and not old["updating_existing"]
            assert old["issue"] == "DEVICE_ALREADY_EXISTS" and old["existing_version"] == "7.4.8"
            assert old["existing_model"] == "FortiManager VM" and str(existing) not in str(old)
            assert browser.post(commit_path, json={"csv": selected["csv"], "sha256": skipped["sha256"]}) \
                .status_code == 422
            for conflicting in (
                original_row.replace("CMDB-1", "CMDB-unknown"),
                original_row.replace("existing.example", "different.example").replace("CMDB-1", "CMDB-2"),
                original_row.replace("existing.example", "retired.example").replace("CMDB-1", "CMDB-3"),
                original_row.replace("fortimanager", "fortianalyzer"),
            ):
                payload = {"csv": header + conflicting, "update_existing_rows": [2]}
                checked = browser.post(preview_path, json=payload).json()
                assert not checked["rows"][0]["can_update_existing"]
                assert browser.post(commit_path, json={**payload, "sha256": checked["sha256"]}) \
                    .status_code == 409
            duplicate = browser.post(preview_path, json={
                **selected, "csv": header + original_row + original_row.replace("CMDB-1", ""),
            }).json()
            assert [r["issue"] for r in duplicate["rows"]] == ["DUPLICATE_IN_FILE", "DUPLICATE_IN_FILE"]
            assert not any(r["can_update_existing"] for r in duplicate["rows"])
            before_change = browser.post(preview_path, json=selected).json()
            assert before_change["rows"][0]["updating_existing"]
            key = before_change["rows"][0]["existing_update_key"]
            guarded = {"csv": selected["csv"], "retained_update_keys": {"2": key}}
            retained = browser.post(preview_path, json=guarded).json()
            assert retained["rows"][0]["updating_existing"]
            assert retained["sha256"] == before_change["sha256"]
            changed_value = browser.post(preview_path, json={
                **guarded, "edits": {"2": {"version": "7.4.10"}},
            }).json()
            assert not changed_value["rows"][0]["updating_existing"]
            assert changed_value["rows"][0]["existing_update_key"] != key
            with owner.begin() as conn:
                conn.execute(update(Asset).where(Asset.id == existing).values(version="7.4.7"))
            stale = browser.post(commit_path, json={**selected, "sha256": before_change["sha256"]})
            assert stale.status_code == 409
            changed_observation = browser.post(preview_path, json=guarded).json()
            assert not changed_observation["rows"][0]["updating_existing"]
            mixed = {**selected, "csv": str(selected["csv"]) + original_row.replace(
                "existing.example", "new.example",
            ).replace("CMDB-1", "CMDB-4")}
            next_plan = browser.post(preview_path, json=mixed).json()
            assert next_plan["rows"][0]["updating_existing"]
            assert next_plan["rows"][0]["existing_version"] == "7.4.7"

            def commit(_):
                return browser.post(commit_path, json={**mixed, "sha256": next_plan["sha256"]})

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(commit, range(2)))
            assert sorted(result.status_code for result in results) == [200, 409]
            changed = next(result.json() for result in results if result.status_code == 200)
            assert changed == {"imported_count": 1, "customers_created": 0, "sites_created": 0,
                               "updated_count": 1}
            with owner.begin() as conn:
                assert conn.execute(select(EvaluationJob.status, EvaluationJob.attempts).where(
                    EvaluationJob.id == token,
                )).one() == ("PENDING", 0)
                conn.execute(update(EvaluationJob).where(EvaluationJob.id == token).values(status="DONE"))
            unchanged = {**selected, "csv": header + original_row.replace("7.4.9", "UNKNOWN")}
            no_op = browser.post(preview_path, json=unchanged).json()
            assert browser.post(commit_path, json={**unchanged, "sha256": no_op["sha256"]}).json() == {
                "imported_count": 0, "customers_created": 0, "sites_created": 0,
            }
            with owner.begin() as conn:
                assert conn.scalar(select(EvaluationJob.status).where(EvaluationJob.id == token)) == "DONE"
            model_only = {**selected, "csv": header + original_row.replace(
                "7.4.9,,CMDB-1", ",FortiManager 200G,CMDB-1",
            )}
            model_plan = browser.post(preview_path, json=model_only).json()
            assert model_plan["rows"][0]["existing_model"] == "FortiManager VM"
            result = browser.post(commit_path, json={**model_only, "sha256": model_plan["sha256"]})
            assert result.json() == {"imported_count": 0, "customers_created": 0, "sites_created": 0,
                                     "updated_count": 1}
        with owner.begin() as conn:
            current = conn.execute(select(Asset).where(Asset.id == existing)).one()
            assert (current.tenant_id, current.site_id, current.hostname, current.external_id) == (
                tenant, site, "existing.example", "CMDB-1",
            )
            assert (current.version, current.model, current.responsible_team) == (
                "7.4.9", "FortiManager 200G", "Operations",
            )
            assert conn.scalar(select(func.count()).select_from(Asset)) == 5
            assert conn.execute(select(AssetObservation.old_version, AssetObservation.new_version)
                                .where(AssetObservation.asset_id == existing)).all() == [("7.4.7", "7.4.9")]
            assert conn.execute(select(EvaluationJob.status, EvaluationJob.attempts)
                                .where(EvaluationJob.id == token)).one() == ("PENDING", 0)
    finally:
        with owner.begin() as conn:
            conn.execute(text("DELETE FROM msp_grants WHERE principal_id=:id"), {"id": admin})


def test_device_team_inheritance_applies_to_work_without_changing_cve_evidence(tenant_context):
    from beacon.db import EvaluationJob, TeamRegistration
    from beacon.directory_admin import change_customer_teams
    from beacon.inventory import edit_asset_identity, update_asset_team

    owner, app, first, foreign, operator, (other, viewer) = tenant_context
    advisory = "FG-IR-26-247"
    origin = "Legacy owning team"
    override = "Explicit device team"
    replacement = "Replacement owning team"
    with owner.begin() as conn:
        conn.execute(update(Tenant).where(Tenant.id == first).values(responsible_team=origin))
        conn.execute(update(Tenant).where(Tenant.id == foreign).values(
            responsible_team="Foreign owning team",
        ))
        conn.execute(insert(TeamRegistration).values(name="Standalone test team", created_by=operator.id))
    try:
        import_csaf(owner, CSAF_RAW, CSAF_URL)
        local_site = create_site(app, operator, first, "Team test site")
        foreign_site = create_site(app, other, foreign, "Foreign team test site")
        new = create_asset(app, operator, first, AssetInput(
            local_site, "inherited.example", "fortinet", "fortimanager", "7.4.9",
        ))
        manual = create_asset(app, operator, first, AssetInput(
            local_site, "explicit.example", "fortinet", "fortimanager", "7.4.9",
        ))
        out_of_scope = create_asset(app, other, foreign, AssetInput(
            foreign_site, "foreign.example", "fortinet", "fortimanager", "7.4.9",
        ))
        update_asset_team(app, operator, first, manual, None, override)
        edit_asset_identity(app, operator, first, new, "inherited.example", local_site,
                            "inherited.example", local_site, customer=(None, "Non-owning display label"))
        for customer, actor, device in (
            (first, operator, new), (first, operator, manual), (foreign, other, out_of_scope),
        ):
            evaluate_asset(app, actor, customer, device, "fortinet", advisory)
        with owner.begin() as conn:
            jobs_before = conn.execute(select(EvaluationJob.id, EvaluationJob.status).where(
                EvaluationJob.tenant_id == first,
            ).order_by(EvaluationJob.id)).all()
        before = list_findings(app, viewer, first, asset_id=new)[0]
        settings = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                               first, operator.id)
        with TestClient(create_app(settings)) as browser:
            def inventory(team):
                data = browser.get("/api/assets", params={"team_scope": team}).json()
                assert data["total"] == len(data["items"])
                return data["items"]

            inherited = inventory(origin)[0]
            assert (
                inherited["id"], inherited["responsible_team"], inherited["customer_team"],
                inherited["effective_team"], inherited["team_inherited"],
            ) == (str(new), None, origin, origin, True)
            assert inherited["customer_name"] == "Non-owning display label"
            explicit = inventory(override)[0]
            assert (explicit["id"], explicit["responsible_team"], explicit["customer_team"],
                    explicit["effective_team"], explicit["team_inherited"]) == (
                str(manual), override, origin, override, False,
            )
            assert inventory("") == inventory("Foreign owning team") == []
            result = browser.get("/api/assets", params={"team": origin, "search": origin})
            assert result.json()["items"][0]["id"] == str(new)
            assert browser.get("/api/teams").json()["items"] == sorted([origin, override])
            editor = browser.get("/api/assets/assignment-options", params={"field": "team"}).json()
            assert editor["items"] == [override, "Standalone test team"]
            assert browser.get(f"/api/assets/{new}").json()["effective_team"] == origin
            assert browser.get(f"/api/assets/{out_of_scope}").status_code == 404

            def check_scope(team, count):
                counts = browser.get("/api/msp/advisory-status", params={"team_scope": team}).json()["items"]
                matches = [item["affected_assets"] for item in counts if item["advisory_id"] == advisory]
                assert matches == ([count] if count else [])

            check_scope(origin, 1)
            check_scope(override, 1)
            check_scope("Foreign owning team", 0)
            assert_status_parity(app, viewer, first, origin)
            report = browser.get("/api/internal-advisory-report",
                                 params={"vendor": "fortinet", "advisory_id": advisory}).json()
            assert {row["device"]: row["team"] for row in report["rows"]} == {
                "inherited.example": origin, "explicit.example": override,
            }
            change_customer_teams(app, operator, [(first, origin)], replacement)
            assert inventory(origin) == []
            check_scope(origin, 0)
            check_scope(replacement, 1)
            detail = browser.get("/api/findings", params={"team_scope": replacement}).json()["items"][0]
            assert detail["asset_id"] == str(new)
            assert (detail["effective_team"], detail["customer_team"], detail["responsible_team"]) == (
                replacement, replacement, None,
            )
            assert detail["latest_asset_fingerprint"] == before["latest_asset_fingerprint"]
            assert detail["evaluation_stale"] is False
            exported = browser.get("/api/findings/export.csv", params={"team_scope": replacement}).text
            assert "inherited.example" in exported and "explicit.example" not in exported
            assert "foreign.example" not in exported
            assert inventory(override)[0]["id"] == str(manual)
            update_asset_team(app, operator, first, manual, override, None)
            assert inventory(override) == []
            assert {item["id"] for item in inventory(replacement)} == {str(new), str(manual)}
            check_scope(replacement, 2)
            change_customer_teams(app, operator, [(first, replacement)], None)
            assert {item["id"] for item in inventory("")} == {str(new), str(manual)}
            assert all(
                item["effective_team"] is None and not item["team_inherited"] for item in inventory("")
            )
            check_scope("", 2)
        with owner.begin() as conn:
            assert conn.execute(select(EvaluationJob.id, EvaluationJob.status).where(
                EvaluationJob.tenant_id == first,
            ).order_by(EvaluationJob.id)).all() == jobs_before
            assert not any(conn.scalars(select(Asset.responsible_team).where(Asset.tenant_id == first)))
    finally:
        with owner.begin() as conn:
            conn.execute(text("DELETE FROM team_registry WHERE name='Standalone test team'"))


def test_finding_assignment_access_and_work_queue(tenant_context):
    from beacon.db import FindingAssignmentEvent, ManagedLocalAccount

    owner, app, tenant, other_tenant, operator, (outside, viewer) = tenant_context
    technician, blocked, removed = uuid4(), uuid4(), uuid4()
    password = "disposable-operator-password-assignment-test"
    password_hash = hash_password(password)
    with owner.begin() as conn:
        # Managed local identities are installation-wide, so resetting tenants
        # alone does not isolate this directory fixture from previous tests.
        conn.execute(text("TRUNCATE managed_local_accounts CASCADE"))
        conn.execute(insert(ManagedLocalAccount), [
            {"principal_id": technician, "username": "tech.assignment",
             "password_hash": password_hash, "roles": ["technician"], "blocked_at": None, "removed_at": None},
            {"principal_id": blocked, "username": "blocked.assignment",
             "password_hash": password_hash, "roles": ["technician"], "blocked_at": datetime.now(UTC),
             "removed_at": None},
            {"principal_id": removed, "username": "removed.assignment",
             "password_hash": "!", "roles": ["viewer"], "blocked_at": datetime.now(UTC),
             "removed_at": datetime.now(UTC)},
        ])
    site = create_site(app, operator, tenant, "Synthetic Assignment Site")
    asset = create_asset(app, operator, tenant, AssetInput(
        site, "assignment.example", "fortinet", "fortimanager", "7.4.9",
    ))
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    evaluate_asset(app, operator, tenant, asset, "fortinet", "FG-IR-26-247")
    path = f"/api/findings/{asset}/fortinet/FG-IR-26-247/assignment"
    origin = "https://assignment.example"
    auth = LocalAuthSettings(
        origin, "synthetic-session-key-32-characters", "operator.assignment@example.test",
        password_hash, operator.id, tenant,
        observer=LocalObserver("viewer.assignment@example.test", password_hash, viewer.id),
    )
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], auth, True)
    payload = {"assignee_id": str(technician), "expected_assignee_id": None, "expected_revision": 0}
    assert_outside = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                                 other_tenant, outside.id)
    with TestClient(create_app(assert_outside)) as client:
        assert client.get(path).status_code == 404
        assert client.get(path, params={"workspace_id": str(tenant)}).status_code == 403
    with TestClient(create_production_app(settings), base_url=origin) as client:
        assert client.get(path).status_code == 403
        assert client.post("/auth/local/login", json={"username": auth.username, "password": password},
                           headers={"Origin": origin}).status_code == 204
        headers = {"Origin": origin, "X-CSRF-Token": client.cookies["__Host-beacon-csrf"]}
        initial = client.get(path).json()
        assert initial["revision"] == 0 and initial["assignee"] is None and initial["can_assign"]
        assert {item["id"] for item in initial["eligible"]} == {str(operator.id), str(technician)}
        assert client.put(path, json=payload, headers={"Origin": origin}).status_code == 403
        for ineligible in (outside.id, viewer.id, blocked, removed):
            response = client.put(path, json={**payload, "assignee_id": str(ineligible)}, headers=headers)
            assert response.status_code == 422
        response = client.put(path, json=payload, headers=headers)
        assert response.status_code == 200
        first = response.json()
        assert first["assignee"] == {"id": str(technician), "label": "tech.assignment",
                                    "is_me": False}
        assert first["history"][0]["actor_label"] == auth.username
        assert first["history"][0]["previous_label"] is None
        assert first["history"][0]["next_label"] == first["assignee"]["label"]
        assert client.put(path, json=payload, headers=headers).status_code == 409
        listing = client.get("/api/findings").json()["items"][0]
        assert listing["assignee"] == first["assignee"] and listing["workflow_state"] == "NEW"
        replacement = {"assignee_id": str(operator.id), "expected_assignee_id": str(technician),
                       "expected_revision": first["revision"]}
        second = client.put(path, json=replacement, headers=headers).json()
        assert second["assignee"]["is_me"]
        assert second["history"][0]["previous_label"] == first["assignee"]["label"]
        my_work = client.get("/api/my-work", params={"limit": 1}).json()
        assert my_work["total"] == 1 and not my_work["has_more"]
        assert my_work["items"][0]["asset_id"] == str(asset)
        assert my_work["items"][0]["assignee"] == second["assignee"]
        assert my_work["items"][0]["last_change_at"] == second["history"][0]["created_at"]
        assert client.get("/api/my-work", params={"offset": 1}).json()["items"] == []
        with owner.begin() as conn:
            conn.execute(update(Finding).where(Finding.asset_id == asset).values(match_state="UNKNOWN"))
        assert client.get("/api/my-work").json()["needs_review"] == 1
        with owner.begin() as conn:
            conn.execute(update(Finding).where(Finding.asset_id == asset).values(match_state="AFFECTED"))
        change_workflow(app, operator, tenant, asset, "fortinet", "FG-IR-26-247", WorkflowChange(
            "INVESTIGATING", "Synthetic investigation", None, listing["latest_revision_sha256"],
            listing["latest_asset_fingerprint"], None, None,
        ))
        events = client.get(path.replace("/assignment", "/workflow")).json()["items"]
        latest_change = client.get("/api/my-work").json()["items"][0]["last_change_at"]
        assert latest_change == events[0]["created_at"]
        # Updating the assessment timestamp is not a recorded work event.
        with owner.begin() as conn:
            conn.execute(
                update(Finding).where(Finding.asset_id == asset).values(evaluated_at=datetime.now(UTC))
            )
        assert client.get("/api/my-work").json()["items"][0]["last_change_at"] == latest_change
        change_workflow(app, operator, tenant, asset, "fortinet", "FG-IR-26-247", WorkflowChange(
            "RESOLVED", "Synthetic resolution", UUID(events[0]["id"]), listing["latest_revision_sha256"],
            listing["latest_asset_fingerprint"], None, None,
        ))
        assert client.get("/api/my-work").json()["total"] == 0
        assert client.get(path).json()["assignee"] == second["assignee"]
        clear = {"assignee_id": None, "expected_assignee_id": str(operator.id),
                 "expected_revision": second["revision"]}
        reverted = client.put(path, json=clear, headers=headers).json()
        assert reverted["assignee"] is None
        assert reverted["history"][0]["next_label"] is None
        assert client.put(path, json=payload, headers=headers).status_code == 409
        assert client.get("/api/my-work").json()["total"] == 0
    with TestClient(create_production_app(settings), base_url=origin) as client:
        assert client.post(
            "/auth/local/login", json={"username": auth.observer.username, "password": password},
            headers={"Origin": origin},
        ).status_code == 204
        headers = {"Origin": origin, "X-CSRF-Token": client.cookies["__Host-beacon-csrf"]}
        response = client.get(path).json()
        assert not response["can_assign"] and not response["eligible"]
        assert client.put(path, json=payload, headers=headers).status_code == 403
        assert client.get("/api/my-work").json()["total"] == 0
    with app.begin() as conn:
        assert conn.scalar(select(func.count()).select_from(FindingAssignmentEvent)) == 0
        assert not conn.scalar(text(
            "SELECT has_table_privilege(current_user, 'finding_assignment_events', 'UPDATE,DELETE,TRUNCATE')"
        ))


def test_batch_assignment_atomic_and_authorized(tenant_context):
    from beacon.finding_assignments import AssignmentTarget, assignment_details, change_assignment_batch

    owner, app, tenant, other_tenant, operator, (colleague, viewer) = tenant_context
    with owner.begin() as conn:
        conn.execute(
            insert(PrincipalGrant).values(tenant_id=tenant, principal_id=colleague.id, role="analyst")
        )
    site = create_site(app, operator, tenant, "Synthetic batch assignments")
    assets = sorted(create_asset(app, operator, tenant, AssetInput(
        site, f"batch-{index}.example", "fortinet", "fortimanager", "7.4.9",
    )) for index in range(2))
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    vendor, advisory = "fortinet", "FG-IR-26-247"
    for asset in assets:
        evaluate_asset(app, operator, tenant, asset, vendor, advisory)
    settings = ApiSettings(
        "development", True, os.environ["BEACON_APP_DATABASE_URL"], tenant, operator.id
    )
    data = {"vendor": vendor, "advisory_id": advisory, "assignee_id": str(colleague.id),
            "items": [{"asset_id": str(asset), "expected_assignee_id": None, "expected_revision": 0}
                      for asset in assets]}
    path = "/api/findings/assignment/batch"
    with TestClient(create_app(settings)) as client:
        stale = {**data, "items": [data["items"][0], {**data["items"][1], "expected_revision": 1}]}
        assert client.post(path, json=stale).status_code == 409
        for asset in assets:
            assert assignment_details(app, None, operator, tenant, (asset, vendor, advisory))["revision"] == 0
        assert client.post(path, json={**data, "items": [data["items"][0]] * 2}).status_code == 422
        result = client.post(path, json=data)
        assert result.status_code == 200
        assert len(result.json()["items"]) == 2
        for asset in assets:
            detail = assignment_details(app, None, operator, tenant, (asset, vendor, advisory))
            assert detail["assignee"]["id"] == colleague.id
            assert detail["revision"] == 1
            assert len(detail["history"]) == 1
        assert client.post(path, json=data).status_code == 409
        assert client.get("/api/account/assignment-notifications").json()["unread"] == 0
    personal = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"],
                           tenant, colleague.id)
    inbox_path = "/api/account/assignment-notifications"
    with TestClient(create_app(personal)) as client:
        inbox = client.get(inbox_path).json()
        assert inbox["unread"] == 2
        assert {item["asset_id"] for item in inbox["items"]} == {str(asset) for asset in assets}
        assert inbox["preference"]["enabled"] is False
        assert all(item["actor"] for item in inbox["items"])
        assert client.get(inbox_path, params={"unread_only": True, "limit": 1}).json()["total"] == 2
        read = client.post(inbox_path + "/read", json={"id": inbox["items"][0]["id"]},
                           params={"unread_only": True}).json()
        assert read["unread"] == 1 and len(read["items"]) == 1 and not read["items"][0]["read"]
        assert client.post(inbox_path + "/read", json={"id": None}).json()["unread"] == 0
        assert client.get(inbox_path, params={"unread_only": True}).json()["items"] == []
        history = client.get(inbox_path, params={"history": True, "limit": 1, "offset": 1}).json()
        assert history["total"] == 2 and history["items"][0]["read"]
    targets = [AssignmentTarget(asset, colleague.id, 1) for asset in assets]
    with pytest.raises(PermissionError):
        change_assignment_batch(app, None, viewer, tenant, vendor, advisory, viewer.id, targets)
    result = change_assignment_batch(app, None, operator, tenant, vendor, advisory, operator.id, targets)
    assert all(detail["assignee"]["is_me"] and detail["revision"] == 2 for detail in result)
    with TestClient(create_app(personal)) as client:
        inbox = client.get(inbox_path).json()
        assert all(not item["available"] and "asset_id" not in item for item in inbox["items"])
        history = client.get(inbox_path, params={"history": True}).json()
        assert all(item["available"] and item["superseded"] and item["actor"] for item in history["items"])
    with owner.begin() as conn:
        conn.execute(text("UPDATE assignment_notices SET created_at=now()-interval '91 days' "
                          "WHERE person=:id"),
                     {"id": colleague.id})
        # A delivery in progress is protected from cleanup until its short lease expires.
        conn.execute(text("UPDATE assignment_notices SET mail_status='RUNNING', "
                          "lease_until=now()+interval '1 minute' "
                          "WHERE id=(SELECT id FROM assignment_notices WHERE person=:id LIMIT 1)"),
                     {"id": colleague.id})
    with TestClient(create_app(personal)) as client:
        history = client.get(inbox_path, params={"history": True}).json()
        assert history["total"] == 0 and history["unread"] == 0
    with owner.begin() as conn:
        assert conn.scalar(text("SELECT public.prune_assignment_notices()")) == 1
        assert conn.scalar(text("SELECT count(*) FROM assignment_notices WHERE person=:id"),
                           {"id": colleague.id}) == 1
        conn.execute(text("UPDATE assignment_notices SET lease_until=now()-interval '1 minute' "
                          "WHERE person=:id"), {"id": colleague.id})
        assert conn.scalar(text("SELECT public.prune_assignment_notices()")) == 1
        assert conn.scalar(text("SELECT count(*) FROM finding_assignment_events WHERE asset_id=:id"),
                           {"id": assets[0]}) == 2


def test_managed_entra_batch_assignment_self_uses_current_verified_session(tenant_context):
    from beacon.finding_assignments import AssignmentTarget, assignment_details, change_assignment_batch
    from beacon.sessions import _digest

    owner, app, tenant, _, operator, _ = tenant_context
    directory, identity_id = uuid4(), uuid4()
    key = "synthetic-session-hmac-key-32-characters"
    state = "synthetic-state-value-1234567890123456"
    identity = EntraIdentity(directory, identity_id, "technician@example.test",
                             "S. Technician", "Synthetic Technician", ("Beacon.Technician",))
    prepared = create_session(app, key)
    begin_oauth(app, key, prepared.cookie, state, "synthetic-nonce-value-123456", "v" * 43, tenant)
    consume_oauth(app, key, prepared.cookie, state)
    signed = complete_login(app, key, prepared.cookie, identity, directory, tenant,
                            managed_app_role="analyst")
    caller = TrustedPrincipal(identity_id, entra_session_hash=_digest(key, signed.cookie))
    site = create_site(app, operator, tenant, "Synthetic Entra assignments")
    asset = create_asset(app, operator, tenant, AssetInput(
        site, "entra-batch.example", "fortinet", "fortimanager", "7.4.9",
    ))
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    vendor, advisory = "fortinet", "FG-IR-26-247"
    evaluate_asset(app, operator, tenant, asset, vendor, advisory)
    details = assignment_details(app, None, caller, tenant, (asset, vendor, advisory), directory=directory)
    assert {"id": identity_id, "label": "Synthetic Technician"} in details["eligible"]
    items = change_assignment_batch(app, None, caller, tenant, vendor, advisory, identity_id,
                                    [AssignmentTarget(asset, None, 0)], directory=directory)
    assert items[0]["assignee"]["is_me"]
    assert items[0]["history"][0]["actor_label"] == "Synthetic Technician"
    registration = uuid4()
    with app.begin() as conn:
        conn.execute(text("SELECT public.bind_entra_advisory(:d,:p,:r,:s)"),
                     {"d": directory, "p": identity_id, "r": registration, "s": caller.entra_session_hash})
    # The target can be assigned while signed out; actual read permission still requires current login.
    revoke_session(app, key, signed.cookie)
    with pytest.raises(PermissionError):
        change_assignment_batch(app, None, caller, tenant, vendor, advisory, identity_id,
                                [AssignmentTarget(asset, identity_id, 1)], directory=directory)
    change_assignment_batch(app, None, operator, tenant, vendor, advisory, operator.id,
                            [AssignmentTarget(asset, identity_id, 1)], directory=directory,
                            registration=registration)
    change_assignment_batch(app, None, operator, tenant, vendor, advisory, identity_id,
                            [AssignmentTarget(asset, operator.id, 2)], directory=directory,
                            registration=registration)
    from beacon.assignment_notifications import inbox
    recipient = {"person": identity_id, "directory": directory, "registration": registration}
    with app.begin() as conn:
        notice = inbox(conn, caller, recipient)
        assert notice["unread"] == 1 and not notice["items"][0]["available"]
        assert "asset_id" not in notice["items"][0]
        assert inbox(conn, caller, {**recipient, "registration": uuid4()})["unread"] == 0
    prepared = create_session(app, key)
    begin_oauth(app, key, prepared.cookie, state, "synthetic-nonce-value-123456", "v" * 43, tenant)
    consume_oauth(app, key, prepared.cookie, state)
    signed = complete_login(app, key, prepared.cookie, identity, directory, tenant,
                            managed_app_role="analyst")
    caller = TrustedPrincipal(identity_id, entra_session_hash=_digest(key, signed.cookie))
    with app.begin() as conn:
        notice = inbox(conn, caller, recipient)
        assert notice["items"][0]["available"] and notice["items"][0]["asset_id"] == asset


def test_two_finding_claims_require_the_same_starting_revision(tenant_context):
    from concurrent.futures import ThreadPoolExecutor

    from beacon.finding_assignments import AssignmentConflict, assignment_details, change_assignment

    owner, app, tenant, _, first, (second, _) = tenant_context
    with owner.begin() as conn:
        conn.execute(insert(PrincipalGrant).values(tenant_id=tenant, principal_id=second.id, role="analyst"))
    site = create_site(app, first, tenant, "Concurrent Claim Site")
    asset = create_asset(
        app, first, tenant, AssetInput(site, "race.example", "fortinet", "fortimanager", "7.4.9")
    )
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    key = asset, "fortinet", "FG-IR-26-247"
    evaluate_asset(app, first, tenant, *key)

    def claim(actor):
        try:
            return change_assignment(app, None, actor, tenant, key, actor.id, None, 0)
        except AssignmentConflict:
            return None

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(claim, (first, second)))
    assert sum(result is not None for result in results) == 1
    details = assignment_details(app, None, first, tenant, key)
    assert details["revision"] == 1
    assert len(details["history"]) == 1


def test_assignment_to_offline_verified_entra_colleagues(tenant_context):
    from beacon.db import EntraAssignmentProfile
    from beacon.finding_assignments import assignment_details, change_assignment

    owner, app, tenant, other_tenant, operator, (outside, _) = tenant_context
    first, second, known_by_handle = uuid4(), uuid4(), uuid4()
    with owner.begin() as conn:
        conn.execute(insert(PrincipalGrant), [
            {"tenant_id": tenant, "principal_id": candidate, "role": "analyst"}
            for candidate in (first, second, known_by_handle)
        ])
    entra_tenant = uuid4()
    session_key = "synthetic-session-hmac-key-32-characters"
    auth = OidcSettings(entra_tenant, uuid4(), "https://assignment.example",
                        "synthetic-oauth-secret-32-characters", session_key)
    login_ids = [
        EntraIdentity(entra_tenant, operator.id, "operator@example.test", "A. Manager", "Alex Manager"),
        EntraIdentity(entra_tenant, first, "first@example.test", "S. Colleague", "Sam Colleague"),
        EntraIdentity(entra_tenant, second, "second@example.test", "S. Colleague", "Sam Colleague"),
        EntraIdentity(entra_tenant, known_by_handle, "handle@example.test"),
        EntraIdentity(uuid4(), outside.id, "outsider@example.test", "O. Outside", "Other Outside"),
    ]
    state = "synthetic-state-value-1234567890123456"
    for identity in login_ids:
        workspace = other_tenant if identity.principal_id == outside.id else tenant
        prepared = create_session(app, session_key)
        begin_oauth(
            app, session_key, prepared.cookie, state, "synthetic-nonce-value-123456", "v" * 43, workspace
        )
        consume_oauth(app, session_key, prepared.cookie, state)
        session = complete_login(app, session_key, prepared.cookie, identity, identity.tenant_id, workspace)
        revoke_session(app, session_key, session.cookie)
    with app.begin() as conn:
        assert conn.scalar(select(func.count()).select_from(EntraAssignmentProfile)) == 0
    site = create_site(app, operator, tenant, "Offline assignment site")
    asset = create_asset(
        app, operator, tenant, AssetInput(site, "offline.example", "fortinet", "fortimanager", "7.4.9")
    )
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    key = asset, "fortinet", "FG-IR-26-247"
    evaluate_asset(app, operator, tenant, *key)
    details = assignment_details(app, auth, operator, tenant, key)
    eligible = {entry["id"]: entry for entry in details["eligible"]}
    assert eligible[first] == {"id": first, "label": "Sam Colleague", "secondary": "first@example.test"}
    assert eligible[second] == {"id": second, "label": "Sam Colleague", "secondary": "second@example.test"}
    assert eligible[known_by_handle] == {"id": known_by_handle, "label": "handle@example.test"}
    assert outside.id not in eligible
    result = change_assignment(app, auth, operator, tenant, key, first, None, 0)
    assert result["assignee"] == {"id": first, "label": "Sam Colleague", "is_me": False}
    assert result["history"][0]["actor_label"] == "Alex Manager"
    with owner.begin() as conn:
        conn.execute(delete(PrincipalGrant).where(
            PrincipalGrant.tenant_id == tenant, PrincipalGrant.principal_id == second,
        ))
    eligible = assignment_details(app, auth, operator, tenant, key)["eligible"]
    assert second not in {entry["id"] for entry in eligible}
    with pytest.raises(ValueError, match="not eligible"):
        change_assignment(app, auth, operator, tenant, key, second, first, 1)


def test_local_login_saturation_is_shared_but_does_not_lock_the_account(tenant_context, monkeypatch):
    from beacon import local_auth_api, local_login_admission

    owner, _, workspace, _, principal, _ = tenant_context
    origin = "https://beacon.example"
    key = "synthetic-login-throttle-key-32-characters"
    password = "synthetic-operator-password-123"
    settings = ProductionApiSettings(
        "production", os.environ["BEACON_APP_DATABASE_URL"],
        LocalAuthSettings(origin, key, "operator", hash_password(password), principal.id, workspace), True,
    )
    monkeypatch.setitem(local_login_admission._CAPS, "login", (2, 4, 8))
    # Freeze the database window in this synthetic test so crossing a minute
    # boundary does not change expectations.
    monkeypatch.setattr(local_login_admission, "_WINDOW", text("SELECT 12345"))
    actual_verify = local_auth_api.verify_password
    hashes = []

    def spy(password, encoded):
        hashes.append(encoded)
        return actual_verify(password, encoded)

    monkeypatch.setattr(local_auth_api, "verify_password", spy)

    def post(client, username, supplied, forwarded):
        return client.post("/auth/local/login", json={"username": username, "password": supplied},
                           headers={"Origin": origin, "X-Forwarded-For": forwarded})

    with (
        TestClient(create_production_app(settings), base_url=origin, client=("192.0.2.1", 1)) as same_a,
        TestClient(create_production_app(settings), base_url=origin, client=("192.0.2.1", 2)) as same_b,
        TestClient(create_production_app(settings), base_url=origin, client=("192.0.2.2", 1)) as other,
    ):
        unknown = post(same_a, "unknown", "incorrect", "203.0.113.1")
        wrong = post(same_a, "operator", "incorrect", "203.0.113.1")
        assert unknown.status_code == wrong.status_code == 401
        assert unknown.json() == wrong.json() == {"error": {"code": "LOGIN_FAILED"}}
        assert len(hashes) == 2 and hashes[0] != hashes[1]  # Dummy verification ran.
        assert post(same_b, "OPERATOR", "incorrect", "203.0.113.2").status_code == 401
        assert len(hashes) == 3
        assert post(same_a, "operator", password, "203.0.113.3").status_code == 401
        assert len(hashes) == 3  # Source port and untrusted forwarding header do not reset pair cap.
        assert post(other, "operator", password, "203.0.113.1").status_code == 204
        assert post(same_b, "unknown-2", "incorrect", "203.0.113.2").status_code == 401
        assert len(hashes) == 5
        assert post(same_a, "unknown-3", "incorrect", "203.0.113.3").status_code == 401
        assert len(hashes) == 5  # Source cap catches rotating names.

        with owner.begin() as connection:
            connection.execute(text("UPDATE local_login_rate_windows SET window_id = window_id - 1"))
        assert post(same_a, "operator", password, "203.0.113.3").status_code == 204


def test_local_login_global_and_change_budgets_are_independent(tenant_context, monkeypatch):
    from beacon import local_login_admission as admission

    _, app, _, _, _, _ = tenant_context
    key = "synthetic-login-throttle-key-32-characters"
    monkeypatch.setitem(admission._CAPS, "login", (1, 2, 2))
    monkeypatch.setattr(admission, "_WINDOW", text("SELECT 12345"))
    assert admission.admit(app, key, "account-a", "2001:db8:0:1::1", change=False)
    assert not admission.admit(app, key, "account-a", "2001:db8:0:1::2", change=False)
    assert admission.admit(app, key, "account-b", "192.0.2.2", change=False)
    assert not admission.admit(app, key, "account-c", "192.0.2.3", change=False)
    assert admission.admit(app, key, "account-c", "192.0.2.3", change=True)

    with app.begin() as a, app.begin() as b, app.begin() as c, app.begin() as d:
        assert admission.reserve_hash_lane(a, change=False)
        assert admission.reserve_hash_lane(b, change=False)
        assert admission.reserve_hash_lane(c, change=False)
        assert not admission.reserve_hash_lane(d, change=False)
        assert admission.reserve_hash_lane(d, change=True)
    with app.begin() as e:
        assert admission.reserve_hash_lane(e, change=False)


def test_user_teams_are_metadata_and_preserve_membership_on_rename(tenant_context, monkeypatch):
    from dataclasses import replace

    from beacon.db import ManagedLocalAccount, UserTeamMembership
    from beacon.entra_assignment_profiles import record_verified_profile
    from beacon.entra_settings import EntraStore
    from beacon.sessions import COOKIE_NAME, complete_local_login
    from beacon.user_teams import list_user_teams, set_user_team

    owner, app, first, second, operator, (_, viewer) = tenant_context
    origin = "https://teams-membership.example.test"
    key = "synthetic-team-memberships-session-key"
    config = LocalAuthSettings(origin, key, "synthetic-operator",
                               hash_password("synthetic-operator-password"), operator.id, first,
                               observer=LocalObserver("synthetic-viewer",
                                                      hash_password("synthetic-viewer-password"), viewer.id))
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], config, True)
    member, directory, entra_member = uuid4(), uuid4(), uuid4()
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(
            insert(ManagedLocalAccount).values(
                principal_id=member,
                username="team-member",
                password_hash=config.password_hash,
                roles=["technician"],
            )
        )
    with TestClient(create_production_app(settings), base_url=origin) as browser:
        session = complete_local_login(app, key, operator.id, first)
        browser.cookies.set(COOKIE_NAME, session.cookie)
        headers = {"Origin": origin, "X-CSRF-Token": session.csrf}
        accounts = {row["username"]: row for row in browser.get("/api/system/accounts").json()["items"]}
        assert accounts["synthetic-operator"]["built_in_admin"] is True
        assert accounts["synthetic-viewer"]["built_in_admin"] is False
        assert "built_in_admin" not in accounts["team-member"]
        path = "/api/system/team-memberships"
        team_path = "/api/settings/teams"
        assert browser.post(team_path, headers=headers, json={"name": "Network team"}).status_code == 201
        payload = {"provider": "local", "expected_team": None, "team": "Network team"}
        assert browser.put(f"{path}/{member}", json=payload).status_code == 403
        assert browser.put(f"{path}/{uuid4()}", headers=headers, json=payload).status_code == 404
        assert (
            browser.put(
                f"{path}/{member}", headers=headers, json={**payload, "team": "No such team"}
            ).status_code
            == 422
        )
        result = browser.put(f"{path}/{member}", headers=headers, json=payload)
        assert result.status_code == 204, result.text
        assert browser.put(f"{path}/{member}", headers=headers, json=payload).status_code == 409
        result = browser.get(path)
        assert result.status_code == 200
        assert {
            "provider": "local",
            "id": str(member),
            "name": "team-member",
            "team": "Network team",
        } in result.json()["items"]
        assert (
            browser.request(
                "DELETE",
                team_path,
                headers=headers,
                json={"name": "Network team", "confirmation": "Network team"},
            ).status_code
            == 409
        )
        assert (
            browser.patch(
                team_path, headers=headers, json={"name": "Network team", "new_name": "Core team"}
            ).status_code
            == 200
        )
        assert browser.get(path).json()["teams"] == ["Core team"]
        assert (
            next(row for row in browser.get(path).json()["items"] if row["id"] == str(member))["team"]
            == "Core team"
        )
        with app.begin() as conn:
            record_verified_profile(
                conn,
                EntraIdentity(
                    directory,
                    entra_member,
                    "colleague@example.test",
                    "C. Colleague",
                    "Synthetic Colleague",
                    ("Beacon.Technician",),
                ),
            )
            set_user_team(conn, config, operator, directory, "entra", entra_member, None, "Core team")
            assert any(row["id"] == entra_member and row["team"] == "Core team"
                       for row in list_user_teams(conn, config, directory)["items"])
            assert all(row["id"] != entra_member for row in list_user_teams(conn, config, uuid4())["items"])
            set_user_team(conn, config, operator, directory, "entra", entra_member, "Core team", None)
        assert (
            browser.put(
                f"{path}/{member}",
                headers=headers,
                json={**payload, "team": None, "expected_team": "Core team"},
            ).status_code
            == 204
        )
        assert browser.request("DELETE", team_path, headers=headers,
                               json={"name": "Core team", "confirmation": "Core team"}).status_code == 204
        assert (
            browser.put(
                f"{path}/{member}", headers=headers, json={**payload, "provider": "entra"}
            ).status_code
            == 404
        )
        with owner.begin() as conn:
            assert conn.scalar(
                select(ManagedLocalAccount.roles).where(ManagedLocalAccount.principal_id == member)
            ) == ["technician"]
            assert conn.scalar(select(func.count()).select_from(UserTeamMembership)) == 0
            assert (
                conn.scalar(
                    select(func.count())
                    .select_from(AuditEvent)
                    .where(AuditEvent.action == "ACCOUNT_TEAM_CHANGED")
                )
                == 4
            )
        original_read = EntraStore.read
        with monkeypatch.context() as patch:
            patch.setattr(
                EntraStore, "read", lambda store: replace(original_read(store), pinned_tenant_id=directory)
            )
            log = browser.get("/api/audit", params={"action": "ACCOUNT_TEAM_CHANGED"}).json()["items"]
            assert len(log) == 4
            assert {row["record_label"] for row in log} == {"team-member", "Synthetic Colleague"}
            assert all(row["actor_label"] == "synthetic-operator" for row in log)
        viewer_session = complete_local_login(app, key, viewer.id, first)
        browser.cookies.set(COOKIE_NAME, viewer_session.cookie)
        assert browser.get(path).status_code == 403


def test_microsoft_account_comment_and_last_verified_role(tenant_context, monkeypatch):
    from dataclasses import replace

    from beacon.entra_assignment_profiles import record_verified_profile
    from beacon.entra_settings import EntraStore
    from beacon.sessions import COOKIE_NAME, complete_local_login
    from beacon.user_teams import list_user_teams

    owner, app, tenant, _, operator, (_, viewer) = tenant_context
    origin = "https://entra-metadata.example.test"
    key = "synthetic-entra-metadata-session-key"
    auth = LocalAuthSettings(origin, key, "synthetic-operator", hash_password("synthetic-operator-password"),
                             operator.id, tenant,
                             observer=LocalObserver(
                                 "synthetic-viewer", hash_password("synthetic-viewer-password"), viewer.id,
                             ))
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], auth, True)
    directory, member = uuid4(), uuid4()
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
    def identity(role):
        return EntraIdentity(directory, member, "synthetic@example.test", "S. Technician",
                             "Synthetic Technician", (role,))
    # Existing verified profile has no historic role recorded, even if a token claim was retained.
    with app.begin() as conn:
        record_verified_profile(conn, identity("Beacon.Operator"))
        row = next(row for row in list_user_teams(conn, auth, directory)["items"] if row["id"] == member)
        assert row["last_verified_role"] is None and row["comment"] is None
    original_read = EntraStore.read
    monkeypatch.setattr(EntraStore, "read",
                        lambda store: replace(original_read(store), pinned_tenant_id=directory))

    def signin(app_role, effective):
        prepared = create_session(app, key)
        state = "synthetic-state-value-1234567890123456"
        begin_oauth(app, key, prepared.cookie, state, "synthetic-nonce-value-123456", "v" * 43, tenant)
        consume_oauth(app, key, prepared.cookie, state)
        tokens = complete_login(app, key, prepared.cookie, identity(app_role), directory, tenant,
                                managed_app_role=effective)
        revoke_session(app, key, tokens.cookie)

    signin("Beacon.Technician", "analyst")
    with TestClient(create_production_app(settings), base_url=origin) as browser:
        local = complete_local_login(app, key, operator.id, tenant)
        browser.cookies.set(COOKIE_NAME, local.cookie)
        headers = {"Origin": origin, "X-CSRF-Token": local.csrf}
        path = f"/api/system/microsoft-accounts/{member}/comment"
        def profile():
            result = browser.get("/api/system/team-memberships")
            assert result.status_code == 200
            return next(row for row in result.json()["items"] if row["id"] == str(member))
        assert profile()["last_verified_role"] == "analyst"
        assert profile()["comment"] is None
        payload = {"expected_comment": None, "comment": "Synthetic note"}
        assert browser.put(path, json=payload).status_code == 403
        assert browser.put(path, headers=headers, json={**payload, "last_verified_role": "admin"}
                           ).status_code == 422
        assert browser.put(path, headers=headers, json={**payload, "comment": "A" * 81}).status_code == 422
        assert browser.put(path, headers=headers, json={**payload, "comment": "A\nB"}).status_code == 422
        assert browser.put(path, headers=headers, json=payload).status_code == 204
        assert browser.put(path, headers=headers, json=payload).status_code == 409
        assert profile()["comment"] == "Synthetic note" and profile()["last_verified_role"] == "analyst"
        signin("Beacon.Viewer", "viewer")
        assert profile()["last_verified_role"] == "viewer" and profile()["comment"] == "Synthetic note"
        with owner.begin() as conn:
            assert conn.scalar(select(func.count()).select_from(AuditEvent).where(
                AuditEvent.action == "ACCOUNT_EDITED", AuditEvent.object_id == member,
            )) == 1
        with monkeypatch.context() as patch:
            patch.setattr(EntraStore, "read",
                          lambda store: replace(original_read(store), pinned_tenant_id=uuid4()))
            assert (
                browser.put(
                    path, headers=headers, json={"expected_comment": "Synthetic note", "comment": None}
                ).status_code
                == 404
            )
        viewer_session = complete_local_login(app, key, viewer.id, tenant)
        browser.cookies.set(COOKIE_NAME, viewer_session.cookie)
        assert browser.put(path, headers={"Origin": origin, "X-CSRF-Token": viewer_session.csrf},
                           json={"expected_comment": "Synthetic note", "comment": None}).status_code == 403

@pytest.mark.parametrize(("app_role", "role", "allowed"), [
    ("Beacon.Operator", "admin", True),
    ("Beacon.Technician", "analyst", True),
    ("Beacon.Viewer", "viewer", False),
])
def test_managed_entra_csv_import_capabilities_and_writes(
    tenant_context, monkeypatch, app_role, role, allowed
):
    from beacon.entra_settings import EntraRegistration, EntraState, EntraStore
    from beacon.entra_setup_http import ACTIVATION_COOKIE
    from beacon.sessions import _digest, complete_local_login

    owner, app, tenant, _, operator, (_, viewer) = tenant_context
    origin = "https://csv-entra.example.test"
    key = "synthetic-entra-csv-session-key-32"
    auth = LocalAuthSettings(
        origin, key, "synthetic-operator", hash_password("synthetic-operator-password"), operator.id, tenant,
        observer=LocalObserver("synthetic-viewer", hash_password("synthetic-viewer-password"), viewer.id),
    )
    directory, activation, member = uuid4(), uuid4(), uuid4()
    registration = EntraRegistration(uuid4(), directory, uuid4(), "synthetic-not-an-actual-secret-32")
    state = EntraState(active=registration, pinned_tenant_id=directory, activation_id=activation)
    monkeypatch.setattr(EntraStore, "read", lambda store: state)
    settings = ProductionApiSettings("production", os.environ["BEACON_APP_DATABASE_URL"], auth, True)
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role="admin"))
        conn.execute(update(Tenant).where(Tenant.id == tenant).values(customer_code="CSVLAB"))
    site = create_site(app, operator, tenant, "CSV Lab")
    identity = EntraIdentity(
        directory, member, "synthetic@example.test", "S. User", "Synthetic User", (app_role,)
    )
    prepared = create_session(app, key)
    oauth_state = "synthetic-state-value-1234567890123456"
    begin_oauth(app, key, prepared.cookie, oauth_state, "synthetic-nonce-value-123456", "v" * 43, tenant)
    consume_oauth(app, key, prepared.cookie, oauth_state)
    session = complete_login(app, key, prepared.cookie, identity, directory, tenant, managed_app_role=role)
    cap = "/api/assets/import/capabilities"
    directory_preview = "/api/assets/import/directory/preview"
    directory_commit = "/api/assets/import/directory/commit"
    raw = csv_rows(site, "synthetic-single.example.test")
    directory_csv = (
        "customer_code,customer_cmdb_id,customer_name,site_name,hostname,vendor,product,version,model,external_id\n"
        "CSVLAB,,Synthetic Customer A,CSV Lab,synthetic-directory.example.test,"
        "fortinet,fortios,7.4.13,FortiGate 70G,S1\n"
    )
    with TestClient(create_production_app(settings), base_url=origin) as browser:
        browser.cookies.set(COOKIE_NAME, session.cookie)
        assert browser.get(cap).status_code == 403
        browser.cookies.set(ACTIVATION_COOKIE, _digest(key, f"entra-active:{activation}:{session.cookie}"))
        headers = {"Origin": origin, "X-CSRF-Token": session.csrf}
        response = browser.get(cap)
        assert response.status_code == 200
        assert response.json() == {"single_customer": allowed, "directory": allowed}
        single = browser.post("/api/assets/import/preview", content=raw, headers=headers)
        preview = browser.post(directory_preview, json={"csv": directory_csv}, headers=headers)
        if not allowed:
            assert single.status_code == preview.status_code == 403
            assert browser.post("/api/assets/import/commit", content=raw, headers={
                **headers, "X-Preview-SHA256": "0" * 64,
            }).status_code == 403
            assert browser.post(directory_commit, json={"csv": directory_csv, "sha256": "0" * 64},
                                headers=headers).status_code == 403
        else:
            assert single.status_code == 200, single.text
            assert single.json()["valid_count"] == 1
            reply = browser.post("/api/assets/import/commit", content=raw, headers={
                **headers, "X-Preview-SHA256": single.json()["sha256"],
            })
            assert reply.status_code == 200, reply.text
            assert reply.json()["imported_count"] == 1
            assert preview.status_code == 200, preview.text
            assert preview.json()["rows"][0]["issue"] is None, preview.text
            reply = browser.post(
                directory_commit,
                json={"csv": directory_csv, "sha256": preview.json()["sha256"]},
                headers=headers,
            )
            assert reply.status_code == 200, reply.text
            assert reply.json()["imported_count"] == 1
        local = complete_local_login(app, key, operator.id, tenant)
        browser.cookies.set(COOKIE_NAME, local.cookie)
        assert browser.get(cap).json() == {"single_customer": True, "directory": True}
        observer = complete_local_login(app, key, viewer.id, tenant)
        browser.cookies.set(COOKIE_NAME, observer.cookie)
        assert browser.get(cap).json() == {"single_customer": False, "directory": False}


def test_advisory_report_fortinet_minimum_and_exact_installed_versions(tenant_context):
    from beacon.internal_advisory_report import internal_advisory_report

    owner, app, tenant, _, operator, _ = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    advisory = "FG-IR-26-247"
    site = create_site(app, operator, tenant, "Synthetic lab")
    for i, version in enumerate(("7.4.9", "7.4.9", "7.4.10")):
        asset = create_asset(app, operator, tenant, AssetInput(
            site, f"report-group-{i}.example", "fortinet", "fortimanager", version,
        ))
        evaluate_asset(app, operator, tenant, asset, "fortinet", advisory)
    report = internal_advisory_report(app, operator, "fortinet", advisory)
    assert report["remediation_targets"] == [
        {"product": "FortiManager", "installed_version": "7.4.9", "count": 2, "fix": "7.4.12"},
        {"product": "FortiManager", "installed_version": "7.4.10", "count": 1, "fix": "7.4.12"},
    ]
    assert report["counts"]["unresolved"] == 3
    assert "FortiManager 7.4.9: 2" in report["summary"]
    scoped = internal_advisory_report(app, operator, "fortinet", advisory, customer_id=tenant)
    assert scoped["remediation_targets"] == report["remediation_targets"]
    assert "FortiManager 7.4.10: 1" in scoped["summary"]
    unknown_advisory = "FG-IR-26-9942"
    source = json.loads(CSAF_RAW)
    source["document"]["tracking"]["id"] = unknown_advisory
    source["vulnerabilities"][2]["remediations"][0]["details"] = "Review vendor guidance"
    import_csaf(owner, json.dumps(source).encode(),
                CSAF_URL.replace(advisory.lower(), unknown_advisory.lower()))
    for row in list_findings(app, operator, tenant, advisory_id=advisory):
        evaluate_asset(app, operator, tenant, row["asset_id"], "fortinet", unknown_advisory)
    unknown = internal_advisory_report(app, operator, "fortinet", unknown_advisory)
    assert unknown["counts"]["unresolved"] == 3
    assert {group["fix"] for group in unknown["remediation_targets"]} == {"Not confirmed"}


def test_security_settings_and_shared_password_backoff(tenant_context):
    from concurrent.futures import ThreadPoolExecutor

    owner, _, workspace, _, principal, (_, viewer) = tenant_context
    origin = "https://beacon.example"
    password = "synthetic-operator-password-123"
    with owner.begin() as conn:
        conn.execute(text("INSERT INTO msp_grants(principal_id, role) VALUES (:id,'admin')"),
                     {"id": principal.id})
    settings = ProductionApiSettings(
        "production", os.environ["BEACON_APP_DATABASE_URL"],
        LocalAuthSettings(origin, "synthetic-login-throttle-key-32-characters", "operator",
                          hash_password(password), principal.id, workspace,
                          observer=LocalObserver("reader", hash_password(password), viewer.id)), True,
    )
    path = "/api/settings/security"

    def login(client, secret, name="operator"):
        return client.post("/auth/local/login", json={"username": name, "password": secret},
                           headers={"Origin": origin})

    def state():
        with owner.connect() as conn:
            return conn.execute(text("""
                SELECT failures, locked_until FROM local_login_attempts WHERE username='operator'
            """)).one()

    try:
        with (
            TestClient(create_production_app(settings), base_url=origin, client=("192.0.2.1", 1)) as a,
            TestClient(create_production_app(settings), base_url=origin, client=("198.51.100.2", 1)) as b,
        ):
            assert login(a, password).status_code == 204
            assert login(b, password, "reader").status_code == 204
            assert b.get(path).status_code == 403
            assert a.get(path).json() == dict(failed_attempts=5, initial_seconds=60, maximum_minutes=15)
            policy = dict(failed_attempts=3, initial_seconds=45, maximum_minutes=1)
            assert a.put(path, json=policy).status_code == 403
            for client in (b, a):
                headers = {"Origin": origin, "X-CSRF-Token": client.cookies["__Host-beacon-csrf"]}
                if client is b:
                    assert client.put(path, json=policy, headers=headers).status_code == 403
            assert a.put(path, json=policy | {"failed_attempts": 1}, headers=headers).status_code == 422
            assert a.put(path, json=policy, headers=headers).json() == policy
            assert login(a, "wrong", "unknown").status_code == 401
            assert login(a, "wrong").status_code == 401
            assert login(b, "wrong").status_code == 401
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda client: login(client, "wrong"), [a, b]))
            assert all(response.status_code == 401 for response in results)
            locked = state()
            assert locked.failures == 3 and locked.locked_until
            assert login(b, password).json() == {"error": {"code": "LOGIN_FAILED"}}
            assert state() == locked
            with owner.begin() as conn:
                assert conn.scalar(text("SELECT count(*) FROM local_login_attempts")) == 2
                assert conn.scalar(text("SELECT count(*) FROM audit_events "
                                        "WHERE action='LOGIN_POLICY_CHANGED'")) == 1
                conn.execute(text("UPDATE local_login_attempts SET locked_until=now()"))
            assert login(a, "wrong").status_code == 401
            assert state().failures == 4
            with owner.begin() as conn:
                assert conn.scalar(text("SELECT locked_until BETWEEN now()+interval '55 seconds' "
                                        "AND now()+interval '61 seconds' FROM local_login_attempts "
                                        "WHERE username='operator'"))
                conn.execute(text("UPDATE local_login_attempts SET locked_until=now()"))
            assert login(b, password).status_code == 204
            assert state() == (0, None)
    finally:
        with owner.begin() as conn:
            conn.execute(text("UPDATE local_login_policy SET failed_attempts=5, "
                              "initial_seconds=60, maximum_minutes=15"))


def test_assessed_model_advisory_scope(tenant_context):
    from beacon.advisory_status import CatalogIndices, advisory_status

    owner, app, a, b, local, (foreign, viewer) = tenant_context
    import_csaf(owner, CSAF_RAW, CSAF_URL)
    models = [(a, local, "Model-One", "7.4.9", "East"),
              (a, local, "Model-Two", "7.4.9", "West"),
              (b, foreign, "Model-Private", "7.4.9", "East")]
    for tenant, principal, model, version, team in models:
        site = create_site(app, principal, tenant, model)
        asset = create_asset(app, principal, tenant, AssetInput(
            site, model, "fortinet", "fortimanager", version, model=model,
        ))
        evaluate_asset(app, principal, tenant, asset, "fortinet", "FG-IR-26-247")
        with owner.begin() as conn:
            conn.execute(update(Asset).where(Asset.id == asset).values(responsible_team=team))
    first = ("fortinet", "fortimanager", "Model-One")
    second = ("fortinet", "fortimanager", "Model-Two")
    hidden = ("fortinet", "fortimanager", "Model-Private")
    all_status = advisory_status(app, viewer, None, CatalogIndices())
    assert all_status["assessed_models"] == [first, second]
    assert all_status["items"][0]["open_decisions"] == 2
    scoped = advisory_status(app, viewer, "East", CatalogIndices(), models=(first,))
    assert scoped["items"][0]["open_decisions"] == 1
    assert advisory_status(app, viewer, "East", CatalogIndices(), models=(second,))["items"] == []
    assert advisory_status(app, viewer, None, CatalogIndices(), models=(hidden,))["items"] == []
    assert advisory_status(app, foreign, None, CatalogIndices())["assessed_models"] == [hidden]
    conf = ApiSettings("development", True, os.environ["BEACON_APP_DATABASE_URL"], a, viewer.id)
    with TestClient(create_app(conf)) as client:
        path = "/api/msp/advisory-status"
        assert client.get(path, params={"assessed_models": json.dumps(first)}).json()["items"][0][
            "open_decisions"] == 1
        assert client.get(path, params={"assessed_models": json.dumps(hidden)}).json()["items"] == []
        assert client.get(path, params={"assessed_models": "invalid"}).status_code == 422
        assert client.get(path, params=[("assessed_models", json.dumps(first))] * 51).status_code == 422
        assert client.get(path, params={"assessed_models": json.dumps(first),
                                        "workspace_id": b}).status_code == 403
        # A later inventory observation retains the selected model but changes its
        # assessment to pending recheck instead of inferring no exposure.
        with owner.begin() as conn:
            conn.execute(update(Asset).where(Asset.tenant_id == a, Asset.model == first[2])
                         .values(version="7.4.10"))
        recheck = client.get(path, params={"assessed_models": json.dumps(first)}).json()["items"][0]
        assert recheck["pending_recheck"] == 1 and recheck["open_decisions"] == 0
