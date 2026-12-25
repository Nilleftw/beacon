"""Report projections use the same current evidence and per-customer authorization."""
# Fixture is shared with the existing isolation tests.
# ruff: noqa: F811
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text, update
from test_tenant_isolation import tenant_context  # noqa: F401

from fortiwatch.api import ApiSettings, create_app
from fortiwatch.db import Asset
from fortiwatch.inventory import AssetInput, create_asset, create_site
from fortiwatch.jobs import process_one
from fortiwatch.kev import KEV_URL
from fortiwatch.kev_db import import_kev
from fortiwatch.msrc import log, store

pytestmark = pytest.mark.integration


def test_windows_report_authorized_scope_kev_fixes_stale_and_customer_aggregation(tenant_context):
    owner, app, first, second, operator, (other, viewer) = tenant_context
    cve = "CVE-2025-99993"
    month = "2025-Mar"
    product = "11923"
    record = {
        "month": month, "cve": cve, "title": "Synthetic Windows advisory <test>",
        "components": ["Windows Kernel"], "published": "2025-03-11T00:00:00",
        "updated": "2025-03-12T00:00:00", "revision": "1",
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
    catalog = json.loads((Path(__file__).parent.parent / "fixtures/cisa-kev-mini.json").read_bytes())
    catalog["vulnerabilities"][0]["cveID"] = cve
    import_kev(owner, json.dumps(catalog).encode(), KEV_URL)
    site = create_site(app, operator, first, "Synthetic Windows Report")
    private_site = create_site(app, other, second, "Private Site")
    create_asset(app, operator, first, AssetInput(
        site, "older.example", "microsoft", product, "20348.100", "x64 LTSC", "Standard",
    ))
    fixed = create_asset(app, operator, first, AssetInput(
        site, "fixed.example", "microsoft", product, "20348.200", "x64 LTSC", "Standard",
    ))
    create_asset(app, operator, first, AssetInput(
        site, "network.example", "fortinet", "fortimanager", "7.4.3",
    ))
    create_asset(app, other, second, AssetInput(
        private_site, "private-other.example", "microsoft", product, "20348.100", "x64 LTSC", "Standard",
    ))
    for _ in range(2):
        assert process_one(app, operator, first)["status"] == "DONE"

    # Unassessed same-product assets must not vanish from the scope.
    unassessed = create_asset(app, operator, first, AssetInput(
        site, "unassessed.example", "microsoft", product, "20348.100", "x64 LTSC", "Standard",
    ))

    def call(principal, path, *, area="servers"):
        settings = ApiSettings("development", True, os.environ["FORTIWATCH_APP_DATABASE_URL"],
                               first, principal.id)
        with TestClient(create_app(settings)) as client:
            return client.get(path, params={"vendor": "microsoft", "advisory_id": cve, "area": area})

    internal = "/api/internal-advisory-report"
    customer = f"/api/customers/{first}/advisory-response"
    assert call(viewer, internal).status_code == 403
    assert call(operator, internal, area="network").status_code == 422
    assert call(operator, f"/api/customers/{second}/advisory-response").status_code == 403
    response = call(operator, internal)
    assert response.status_code == 200, response.text
    report = response.json()
    items = {row["device"]: row for row in report["rows"]}
    assert set(items) == {"older.example", "fixed.example", "unassessed.example"}
    assert report["vendor"] == "microsoft"
    assert report["published"] == "2025-03-11" and report["updated"] == "2025-03-12"
    assert report["cves"] == [cve] and report["source_url"].endswith(cve)
    assert report["kev_matches"] == [cve] and report["kev_released_at"]
    assert report["counts"]["fixed"] == 1 and report["counts"]["unassessed"] == 1
    assert report["counts"]["affected_firmware"] == 1
    assert "Review patch plans for 1 device with a confirmed fix." in report["next_steps"]
    assert items["older.example"]["fix"] == "KB9999999 (build 20348.200)"
    assert items["fixed.example"]["status"] == "Fixed"
    assert items["fixed.example"]["assessment"] == "Patch covered"
    assert items["fixed.example"]["fix"] == "KB9999999 (build 20348.200)"
    assert items["unassessed.example"]["fix"] == "Not confirmed"
    assert "private-other.example" not in response.text and "network.example" not in response.text
    shared = call(operator, customer)
    assert shared.status_code == 200, shared.text
    assert "rows" not in shared.json()
    for secret in ("older.example", "fixed.example", "unassessed.example",
                   "private-other.example", str(unassessed)):
        assert secret not in shared.text
    assert "KB9999999" in shared.json()["summary"]
    assert "OS-versioner" in shared.json()["summary"]
    assert "åtgärd verifierad: 1" in shared.json()["summary"]
    # Optional review artifacts contain only this test's known synthetic data.
    if output := os.environ.get("BEACON_REPORT_EXAMPLES"):
        directory = Path(output)
        (directory / "internal.json").write_text(json.dumps(report, ensure_ascii=False))
        (directory / "customer.json").write_text(json.dumps(shared.json(), ensure_ascii=False))

    # Evidence freshness correction must remove any prior verified fixed claim
    # and any old documented upgrade target from report output.
    with owner.begin() as conn:
        log(conn, month, 0, 0, error="Synthetic source failure")
        conn.execute(update(Asset).where(Asset.id == fixed).values(
            last_verified_at=datetime.now(UTC) - timedelta(days=8),
        ))
    stale = call(operator, internal).json()
    assert stale["counts"]["fixed"] == 0
    assert stale["counts"]["needs_review"] == 2
    assert all(row["fix"] == "Not confirmed" for row in stale["rows"])
    assert "KB9999999" not in stale["summary"]
    assert "KB9999999" not in call(operator, customer).json()["summary"]
