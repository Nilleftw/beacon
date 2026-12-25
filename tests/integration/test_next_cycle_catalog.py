"""Cross-layer release and recorded-identity regression on disposable PostgreSQL."""

import hashlib
import json
import os

import pytest
from fastapi.testclient import TestClient
from test_tenant_isolation import tenant_context  # noqa: F401

from fortiwatch.api import ApiSettings, create_app
from fortiwatch.cisco_db import import_cisco
from fortiwatch.cisco_ise_releases import parse_history
from fortiwatch.device_models import list_models, model_scope
from fortiwatch.inventory import AssetInput, create_asset, create_site
from fortiwatch.jobs import process_one
from fortiwatch.product_releases import publish

pytestmark = pytest.mark.integration


def test_ise_patch_reassessment_and_lan_catalogue_api(tenant_context, monkeypatch, tmp_path):  # noqa: F811
    owner, app, tenant, other_tenant, _operator, (other_operator, viewer) = tenant_context
    operator = _operator
    family = "Cisco Identity Services Engine Software"
    advisory = "cisco-sa-synthetic-ise-integration"
    source = {
        "document": {
            "category": "csaf_security_advisory", "csaf_version": "2.0",
            "title": "Synthetic ISE patch threshold",
            "tracking": {"id": advisory, "status": "final"},
            "notes": [{}, {"text": "All configurations"}, {}, {},
                      {"text": "First fixed: 3.1 P10, 3.2 P7, 3.3 P3"}],
        },
        "product_tree": {"branches": [{"category": "vendor", "name": "Cisco", "branches": [{
            "category": "product_family", "name": family,
            "product": {"name": family + " ", "product_id": "CSAFPID-111903"},
        }]}]},
        "vulnerabilities": [{"cve": "CVE-2025-20131", "product_status": {
            "known_affected": ["CSAFPID-111903"],
        }}],
    }
    raw = json.dumps(source).encode()
    revision = (advisory, hashlib.sha256(raw).hexdigest())
    monkeypatch.setattr("fortiwatch.cisco_ise.REVIEWED_UPLOAD", revision)
    import_cisco(owner, raw, f"{hashlib.sha512(raw).hexdigest()}  {advisory}.json".encode(),
                 f"2025/{advisory}.json")

    site = create_site(app, operator, tenant, "Synthetic integration site")
    model = "Synthetic SNS lab"
    ise = create_asset(app, operator, tenant, AssetInput(
        site, "ise-before.example.test", "cisco", family, "3.3 P2", model=model,
    ))
    fixed = create_asset(app, operator, tenant, AssetInput(
        site, "ise-fixed.example.test", "cisco", "ise", "3.3.0 Patch 3", model=model,
    ))
    unknown = create_asset(app, operator, tenant, AssetInput(
        site, "ise-unknown.example.test", "cisco", "Cisco ISE", "3.3.0.430", model=model,
    ))
    wrong_family = create_asset(app, operator, tenant, AssetInput(
        site, "asa.example.test", "cisco", "asa", "9.16(4)57", model="FPR1010",
    ))
    exact_switch = create_asset(app, operator, tenant, AssetInput(
        site, "switch-exact.example.test", "fortinet", "fortiswitch", "v7.4.99-build0007",
        model="FortiSwitch 199F-POE",
    ))
    observed_switch = create_asset(app, operator, tenant, AssetInput(
        site, "switch-observed.example.test", "fortinet", "fortiswitch", "7.4.99",
        model="FortiSwitch 199F-POE",
    ))
    wrong_model = create_asset(app, operator, tenant, AssetInput(
        site, "switch-other.example.test", "fortinet", "fortiswitch", "v7.4.99-build0007",
        model="FS-199F",
    ))
    while process_one(app, operator, tenant):
        pass
    scope = model_scope("Cisco", family)
    assert scope == ("cisco", "Cisco ISE")
    models = list_models(app, viewer, tenant, scope, "Synthetic SNS lab")["items"]
    assert len(models) == 1 and models[0]["name"] == model
    assert list_models(app, other_operator, other_tenant, scope, "Synthetic SNS lab")["items"] == []

    # The real release cache/API includes exact LAN model/build records but
    # only family-level ISE release publication. No model-specific ISE fix is
    # fabricated from release notes.
    monkeypatch.setenv("FW_FORTIOS_SYNC_DIR", str(tmp_path))
    switch_catalog = tmp_path / "fortiswitch"
    switch_catalog.mkdir()
    publish(switch_catalog, [{
        "version": "7.4.99", "build": "0007", "models": ["FS-199F-POE"], "kind": "standard",
        "source": "https://docs.fortinet.com/document/fortiswitch/7.4.99/fortiswitchos-release-notes",
    }])
    ise_catalog = tmp_path / "cisco-ise"
    ise_catalog.mkdir()
    publish(ise_catalog, parse_history(
        "<table><tr><th>Date</th><th>Description</th></tr>"
        "<tr><td>2025-01-02</td><td>General availability of Cisco ISE release 3.3 "
        "cumulative patch 3.</td></tr>"
        "<tr><td>2024-12-01</td><td>General availability of Cisco ISE release 3.3.</td></tr></table>",
        "3.3",
    ))
    config = ApiSettings("development", True, os.environ["FORTIWATCH_APP_DATABASE_URL"], tenant, operator.id)
    with TestClient(create_app(config)) as client:
        def findings():
            response = client.get("/api/findings", params={"advisory_id": advisory})
            assert response.status_code == 200
            return {row["asset_id"]: row for row in response.json()["items"]}

        rows = findings()
        assert rows[str(ise)]["match_state"] == "AFFECTED"
        assert rows[str(ise)]["cisco_first_fixed"]["version"] == "3.3 P3"
        assert rows[str(ise)]["cisco_first_fixed"]["installed"] == "3.3 P2"
        assert rows[str(ise)]["cisco_first_fixed"]["model"] == model
        assert rows[str(fixed)]["match_state"] == "NOT_AFFECTED"
        assert rows[str(fixed)]["fixed_firmware_from"] == "3.3 P3"
        assert rows[str(unknown)]["match_state"] == "UNKNOWN"
        assert str(wrong_family) not in rows
        assert str(exact_switch) not in rows

        changed = client.patch(f"/api/assets/{ise}/identity", json={
            "expected_hostname": "ise-before.example.test", "hostname": "ise-before.example.test",
            "expected_site_id": str(site), "site_id": str(site),
            "model": {"expected": model, "name": "Synthetic SNS corrected"},
        })
        assert changed.status_code == 204, changed.text
        while process_one(app, operator, tenant):
            pass
        rows = findings()
        assert rows[str(ise)]["cisco_first_fixed"]["model"] == "Synthetic SNS corrected"
        assert rows[str(ise)]["version"] == "3.3 P2"
        changed = client.patch(f"/api/assets/{ise}/version",
                               json={"expected_version": "3.3 P2", "new_version": "3.3.0 p3"})
        assert changed.status_code == 200, changed.text
        assert findings()[str(ise)]["evaluation_stale"]
        while process_one(app, operator, tenant):
            pass
        row = findings()[str(ise)]
        assert row["match_state"] == "NOT_AFFECTED" and not row["evaluation_stale"]
        assert row["version"] == "3.3.0 p3" and row["fixed_firmware_from"] == "3.3 P3"

        catalog = client.get("/api/product-releases").json()["items"]
        switch_rows = [item for item in catalog if item["product"] == "FortiSwitchOS"]
        assert len(switch_rows) == 1 and switch_rows[0]["build"] == "0007"
        assert switch_rows[0]["models"] == ["FS-199F-POE"]
        ise_rows = [item for item in catalog if item["product"] == "Cisco ISE"]
        assert len(ise_rows) == 2 and all(r["kind"] == "family" and not r["models"] for r in ise_rows)
        listed = {row["id"]: row for row in client.get("/api/assets").json()["items"]}
        assert listed[str(exact_switch)]["version"] == "v7.4.99-build0007"
        assert listed[str(observed_switch)]["version"] == "7.4.99"
        assert listed[str(wrong_model)]["model"] == "FS-199F"

    monkeypatch.delenv("FW_FORTIOS_SYNC_DIR")
    with TestClient(create_app(config)) as client:
        assert client.get("/api/product-releases").json()["items"] == []
