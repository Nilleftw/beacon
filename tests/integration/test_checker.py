"""Exercise the timer entry and the existing findings API under PostgreSQL RLS."""

import hashlib
import json
import os
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from test_tenant_isolation import tenant_context  # noqa: F401

from fortiwatch.api import ApiSettings, create_app
from fortiwatch.cisco_db import import_cisco
from fortiwatch.findings import evaluate_asset, list_findings
from fortiwatch.inventory import AssetInput, create_asset, create_site
from tools import run_cisco_checker

pytestmark = pytest.mark.integration


def test_background_first_fixed(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    owner, app, a, b, user, (other, viewer) = tenant_context
    doc = json.loads(
        (Path(__file__).parents[1] / "fixtures/cisco/synthetic-cisco-firewall.json").read_bytes()
    )
    track = doc["document"]["tracking"]
    track.update(
        version="1.0.0",
        initial_release_date="2026-01-03T00:00:00Z",
        current_release_date="2026-01-03T00:00:00Z",
    )
    aid = track["id"]
    raw = json.dumps(doc).encode()
    sha = hashlib.sha256(raw).hexdigest()
    for module in ["cisco_matching", "cisco_product_scope"]:
        monkeypatch.setattr("fortiwatch." + module + ".REVIEWED_FIREWALL_REVISIONS", {(aid, sha)})
    import_cisco(owner, raw, f"{hashlib.sha512(raw).hexdigest()}  {aid}.json".encode(), f"2026/{aid}.json")
    site = create_site(app, user, a, "Private Site")
    for n in range(2):
        asset = create_asset(
            app,
            user,
            a,
            AssetInput(site, f"secret-{n}.example", "cisco", "asa", "9.20.3.4", model="FPR-1010"),
        )
        assert evaluate_asset(app, user, a, asset, "cisco", aid)["match_state"] == "AFFECTED"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    (tmp_path / "fw-cisco").write_text('["synthetic","dummy"]')
    url = os.environ["FORTIWATCH_APP_DATABASE_URL"]
    config = ApiSettings("development", True, url, a, viewer.id)
    requests = []

    def responder(request):
        requests.append(request)
        assert "secret-" not in str(request.url) and "Private" not in str(request.url)
        if request.method == "POST":
            return httpx.Response(200, json={"access_token": "synthetic"})
        assert dict(request.url.params) == dict(platformAlias="FPR1000", version="9.20.3.4", advisoryId=aid)
        return httpx.Response(
            200,
            json=dict(
                advisories=[
                    dict(
                        advisoryId=aid,
                        status="Final",
                        version="1.0",
                        iosRelease=["9.20.3.4"],
                        lastUpdated=track["current_release_date"],
                        platforms=[dict(name="Firepower 1000 Series", firstFixes=[dict(name="9.20.3.5")])],
                    )
                ]
            ),
        )

    with TestClient(create_app(config)) as client:
        before = client.get("/api/findings", params={"vendor": "cisco", "advisory_id": aid}).json()["items"]
        assert len(before) == 2 and not requests
        with monkeypatch.context() as m:
            m.setenv("FORTIWATCH_ENV", "production")
            m.setenv("FORTIWATCH_DATABASE_URL", url)
            m.setenv("FORTIWATCH_WORKER_TENANT_ID", str(a))
            m.setenv("FORTIWATCH_WORKER_PRINCIPAL_ID", str(user.id))
            m.setenv("FORTIWATCH_ENABLE_PRODUCTION_WORKER", "1")
            m.delenv("FORTIWATCH_DEV_AUTH", raising=False)
            real = httpx.Client
            m.setattr(httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(responder), **kw))
            run_cisco_checker.main()
            run_cisco_checker.main()
        after = client.get("/api/findings", params={"vendor": "cisco", "advisory_id": aid}).json()["items"]
        assert len(requests) == 2
        for item in after:
            fix = item.pop("cisco_first_fixed")
            assert fix["version"] == "9.20.3.5" and fix["revision"] == sha
        assert after == before
    assert list_findings(app, other, b) == []
    for entry in (tmp_path / ".local/state/fortiwatch/cisco-fixes").iterdir():
        assert "secret-" not in entry.read_text()



@pytest.mark.parametrize("evidence", ("exact", "own-table", "linked-table", "link-newer", "link-ambiguous"))
def test_branch_first_fixed_avoids_unnecessary_exact_lookups(
    tenant_context, tmp_path, monkeypatch, evidence,  # noqa: F811
):
    import time
    from types import SimpleNamespace

    from fortiwatch import cisco_first_fixed as remediation
    from fortiwatch.cisco_checker import Checker
    from fortiwatch.cisco_source import cisco_tracking

    owner, app, a, b, user, (other, viewer) = tenant_context
    template = (Path(__file__).parents[1] / "fixtures/cisco/synthetic-cisco-first-fixed.json").read_text()
    document = json.loads(template.replace("9.18", "9.16").replace(
        "9.16.4.53", "9.16.4.57"
    ).replace("9.16.4.24", "9.16.4.84"))
    with_table = evidence in {"own-table", "linked-table"}
    aid = "cisco-sa-synthetic-branch"
    document["document"]["tracking"]["id"] = aid
    table = {
        "category": "general", "title": "Fixed Software",
        "text": "        Cisco Secure Firewall ASA Software Release  First Fixed Release"
                "          9.16 and earlier  9.16.4.103",
    }
    if evidence == "own-table":
        document["document"]["notes"] = [table]
    elif evidence != "exact":
        from copy import deepcopy

        aid_ref = "cisco-sa-synthetic-release-reference"
        url = f"https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{aid_ref}"
        target = deepcopy(document)
        release_date = "2026-01-08T00:00:00Z" if evidence == "link-newer" else "2026-01-02T00:00:00Z"
        target["document"]["tracking"].update(
            id=aid_ref, initial_release_date=release_date, current_release_date=release_date,
        )
        target["document"]["notes"] = [table]
        ref_path = f"2026/{aid_ref}.json"

        def import_reference():
            linked = json.dumps(target).encode()
            checksum = f"{hashlib.sha512(linked).hexdigest()}  {aid_ref}.json".encode()
            import_cisco(owner, linked, checksum, ref_path)

        import_reference()
        if evidence == "link-ambiguous":
            differing_fix = table["text"].replace("9.16.4.103", "9.16.4.104")
            target["document"]["notes"] = [{**table, "text": differing_fix}]
            import_reference()
        document["document"]["notes"] = [{
            "category": "general", "title": "Fixed Software",
            "text": "Note: The vulnerability that is described in this advisory is fixed in the first "
                    'fixed releases that are listed in the security hardening advisory Release ["'+url+'"].',
        }]
        document["document"]["references"] = [{"category": "external", "url": url}]
    raw = json.dumps(document).encode()
    _, track = cisco_tracking(raw, aid)
    sha = hashlib.sha256(raw).hexdigest()
    series = "Cisco Firepower 1000 Series"
    for module in ["cisco_matching", "cisco_product_scope"]:
        monkeypatch.setattr("fortiwatch." + module + ".REVIEWED_FIREWALL_REVISIONS", {(aid, sha)})
    import_cisco(owner, raw, f"{hashlib.sha512(raw).hexdigest()}  {aid}.json".encode(), f"2026/{aid}.json")
    site = create_site(app, user, a, "Synthetic Site")
    for version in ("9.16(4)57", "9.16.4.84"):
        item = AssetInput(site, f"synthetic-{version[-2:]}", "cisco", "asa", version, model="FPR-1010")
        asset = create_asset(app, user, a, item)
        assert evaluate_asset(app, user, a, asset, "cisco", aid)["match_state"] == "AFFECTED"

    unknown_firmware = "9.16(4)84"
    unknown = AssetInput(site, "synthetic-unverified", "cisco", "asa", unknown_firmware, model="unmapped")
    asset = create_asset(app, user, a, unknown)
    assert evaluate_asset(app, user, a, asset, "cisco", aid)["match_state"] == "UNKNOWN"

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(run_cisco_checker.time, "sleep", lambda *_: None)
    principal = SimpleNamespace(principal_id=user.id, all_authorized_customers=True)
    config = ApiSettings("development", True, os.environ["FORTIWATCH_APP_DATABASE_URL"], a, viewer.id)
    scope57 = remediation.Scope("asa", series, "9.16.4.57", aid, sha)
    requests = []

    def responder(request):
        requests.append(request.method)
        if request.method == "POST":
            return httpx.Response(200, json={"access_token": "synthetic"})
        assert request.url.params["advisoryId"] == aid
        assert request.url.params["platformAlias"] == "FPR1000"
        return httpx.Response(200, json={"advisories": [{
            "advisoryId": aid, "status": "Final", "version": "1.0",
            "iosRelease": [request.url.params["version"]], "lastUpdated": track["current_release_date"],
            "platforms": [{"platformAlias": "FPR1000", "firstFixes": [{"name": "9.16.4.103"}]}],
        }]})

    def read(client):
        response = client.get("/api/findings", params={"vendor": "cisco", "advisory_id": aid})
        assert response.status_code == 200
        return {row["version"]: row for row in response.json()["items"]}

    with (
        httpx.Client(transport=httpx.MockTransport(responder)) as transport,
        TestClient(create_app(config)) as api,
    ):
        checker = Checker(transport, ("synthetic", "dummy"))
        assert set(read(api)) == {"9.16(4)57", "9.16.4.84", unknown_firmware}
        if not with_table:
            remediation.cache_dir().mkdir(parents=True, mode=0o700)
            run_cisco_checker.save(scope57.key, {
                "key": scope57.key, "version": "9.16.4.103", "expires": time.time() + 60,
            })
            before = read(api)
            assert before["9.16(4)57"]["cisco_first_fixed"]["source"] == "checker"
            assert "cisco_first_fixed" not in before["9.16.4.84"]
            (remediation.cache_dir() / scope57.key).unlink()

        after = read(api)
        assert after.pop(unknown_firmware)["match_state"] == "UNKNOWN"
        assert all(row["match_state"] == "AFFECTED" for row in after.values())
        assert run_cisco_checker.run(app, principal, checker) == (0 if with_table else 2)
        assert requests == ([] if with_table else ["POST", "GET", "GET"])
        assert run_cisco_checker.run(app, principal, checker) == 0
        results = read(api)
        unknown_row = results.pop(unknown_firmware)
        assert unknown_row["match_state"] == "UNKNOWN"
        assert "cisco_first_fixed" not in unknown_row
        for row in results.values():
            fix = row["cisco_first_fixed"]
            kind = "advisory" if with_table else "checker"
            assert (fix["version"], fix["source"], fix["revision"]) == ("9.16.4.103", kind, sha)
            assert row["match_state"] == "AFFECTED"
    assert list_findings(app, other, b) == []


def test_reassess_asa_5500x_against_referenced_first_fixed(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    from copy import deepcopy

    from fortiwatch import cisco_matching
    from fortiwatch.cisco_firewall import ASA_5500X_SERIES
    from fortiwatch.cisco_first_fixed import cache_dir

    owner, app, a, b, principal, (other, viewer) = tenant_context
    template = (Path(__file__).parents[1] / "fixtures/cisco/synthetic-cisco-first-fixed.json").read_text()
    document = json.loads(template.replace("9.18", "9.16").replace(
        "9.16.4.24", "9.16.4.84"
    ).replace("Cisco Firepower 1000 Series", ASA_5500X_SERIES))
    aid = "cisco-sa-synthetic-asa5500x"
    reference_id = "cisco-sa-synthetic-hardening"
    reference = deepcopy(document)
    reference["document"]["tracking"].update(id=reference_id, current_release_date="2026-01-03T00:00:00Z")
    reference["document"]["notes"] = [{
        "category": "general", "title": "Fixed Software",
        "text": "        Cisco Secure Firewall ASA Software Release  First Fixed Release"
                "          9.16 and earlier  9.16.4.103",
    }]
    url = f"https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{reference_id}"
    document["document"]["tracking"].update(id=aid, current_release_date="2026-01-04T00:00:00Z")
    document["document"]["notes"] = [{
        "category": "general", "title": "Fixed Software",
        "text": "Note: The vulnerability that is described in this advisory is fixed in the first "
                'fixed releases that are listed in the security hardening advisory Release ["'+url+'"].',
    }]
    document["document"]["references"] = [{"category": "external", "url": url}]

    def store(doc, key):
        raw = json.dumps(doc).encode()
        checksum = f"{hashlib.sha512(raw).hexdigest()}  {key}.json".encode()
        import_cisco(owner, raw, checksum, f"2026/{key}.json")
        return hashlib.sha256(raw).hexdigest()

    store(reference, reference_id)
    revision = store(document, aid)
    for module in ["cisco_matching", "cisco_product_scope"]:
        monkeypatch.setattr("fortiwatch." + module + ".REVIEWED_FIREWALL_REVISIONS", {(aid, revision)})
    monkeypatch.setenv("HOME", str(tmp_path))
    site = create_site(app, principal, a, "Synthetic Site")
    ids = []
    for n, model in enumerate(["ASA 5506-X"] * 5 + ["ASA 5516-X"] * 2 + ["ASA 5508-X", "ASA 5512-X"]):
        item = AssetInput(site, f"synthetic-{n}", "cisco", "asa", "9.16(4)84", model=model)
        ids.append(create_asset(app, principal, a, item))

    with monkeypatch.context() as legacy:
        legacy.setattr(cisco_matching, "firewall_hardware", lambda *_: None)
        legacy.setattr("fortiwatch.findings.asa_5500x_final_train", lambda *_: None)
        assert all(evaluate_asset(app, principal, a, asset, "cisco", aid)["match_state"] == "UNKNOWN"
                   for asset in ids)

    config = ApiSettings("development", True, os.environ["FORTIWATCH_APP_DATABASE_URL"], a, viewer.id)
    with TestClient(create_app(config)) as api:
        rows = api.get("/api/findings", params={"vendor": "cisco", "advisory_id": aid}).json()["items"]
        assert len(rows) == 9
        assert sum("cisco_first_fixed" in row for row in rows) == 0
        for asset in ids:
            assert evaluate_asset(app, principal, a, asset, "cisco", aid)["new_evaluation"]
            assert not evaluate_asset(app, principal, a, asset, "cisco", aid)["new_evaluation"]
        rows = api.get("/api/findings", params={"vendor": "cisco", "advisory_id": aid}).json()["items"]
        fixed = [row for row in rows if "cisco_first_fixed" in row]
        assert len(fixed) == 8
        assert all(row["version"] == "9.16(4)84" and row["match_state"] == "AFFECTED"
                   and row["cisco_first_fixed"]["version"] == "9.16.4.103"
                   and row["cisco_first_fixed"]["source"] == "advisory" for row in fixed)
        assert [(row["model"], row["match_state"]) for row in rows if row not in fixed] == [
            ("ASA 5512-X", "UNKNOWN"),
        ]
    assert not cache_dir().exists()
    assert list_findings(app, other, b) == []


def test_confirmed_catalogue_correction_reassesses_exact_members(tenant_context, monkeypatch):  # noqa: F811
    from copy import deepcopy
    from uuid import uuid4

    from sqlalchemy import insert, select

    from fortiwatch.cisco_firewall import ASA_5500X_SERIES
    from fortiwatch.db import Asset, EvaluationJob, MspGrant
    from fortiwatch.inventory import TrustedPrincipal, get_asset_detail
    from fortiwatch.jobs import process_one
    from fortiwatch.workflow import WorkflowChange, change_workflow, list_workflow_events

    owner, app, a, b, operator, (other, viewer) = tenant_context
    technician = TrustedPrincipal(uuid4())
    with owner.begin() as connection:
        connection.execute(insert(MspGrant), [
            {"principal_id": operator.id, "role": "admin"},
            {"principal_id": technician.id, "role": "analyst"},
        ])
    template = (Path(__file__).parents[1] / "fixtures/cisco/synthetic-cisco-first-fixed.json").read_text()
    doc = json.loads(template.replace("9.18", "9.16").replace(
        "9.16.4.24", "9.16.4.84",
    ).replace("Cisco Firepower 1000 Series", ASA_5500X_SERIES))
    aid = "cisco-sa-synthetic-model-correction"
    reference_id = "cisco-sa-synthetic-model-hardening"
    reference = deepcopy(doc)
    reference["document"]["tracking"].update(id=reference_id, current_release_date="2026-01-03T00:00:00Z")
    reference["document"]["notes"] = [{
        "category": "general", "title": "Fixed Software",
        "text": "        Cisco Secure Firewall ASA Software Release  First Fixed Release"
                "          9.16 and earlier  9.16.4.103",
    }]
    url = f"https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{reference_id}"
    doc["document"]["tracking"].update(id=aid, current_release_date="2026-01-04T00:00:00Z")
    doc["document"]["notes"] = [{
        "category": "general", "title": "Fixed Software",
        "text": "Note: The vulnerability that is described in this advisory is fixed in the first "
                'fixed releases that are listed in the security hardening advisory Release ["'+url+'"].',
    }]
    doc["document"]["references"] = [{"category": "external", "url": url}]
    ref_raw = json.dumps(reference).encode()
    import_cisco(owner, ref_raw, f"{hashlib.sha512(ref_raw).hexdigest()}  {reference_id}.json".encode(),
                 f"2026/{reference_id}.json")
    raw = json.dumps(doc).encode()
    for module in ["cisco_matching", "cisco_product_scope"]:
        monkeypatch.setattr("fortiwatch." + module + ".REVIEWED_FIREWALL_REVISIONS",
                            {(aid, hashlib.sha256(raw).hexdigest())})
    import_cisco(owner, raw, f"{hashlib.sha512(raw).hexdigest()}  {aid}.json".encode(), f"2026/{aid}.json")

    first_site = create_site(app, operator, a, "Synthetic site")
    second_site = create_site(app, other, b, "Other synthetic site")
    raw_model = "aSa   5506"
    user_assets = [
        (a, first_site, "linked-a.example", "cisco", "asa", raw_model),
        (b, second_site, "linked-b.example", "cisco", "asa", raw_model),
        (a, first_site, "different-chassis.example", "cisco", "asa", "ASA 5506H-X"),
        (a, first_site, "different-family.example", "fortinet", "fortios", raw_model),
    ]
    ids = []
    for tenant, site, host, vendor, product, model in user_assets:
        version = "9.16(4)84" if vendor == "cisco" else "7.4.13"
        asset_id = create_asset(
            app, operator, tenant, AssetInput(site, host, vendor, product, version, model=model),
        )
        ids.append(asset_id)
        with owner.begin() as connection:
            connection.execute(Asset.__table__.update().where(
                Asset.tenant_id == tenant, Asset.id == asset_id,
            ).values(model=model))
    for tenant in (a, b):
        while process_one(app, operator, tenant):
            pass

    def findings(tenant, asset_id):
        row, = list_findings(app, operator, tenant, advisory_id=aid, asset_id=asset_id)
        return row

    previous = findings(a, ids[0])
    assert previous["match_state"] == "UNKNOWN"
    change_workflow(app, operator, a, ids[0], "cisco", aid, WorkflowChange(
        "INVESTIGATING", "Synthetic manual investigation", None,
        previous["latest_revision_sha256"], previous["latest_asset_fingerprint"],
    ))
    decisions = list_workflow_events(app, operator, a, ids[0], "cisco", aid)
    assert "cisco_first_fixed" not in findings(a, ids[0])

    def config(principal):
        return ApiSettings("development", True, os.environ["FORTIWATCH_APP_DATABASE_URL"], a, principal.id)

    target = "Cisco ASA 5506-X"
    with TestClient(create_app(config(operator))) as operator_api:
        catalogue = operator_api.get("/api/model-catalogue").json()["items"]
        model, = [item for item in catalogue if item["family"] == "Cisco ASA"
                  and item["name"].lower() == "asa 5506"]
        assert model["devices"] == 2
        url = "/api/device-models/" + model["id"]
        request = {"vendor": "cisco", "family": "Cisco ASA", "name": target, "expected": model["name"]}

        response = operator_api.patch(url, json=request)
        assert response.status_code == 200
        assert get_asset_detail(app, operator, a, ids[0])["model"] == raw_model
        assert process_one(app, operator, a) is None
        request["expected"] = target
        request["expected_membership"] = model["correction_revision"]
        for account in (technician, viewer):
            with TestClient(create_app(config(account))) as denied:
                assert denied.patch(url, json={**request, "confirm_device_count": 2}).status_code == 403
        assert operator_api.patch(url, json={**request, "confirm_device_count": 1}).status_code == 409
        assert process_one(app, operator, a) is None
        assert operator_api.patch(url, json={
            **request, "confirm_device_count": 2, "expected_membership": "0" * 64,
        }).status_code == 409
        response = operator_api.patch(url, json={**request, "confirm_device_count": 2})
        assert response.status_code == 200
        assert response.json()["updated_devices"] == 2

    with owner.connect() as connection:
        pending = set(connection.execute(select(EvaluationJob.tenant_id, EvaluationJob.asset_id).where(
            EvaluationJob.status == "PENDING",
        )))
    assert pending == {(a, ids[0]), (b, ids[1])}
    for tenant, asset_id in ((a, ids[0]), (b, ids[1])):
        current = get_asset_detail(app, operator, tenant, asset_id)
        assert current["model"] == target
        assert current["observed_model"] == raw_model
        assert current["version"] == "9.16(4)84"
        assert findings(tenant, asset_id)["evaluation_stale"]
        while job := process_one(app, operator, tenant):
            assert job["status"] == "DONE"
        finding = findings(tenant, asset_id)
        assert finding["match_state"] == "AFFECTED"
        assert not finding["evaluation_stale"]
        assert not finding.get("fixed_firmware_from")
        assert finding["cisco_first_fixed"]["version"] == "9.16.4.103"
    assert list_workflow_events(app, operator, a, ids[0], "cisco", aid) == decisions
    assert get_asset_detail(app, operator, a, ids[2])["model"] == "ASA 5506H-X"
    assert get_asset_detail(app, operator, a, ids[3])["model"] == raw_model
    with pytest.raises(PermissionError):
        get_asset_detail(app, viewer, b, ids[1])


def test_compose_checker_handoff(tenant_context, tmp_path, monkeypatch):  # noqa: F811
    from types import SimpleNamespace

    from tools import compose_checker as worker

    owner, app, tenant, _, user, _ = tenant_context
    doc = json.loads((Path(__file__).parents[1] / "fixtures/cisco/synthetic-cisco-first-fixed.json")
                     .read_bytes())
    status = doc["vulnerabilities"][0]["product_status"]
    status["known_affected"] = [
        pid for pid in status["known_affected"] if pid not in ("asa-on-1000-2", "asa-on-1000-3")
    ]
    # A documented fixed release can prove coverage without identifying the first fix.
    status["fixed"] = ["asa-on-1000-6"]
    aid = doc["document"]["tracking"]["id"]
    raw = json.dumps(doc).encode()
    sha = hashlib.sha256(raw).hexdigest()
    for module in ("cisco_matching", "cisco_product_scope"):
        monkeypatch.setattr("fortiwatch." + module + ".REVIEWED_FIREWALL_REVISIONS", {(aid, sha)})
    import_cisco(owner, raw, f"{hashlib.sha512(raw).hexdigest()}  {aid}.json".encode(), f"2026/{aid}.json")
    site = create_site(app, user, tenant, "Synthetic")
    states = {
        "9.18(4)24": "AFFECTED", "9.18.4.53": "AFFECTED", "9.18.3.12": "AFFECTED",
        "9.18.4.94": "NOT_AFFECTED", "9.18.4.95": "NOT_AFFECTED",
        "9.20.4.95": "UNKNOWN", "9.18.4.24": "UNKNOWN",
    }
    for i, (version, state) in enumerate(states.items()):
        model = "unmapped" if version == "9.18.4.24" else "FPR-1010"
        item = AssetInput(site, f"fixture-{i}", "cisco", "asa", version, model=model)
        asset = create_asset(app, user, tenant, item)
        assert evaluate_asset(app, user, tenant, asset, "cisco", aid)["match_state"] == state

    monkeypatch.setenv("FW_CISCO_CHECKER_CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(worker, "PLAN", tmp_path / "plan")
    control = tmp_path / "control"
    control.mkdir()
    monkeypatch.setenv("FW_CISCO_CHECKER_DIR", str(control))
    monkeypatch.setattr(worker, "SECRET", tmp_path / "credential")
    monkeypatch.setattr(worker.time, "sleep", lambda *_: None)
    worker.publish(app, SimpleNamespace(principal_id=user.id, all_authorized_customers=True))
    assert "fixture-" not in worker.PLAN.read_text() and str(tenant) not in worker.PLAN.read_text()
    assert worker.cycle() == "unconfigured"
    assert all("cisco_first_fixed" not in f for f in list_findings(app, user, tenant))
    worker.SECRET.write_text('["synthetic","dummy"]')
    assert worker.cycle() == "disabled"
    (control / "enabled.json").write_text('{"enabled":true}')
    fixes = {"9.18.4.24": "9.18.4.94", "9.18.4.53": "9.18.4.94", "9.18.3.12": "9.18.3.20"}
    requested = []

    def respond(request):
        if request.method == "POST":
            return httpx.Response(200, json={"access_token": "temporary"})
        version = request.url.params["version"]
        requested.append(version)
        assert dict(request.url.params) == dict(platformAlias="FPR1000", advisoryId=aid, version=version)
        return httpx.Response(200, json={"advisories": [{
            "advisoryId": aid, "status": "Final", "version": "1.0", "iosRelease": [version],
            "lastUpdated": doc["document"]["tracking"]["current_release_date"],
            "platforms": [{"platformAlias": "FPR1000", "firstFixes": [{"name": fixes[version]}]}],
        }]})

    client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(respond), **kw))
    assert worker.cycle() == "active"
    assert sorted(requested) == sorted(fixes)
    rows = list_findings(app, user, tenant, vendor="cisco")
    assert {row["version"]: row["match_state"] for row in rows} == states
    for row in rows:
        if row["match_state"] != "AFFECTED":
            assert "cisco_first_fixed" not in row
            continue
        evidence = row["cisco_first_fixed"]
        assert evidence["installed"] == row["version"]
        assert evidence["source"] == "checker" and evidence["revision"] == sha
        assert evidence["version"] == fixes[row["version"].replace("(4)", ".4.")]
