"""Synthetic scopes only. FPR1000 example supplied by the operator on 2026-12-17."""

import json
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from fortiwatch.cisco_checker import CHECKER, TOKEN, Checker, Deferred, parse_answer
from fortiwatch.cisco_first_fixed import Scope, cached, scope_for, source_fix
from fortiwatch.cisco_matching import cisco_finding_metadata
from tools.run_cisco_checker import main

ID = "cisco-sa-asaftd-vpn-rce-r4rHZ4QV"
ROW = dict(
    vendor="cisco",
    product="asa",
    model="FPR1010",
    version="9.16.4.57",
    evaluation_stale=False,
    latest_revision_sha256="b" * 64,
    vendor_advisory_id=ID,
    match_state="AFFECTED",
    hostname="private.example",
    customer_name="Private Co",
    external_id="PRIVATE123",
)
S = scope_for(ROW)
assert S
TRACK = dict(id=ID, version="1.0.0", current_release_date="2026-12-16T16:00:00Z", status="final")


def answer():
    return dict(
        advisories=[
            dict(
                advisoryId=ID,
                version="1.0",
                status="Final",
                iosRelease=["9.16.4.57"],
                lastUpdated="2026-12-16T16:00:00",
                platforms=[dict(platformAlias="FPR1000", firstFixes=[dict(name="9.16.4.103")])],
            )
        ]
    )


def test_scope_and_transport():
    calls = []

    def handler(req):
        calls.append(req)
        assert not any(
            part in str(req.url) + req.content.decode() + str(req.headers)
            for part in ["private.example", "Private Co", "PRIVATE123", "FPR1010"]
        )
        if req.method == "POST":
            assert str(req.url) == TOKEN
            assert parse_qs(req.content.decode()) == dict(
                client_id=["demo"], client_secret=["dummy"], grant_type=["client_credentials"]
            )
            return httpx.Response(200, json={"access_token": "fake-token"})
        assert req.headers["authorization"] == "Bearer fake-token"
        assert str(req.url).split("?")[0] == CHECKER + "asa"
        assert dict(req.url.params) == dict(platformAlias="FPR1000", version="9.16.4.57", advisoryId=ID)
        return httpx.Response(200, json=answer())

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        checker = Checker(client, ("demo", "dummy"))
        assert checker.lookup(S, TRACK) == checker.lookup(S, TRACK) == "9.16.4.103"
        assert len(calls) == 3
    assert scope_for(ROW | dict(model="FPR-1010", version="9.16(4)57")) == S
    for changes in [
        dict(model="FPR-2110"),
        dict(version="9.17.1.1"),
        dict(product="ftd"),
        dict(latest_revision_sha256="c" * 64),
        dict(vendor_advisory_id="cisco-sa-companion"),
    ]:
        assert scope_for(ROW | changes).key != S.key
    for changes in [
        dict(model="unknown"),
        dict(platform="ASAV"),
        dict(evaluation_stale=True),
        dict(version="9.16.4.57?host=X"),
        dict(workflow_state="RECHECK_PENDING"),
    ]:
        assert scope_for(ROW | changes) is None


@pytest.mark.parametrize(
    "change",
    [
        {"version": "2.0"},
        {"version": "1"},
        {"version": "1.1"},
        {"version": "1.0.1"},
        {"version": "1.00"},
        {"version": "1.0.0.0"},
        {"version": "1.0-final"},
        {"version": " 1.0"},
        {"version": 1.0},
        {"status": "Interim"},
        {"lastUpdated": "2026-12-16T16:00:01Z"},
        {"lastUpdated": "2026-12-17T18:00:00Z"},
        {"platforms": []},
        {"advisoryId": "cisco-sa-companion"},
        {"osType": "ftd"},
        {"osVersion": "9.16.4.56"},
        {"iosRelease": ["9.16.4.56"]},
        {"iosRelease": ["9.16.4.57", "9.16.4.56"]},
        {"iosRelease": []},
        {"iosRelease": "9.16.4.57"},
        {"platforms": [{"alias": "FPR2100", "firstFixes": [{"name": "9.16.4.103"}]}]},
        {"platforms": [{"alias": "FPR1000", "firstFixes": [{"name": "9.16.4.103"}, {"name": "9.16.4.105"}]}]},
        {"platforms": [{"alias": "FPR1000", "firstFixes": [{"name": "9.17.4.103"}]}]},
        {"platforms": [{"alias": "FPR1000", "firstFixes": []}]},
        {"firstFixed": ["9.16.4.103"], "platforms": None},
    ],
)
def test_unconfirmed(change):
    obj = answer()
    obj["advisories"][0].update(change)
    assert parse_answer(S, TRACK, obj) is None


@pytest.mark.parametrize(("csaf", "checker"), [("1.2.0", "1.2"), ("1.2", "1.2.0"), ("1.2.3", "1.2.3")])
def test_equivalent_revisions(csaf, checker):
    data = answer()
    data["advisories"][0]["version"] = checker
    assert parse_answer(S, TRACK | {"version": csaf}, data) == "9.16.4.103"


def test_asa_release_echo_can_use_cli_notation():
    data = answer()
    data["advisories"][0]["iosRelease"] = ["9.16(4)57"]
    assert parse_answer(S, TRACK, data) == "9.16.4.103"


def test_invalid_revision_on_both_sources():
    data = answer()
    data["advisories"][0]["version"] = "1.0-beta"
    assert parse_answer(S, TRACK | {"version": "1.0-beta"}, data) is None


def test_empty_and_ftd():
    assert parse_answer(S, TRACK, {}) is None
    data = answer()
    data["advisories"][0]["iosRelease"] = ["7.4.2"]
    data["advisories"][0]["platforms"] = [dict(name="Firepower 2100 Series", firstFixes=[dict(name="7.4.3")])]
    scope = Scope("ftd", "Cisco Firepower 2100 Series", "7.4.2", ID, "a" * 64)
    assert parse_answer(scope, TRACK, data) == "7.4.3"
    data["advisories"] *= 2
    assert parse_answer(scope, TRACK, data) is None


@pytest.mark.parametrize("status", [302, 401, 429, 500])
def test_no_redirect_or_retry(status):
    def handle(req):
        assert str(req.url) == TOKEN
        return httpx.Response(status, headers={"Location": "https://invalid.example", "Retry-After": "900"})

    with httpx.Client(transport=httpx.MockTransport(handle)) as client, pytest.raises(Deferred) as exc:
        Checker(client, ("demo", "dummy")).lookup(S, TRACK)
    assert exc.value.delay == 900


def test_disabled_and_cache_expiry(monkeypatch, tmp_path):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    main()
    monkeypatch.setattr("fortiwatch.cisco_first_fixed.cache_dir", lambda: tmp_path)
    (tmp_path / S.key).write_text(json.dumps(dict(key=S.key, expires=0, version="9.16.4.103")))
    assert cached(S) == (None, False)


def test_csaf_scopes():
    raw = (Path(__file__).parent / "fixtures/cisco/synthetic-cisco-firewall.json").read_bytes()
    doc = json.loads(raw)
    aid = doc["document"]["tracking"]["id"]
    def result():
        source = cisco_finding_metadata(json.dumps(doc).encode(), aid)
        scope = Scope("asa", "Cisco Firepower 1000 Series", "9.20.3.4", aid, source.revision)
        return source_fix(scope, source)

    assert result() == (None, True)
    tree = doc["product_tree"]
    status = doc["vulnerabilities"][0]["product_status"]
    for i, version in enumerate(("9.20.3.5", "9.20.3.6")):
        tree["branches"][0]["branches"][0]["branches"][0]["branches"].append(
            dict(category="service_pack", name=version, product=dict(name=version, product_id="sw" + str(i)))
        )
        tree["relationships"].append(
            dict(
                category="installed_on",
                full_product_name=dict(product_id="fix" + str(i)),
                product_reference="sw" + str(i),
                relates_to_product_reference="hardware-1000",
            )
        )
        status.setdefault("first_fixed", []).append("fix" + str(i))
        assert result() == (("9.20.3.5", False) if i == 0 else (None, False))


def test_timer_backoff_and_budget(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from tools import run_cisco_checker as worker

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(worker, "authorized_customer_ids", lambda *_: ("allowed",))
    monkeypatch.setattr(worker, "pending", lambda *_: iter([(S, TRACK)] * 12))
    monkeypatch.setattr(worker.time, "sleep", lambda *_: None)
    settings = SimpleNamespace(principal_id="demo", all_authorized_customers=True)

    def slow(*args):
        raise Deferred(900)

    assert worker.run(None, settings, SimpleNamespace(lookup=slow)) == 1
    assert worker.run(None, settings, SimpleNamespace(lookup=slow)) == 0
    retry = worker.cache_dir() / "retry"
    assert json.loads(retry.read_bytes())["delay"] == 900
    retry.unlink()
    assert worker.run(None, settings, SimpleNamespace(lookup=lambda *_: None)) == 8
    assert cached(S) == (None, True)


def test_branch_rule_and_exact_csaf(monkeypatch, tmp_path):
    import hashlib
    from dataclasses import replace

    from fortiwatch import cisco_first_fixed as remediation

    raw = (Path(__file__).parent / "fixtures/cisco/synthetic-cisco-first-fixed.json").read_bytes()
    aid = "cisco-sa-synthetic-branch"
    revision = hashlib.sha256(raw).hexdigest()
    series = "Cisco Firepower 1000 Series"
    base = Scope("asa", series, "9.18.4.24", aid, revision)
    monkeypatch.setattr(remediation, "cache_dir", lambda: tmp_path)
    source = cisco_finding_metadata(raw, aid)
    row = ROW | dict(version="9.18(4)53", vendor_advisory_id=aid, latest_revision_sha256=revision)
    scope53 = replace(base, installed="9.18.4.53")

    def save(scope, version):
        (tmp_path / scope.key).write_text(
            json.dumps(dict(key=scope.key, version=version, expires=remediation.time.time() + 60))
        )

    save(scope53, "9.18.4.94")
    remediation.display_fix(row, source, {})
    assert row.pop("cisco_first_fixed")["source"] == "checker"
    row["version"] = "9.18(4)24"
    remediation.display_fix(row, source, {})
    assert "cisco_first_fixed" not in row

    exact_only = source
    document = json.loads(raw)
    document["document"]["notes"] = [{
        "category": "general", "title": "Fixed Software",
        "text": "        Cisco Secure Firewall ASA Software Release  Affected Hot Fix Release"
                "  First Fixed Release          9.18  9.18.4.135  9.18.4.94",
    }]
    source = cisco_finding_metadata(json.dumps(document).encode(), aid)
    base = replace(base, revision=source.revision)
    scope53 = replace(scope53, revision=source.revision)
    row["latest_revision_sha256"] = source.revision
    remediation.display_fix(row, source, {})
    assert row.pop("cisco_first_fixed")["source"] == "advisory"
    for installed in ("9.18.4.24", "9.18.4.53", "9.18.4.135"):
        assert source_fix(replace(base, installed=installed), source) == ("9.18.4.94", False)
    assert source_fix(replace(base, installed="9.18.4.136"), source) == (None, False)
    for scope in (
        replace(base, installed="9.18.4"),
        replace(base, installed="9.18.3.12"),
        Scope("ftd", "Cisco Firepower 2100 Series", "7.4.2", aid, source.revision),
    ):
        assert source_fix(scope, source) == (None, True)
    for scope in (replace(base, revision=revision), replace(base, advisory="cisco-sa-synthetic-other")):
        assert source_fix(scope, source) == (None, False)
    assert source_fix(replace(base, hardware="Cisco Firepower 2100 Series"), source) == ("9.18.4.94", False)
    assert source_fix(replace(scope53, hardware="Cisco Firepower 2100 Series"), source) == (None, False)

    save(base, "9.18.4.95")
    remediation.display_fix(row, source, {})
    assert "cisco_first_fixed" not in row
    save(base, None)
    remediation.display_fix(row, source, {})
    assert row.pop("cisco_first_fixed")["version"] == "9.18.4.94"
    assert cached(base) == (None, True)

    status = source.entries[0]["product_status"]
    status["first_fixed"] = ["asa-on-1000-7"]
    assert source_fix(base, source) == (None, False)
    del status["first_fixed"]
    status["under_investigation"] = ["asa-on-1000-6"]
    assert source_fix(base, source) == (None, False)

    source = exact_only
    base = replace(base, revision=revision)
    scope53 = replace(scope53, revision=revision)
    status = source.entries[0]["product_status"]
    status["fixed"] = ["asa-on-1000-6"]
    assert source_fix(base, source) == (None, True)
    status["first_fixed"] = ["asa-on-1000-6"]
    assert source_fix(base, source) == ("9.18.4.94", False)
    assert source_fix(scope53, source) == ("9.18.4.94", False)
    assert source_fix(replace(base, installed="9.18.4.135"), source) == (None, False)
    assert base.fix("9.18.5.1") is None
    assert replace(base, installed="9.18.4").fix("9.18.4.94") is None


def test_branch_table_keeps_scope_and_rejects_exceptions():
    from fortiwatch.cisco_branch_fixes import BranchFix, branch_fixes

    headers = [
        "        Cisco Secure Firewall ASA Software Release  Affected Hot Fix Release  First Fixed Release",
        "         Cisco Secure FTD Software Release and Secure FMC Software Release  First Fixed Release",
    ]
    text = (
        headers[0] + "          9.16 and earlier  N/A  9.16.4.103      9.18  9.18.4.135\r\n"
        "9.18.4.136  9.18.4.94\r\n" + headers[1] + "          7.4  7.4.12"
    )
    assert branch_fixes(text) == {
        ("asa", "9.16"): BranchFix("9.16.4.103", frozenset()),
        ("asa", "9.18"): BranchFix("9.18.4.94", frozenset({"9.18.4.135", "9.18.4.136"})),
        ("ftd", "7.4"): BranchFix("7.4.12", frozenset()),
    }
    assert branch_fixes(text.replace("7.4.12", "Hot fix: 7.4.12-HZ-3\r\n7.4.13 (Jan 2027)"))[
        ("ftd", "7.4")
    ] is None
    assert branch_fixes(text.replace("7.4.12", "Migrate to a fixed release."))[("ftd", "7.4")] is None
    assert branch_fixes(text.replace("9.16.4.103", "Migrate to a fixed release."))[
        ("asa", "9.16 and earlier")
    ] is None
    assert branch_fixes(text.replace("9.16.4.103", "9.18.4.103"))[("asa", "9.16")] is None
    assert branch_fixes(text.replace("9.18.4.136", "9.18.4.136-HZ"))[("asa", "9.18")] is None
    assert branch_fixes(text + "\r\n" + headers[1] + "          7.4  7.4.13")[("ftd", "7.4")] is None
    assert branch_fixes("This applies only to another platform.\n" + text)[("asa", "9.16")] is None
    assert branch_fixes(text + "\nNote: Only for another platform.")[("ftd", "7.4")] is None


def test_branch_table_reference_requires_explicit_delegation():
    from fortiwatch.cisco_branch_fixes import first_fixed_reference

    advisory = "cisco-sa-synthetic-primary"
    target = "cisco-sa-synthetic-table"
    url = f"https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{target}"
    reference = [{"category": "external", "url": url}]
    note = (
        "Note: The vulnerability that is described in this advisory is fixed in the first fixed releases "
        'that are listed in the security hardening advisory Release ["' + url + '"].'
    )
    assert first_fixed_reference(note, reference, advisory) == target
    assert first_fixed_reference(note + '\n' + note, reference, advisory) is None
    assert first_fixed_reference(note, [], advisory) is None
    assert first_fixed_reference(note, reference, target) is None
    recommendation = "See the security hardening advisory Reference " + url
    assert first_fixed_reference(recommendation, reference, advisory) is None
    invalid_url = url + "?query"
    assert first_fixed_reference(
        note.replace(url, invalid_url), [{"category": "external", "url": invalid_url}], advisory,
    ) is None
    other = " https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-synthetic-other"
    assert first_fixed_reference(note + " This release does not fix " + other, reference, advisory) == target


@pytest.mark.parametrize(("model", "train"), [
    ("ASA 5506-X", (9, 16)), ("Cisco ASA 5508-X", (9, 16)), ("ASA5516-X", (9, 16)),
    ("ASA 5545-X", (9, 14)), ("ASA 5512-X", (9, 12)),
])
def test_asa_5500x_source_fix_is_bounded_by_model(model, train):
    from fortiwatch.cisco_firewall import ASA_5500X_SERIES, firewall_hardware

    assert firewall_hardware("asa", model) == ASA_5500X_SERIES
    assert firewall_hardware("ftd", model) is None
    assert firewall_hardware("asa", "ASA 5500-X Series") is None
    assert scope_for(ROW | {"model": model, "version": "9.16(4)84", "platform": "FPR1000"}) is None
    scope = scope_for(ROW | {"model": model, "version": "9.16(4)84", "platform": "ASA5500X"})
    if train == (9, 16):
        assert scope is not None
        assert scope.fix("9.16(4)103") == "9.16.4.103"
        assert scope.fix("9.18.4.94") is None
    else:
        assert scope is None


def test_reviewed_asav_model_label_can_resolve_first_fixed():
    row = ROW | dict(model="Cisco ASAv50", version="9.18(4)76")
    assert scope_for(row) is None
    reviewed = row | dict(
        latest_revision_sha256="db1e89cf44c9300360b10c3569ea4108370c829dd78c0f318d3f9031dd771e16"
    )
    scope = scope_for(reviewed)
    assert scope is not None
    assert scope.hardware == "Cisco Adaptive Security Virtual Appliance (ASAv)"
    assert scope.fix("9.18.4.94") == "9.18.4.94"
    assert scope_for(reviewed | dict(platform="FPR1000")) is None


def test_new_reference_fix_can_replace_an_unknown_evaluation():
    from fortiwatch.cisco_matching import VERIFIED_RELEASE_FIX
    from fortiwatch.findings import _assessment_fingerprint

    asset = dict(
        vendor="cisco", product="asa", version="9.16(4)103", model="FPR-1010", platform=None, edition=None
    )
    digest = "db1e89cf44c9300360b10c3569ea4108370c829dd78c0f318d3f9031dd771e16"
    unknown = _assessment_fingerprint(
        asset, ID, digest,
        reason="no explicit affected status for this Cisco Secure Firewall version and model",
    )
    assert _assessment_fingerprint(asset, ID, digest, reason=VERIFIED_RELEASE_FIX) != unknown
