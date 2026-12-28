"""Synthetic source-only evidence, not copied vendor records."""

import json

import pytest

from beacon.cvelist import SOURCE_PREFIX, evaluate, metadata, parse, products
from beacon.matching import AssetSoftware

ID = "CVE-2026-999991"


def raw(
    product="FortiOS", vendor="Fortinet", *, versions=None, qualifiers=None, solutions=None, state="PUBLISHED"
):
    return json.dumps(
        {
            "dataType": "CVE_RECORD",
            "dataVersion": "5.2",
            "cveMetadata": {
                "cveId": ID,
                "state": state,
                "datePublished": "2026-12-01T10:00:00Z",
                "dateUpdated": "2026-12-01T10:00:00Z",
            },
            "containers": {
                "cna": {
                    "title": "Synthetic CVE List record",
                    "descriptions": [{"lang": "en", "value": "Synthetic vulnerability for testing."}],
                    "affected": [
                        {
                            "vendor": vendor,
                            "product": product,
                            "defaultStatus": "unaffected",
                            "versions": versions
                            if versions is not None
                            else [
                                {
                                    "versionType": "semver",
                                    "version": "7.4.0",
                                    "lessThanOrEqual": "7.4.8",
                                    "status": "affected",
                                }
                            ],
                            **(qualifiers or {}),
                        }
                    ],
                    "solutions": solutions
                    if solutions is not None
                    else [{"lang": "en", "value": "Upgrade to FortiOS version 7.4.9 or above"}],
                    "metrics": [{"cvssV3_1": {"version": "3.1", "baseSeverity": "HIGH", "baseScore": 7.5}}],
                }
            },
        }
    ).encode()


def test_source_identity_and_fortinet_patch_floor():
    record = parse(raw(), SOURCE_PREFIX + ID)
    assert products(record) == {"fortinet": {"fortios"}}
    outcome = evaluate(record, "fortinet", AssetSoftware("fortios", "7.4.8", model="Synthetic 60F"))
    assert outcome.state == "AFFECTED" and outcome.fixed_version == "7.4.9"
    assert outcome.exposure == "UNKNOWN"
    assert outcome.evidence_pointers == ("/containers/cna/affected/0/versions/0",)
    assert evaluate(record, "fortinet", AssetSoftware("fortios", "7.4.13")).state == "NOT_AFFECTED"
    assert evaluate(record, "fortinet", AssetSoftware("fortios", "7.6.1")).state == "UNKNOWN"
    assert evaluate(record, "fortinet", AssetSoftware("fortimanager", "7.4.8")).state == "UNKNOWN"
    assert metadata(record, "fortinet")["advisory_severity"] == "HIGH"


@pytest.mark.parametrize("version", ["", "unknown", "7.4.8-build1", "7.4", "v7.4.8"])
def test_unknown_version_is_never_cleared(version):
    assert evaluate(parse(raw()), "fortinet", AssetSoftware("fortios", version)).state == "UNKNOWN"


def test_cisco_exact_no_invented_fix():
    result = parse(
        raw(
            "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software",
            "Cisco",
            versions=[{"version": "9.16(4)103", "status": "affected"}],
            solutions=[],
        )
    )
    assert products(result) == {"cisco": {"asa"}}
    assert evaluate(result, "cisco", AssetSoftware("asa", "9.16(4)103")).state == "AFFECTED"
    assert evaluate(result, "cisco", AssetSoftware("asa", "9.16(4)104")).state == "UNKNOWN"
    assert evaluate(result, "cisco", AssetSoftware("asa", "9.16(4)103")).fixed_version is None


def test_new_vendor_matches_exact_identity():
    record = parse(
        raw(
            "UniFi Network Application",
            "Ubiquiti Inc",
            versions=[{"versionType": "semver", "version": "0", "lessThan": "8.7.0", "status": "affected"}],
            solutions=[],
        )
    )
    assert products(record) == {"ubiquiti": {"unifi network application"}}
    assert (
        evaluate(record, "ubiquiti", AssetSoftware("UniFi Network Application", "8.6.9")).state == "AFFECTED"
    )
    assert evaluate(record, "ubiquiti", AssetSoftware("Dream Machines", "8.6.9")).state == "UNKNOWN"
    assert (
        evaluate(record, "ubiquiti", AssetSoftware("UniFi Network Application", "8.7.0")).state
        == "NOT_AFFECTED"
    )


def test_qualified_or_custom_version_remains_unknown():
    for record in [
        raw(qualifiers={"platforms": ["specific hardware"]}),
        raw(
            versions=[
                {"versionType": "custom", "version": "7.4.0", "lessThan": "7.4.9", "status": "affected"}
            ]
        ),
    ]:
        assert evaluate(parse(record), "fortinet", AssetSoftware("fortios", "7.4.8")).state == "UNKNOWN"


def test_conflicting_ranges_and_solution_do_not_confirm():
    record = parse(
        raw(
            versions=[
                {"versionType": "semver", "version": "7.4.0", "lessThan": "7.4.10", "status": "affected"},
                {"version": "7.4.8", "status": "unaffected"},
            ]
        )
    )
    assert evaluate(record, "fortinet", AssetSoftware("fortios", "7.4.8")).state == "UNKNOWN"
    assert evaluate(record, "fortinet", AssetSoftware("fortios", "7.4.7")).fixed_version is None


def test_rejected_and_mismatched_cve():
    assert (
        evaluate(parse(raw(state="REJECTED")), "fortinet", AssetSoftware("fortios", "7.4.8")).state
        == "UNKNOWN"
    )
    with pytest.raises(ValueError):
        parse(raw(), SOURCE_PREFIX + "CVE-2026-999992")


def test_cna_status_transition_without_guessing():
    record = parse(
        raw(
            "RouterOS",
            "MikroTik",
            versions=[
                {
                    "version": "7.15.0",
                    "lessThan": "7.16.0",
                    "versionType": "semver",
                    "status": "affected",
                    "changes": [{"at": "7.15.4", "status": "unaffected"}],
                }
            ],
            solutions=[],
        )
    )
    affected = evaluate(record, "mikrotik", AssetSoftware("routeros", "7.15.3"))
    assert affected.state == "AFFECTED" and affected.fixed_version == "7.15.4"
    assert evaluate(record, "mikrotik", AssetSoftware("routeros", "7.15.4")).state == "NOT_AFFECTED"


def test_display_preserves_status_transitions_and_qualifiers():
    record = parse(
        raw(
            qualifiers={"platforms": ["specific hardware"]},
            versions=[
                {
                    "version": "7.4.0",
                    "lessThan": "7.5.0",
                    "versionType": "semver",
                    "status": "affected",
                    "changes": [{"at": "7.4.9", "status": "unaffected"}],
                }
            ],
        )
    )
    group = metadata(record, "fortinet")["affected_version_groups"][0]
    assert "at 7.4.9: unaffected" in group["versions"][0]
    assert "specific hardware" in group["conditions"][0]


@pytest.mark.parametrize(
    "version,state,fixed",
    [
        ("10.2.7-h40", "AFFECTED", "10.2.7-h42"),
        ("10.2.7-h42", "NOT_AFFECTED", None),
        ("10.2.8", "AFFECTED", None),
        ("10.2.8-h1", "UNKNOWN", None),
        ("10.2.7-h5", "AFFECTED", "10.2.7-h42"),
        ("10.2.19", "UNKNOWN", None),
    ],
)
def test_pan(version, state, fixed):
    rule = dict(
        version="10.2.0",
        lessThan="10.2.18-h16",
        versionType="custom",
        status="affected",
        changes=[dict(at=x, status="unaffected") for x in ("10.2.18-h16", "10.2.7-h42")],
    )
    device = AssetSoftware("pan-os", version, model="PA-220")

    def check():
        return evaluate(parse(raw("PAN-OS", "Palo Alto Networks", versions=[rule])), "palo_alto", device)

    result = check()
    assert (result.state, result.fixed_version) == (state, fixed)
    rule["changes"].append(dict(at="10.2.7-h42", status="affected"))
    assert check().state == "UNKNOWN"


def test_v4():
    record = parse(raw())
    metric = dict(
        version="4.0",
        baseScore=6.1,
        vectorString="CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L/E:U",
    )
    record.cna["metrics"] = [dict(cvssV4_0=metric)]
    data = metadata(record, "fortinet")
    assert data["advisory_cvss_base_score"] is None and data["advisory_severity"] is None
    assert data["cvelist_cvss_v4"][0]["kind"] == "CVSS-BT"


def test_selector_indexes_retained_deltas(tmp_path):
    from zipfile import ZipFile

    from tools.cvelist_selection import index

    archive = tmp_path / "cves.zip"
    payload = raw("Synthetic", "Clavister")
    with ZipFile(archive, "w") as source:
        source.writestr(f"cves/2026/999xxx/{ID}.json", payload)
    directory = tmp_path / "deltas"
    directory.mkdir()
    with ZipFile(directory / "01.zip", "w") as source:
        source.writestr(f"deltaCves/{ID}.json", raw("Synthetic", "Clavister", state="REJECTED"))
    history, count, failures = index(archive, set())
    assert (count, failures) == (2, 0)
    assert [r.state for r, _ in history[ID]] == ["PUBLISHED", "REJECTED"]
    with pytest.raises(ValueError):
        index(directory / "01.zip", set())


def test_v4_base_and_scenario_provenance():
    record = parse(raw())
    metric = dict(
        version="4.0",
        baseScore=8.6,
        baseSeverity="HIGH",
        vectorString="CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L",
    )
    record.cna["metrics"] = [dict(cvssV4_0=metric)]
    data = metadata(record, "fortinet")
    assert data["advisory_cvss_base_score"] == 8.6
    assert data["cvelist_cvss_v4"][0]["kind"] == "CVSS-B"
    assert data["cvelist_cvss_v4"][0]["source"] == "/containers/cna/metrics/0/cvssV4_0"
    record.cna["metrics"][0]["scenarios"] = [{"lang": "en", "value": "Synthetic scenario"}]
    assert metadata(record, "fortinet")["advisory_cvss_base_score"] is None


def test_selector_does_not_open_archive_when_all_modules_are_off(tmp_path):
    from unittest.mock import MagicMock

    from tools.cvelist_selection import index, sync_pending

    missing_archive = tmp_path / "does-not-exist.zip"
    engine = MagicMock()
    connection = engine.begin.return_value.__enter__.return_value
    connection.scalars.return_value = []
    assert index(missing_archive, set(), set()) == ({}, 0, 0)
    assert sync_pending(engine, missing_archive) is False
    assert connection.scalars.call_count == 1
    assert not connection.execute.called


def test_selector_only_retains_enabled_vendor_and_retractions(tmp_path):
    from zipfile import ZipFile

    from tools.cvelist_selection import index

    other_id = "CVE-2026-999992"
    archive = tmp_path / "cves.zip"
    with ZipFile(archive, "w") as source:
        source.writestr(f"cves/2026/999xxx/{ID}.json", raw())
        source.writestr(
            f"cves/2026/999xxx/{other_id}.json",
            raw("PAN-OS", "Palo Alto Networks").replace(ID.encode(), other_id.encode()),
        )
    directory = tmp_path / "deltas"
    directory.mkdir()
    with ZipFile(directory / "01.zip", "w") as source:
        source.writestr(f"deltaCves/{ID}.json", raw("FortiOS", "Fortinet", state="REJECTED"))
    selected, count, failures = index(archive, set(), {"fortinet"})
    assert (count, failures) == (3, 0)
    assert set(selected) == {ID}
    assert [r.state for r, _ in selected[ID]] == ["PUBLISHED", "REJECTED"]
    selected, count, failures = index(archive, set(), {"palo_alto"})
    assert (count, failures) == (3, 0)
    assert set(selected) == {other_id}
    selected, count, failures = index(archive, set(), {"fortinet", "palo_alto"})
    assert set(selected) == {ID, other_id}


def test_paused_source_import_stops_before_writing():
    from unittest.mock import MagicMock

    from tools.cvelist_lab import SourcePaused, import_one

    engine = MagicMock()
    connection = engine.begin.return_value.__enter__.return_value
    connection.scalars.return_value = []
    with pytest.raises(SourcePaused):
        import_one(engine, parse(raw()), raw(), {"fortinet"}, 2024, require_enabled=True)
    assert not connection.execute.called


def test_selector_can_cancel_in_progress_index(tmp_path):
    from zipfile import ZipFile

    from tools.cvelist_lab import SourcePaused
    from tools.cvelist_selection import index

    archive = tmp_path / "cves.zip"
    with ZipFile(archive, "w") as archive_file:
        archive_file.writestr(f"cves/2026/999xxx/{ID}.json", raw())
    with pytest.raises(SourcePaused):
        index(archive, set(), {"fortinet"}, keep_going=lambda: False)

@pytest.mark.parametrize("vendor,product", [("Ubiquiti Inc", "UniFi Network Application"),
                                             ("Juniper Networks", "Junos OS")])
def test_general_cna_v31_rating(vendor, product):
    record = parse(raw(product, vendor))
    record.cna["metrics"][0]["scenarios"] = [{"lang": "en", "value": "GENERAL"}]
    data = metadata(record, next(iter(products(record))))
    assert data["advisory_severity"] == "HIGH"
    assert data["advisory_cvss_base_score"] == 7.5
    assert data["advisory_cvss_rating"]["cvss_version"] == "3.1"
    assert data["advisory_cvss_rating"]["source_pointer"] == "/containers/cna/metrics/0/cvssV3_1"


def test_juniper_independent_cvss_versions_prefer_general_v4():
    record = parse(raw("Junos OS", "Juniper Networks"))
    general = [{"lang": "en", "value": "GENERAL"}]
    record.cna["metrics"][0]["scenarios"] = general
    v4 = dict(version="4.0", baseScore=8.2, baseSeverity="HIGH",
              vectorString="CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L")
    record.cna["metrics"].append(dict(cvssV4_0=v4, scenarios=general))
    data = metadata(record, "juniper")
    assert data["advisory_cvss_base_score"] == 8.2
    assert data["advisory_severity"] == "HIGH"
    assert data["advisory_cvss_rating"] == {
        "cvss_version": "4.0", "kind": "CVSS-B", "severity": "HIGH", "score": 8.2,
        "vector": v4["vectorString"], "source_pointer": "/containers/cna/metrics/1/cvssV4_0",
    }
    # Reordering the versions must not change the selected score.
    record.cna["metrics"].reverse()
    assert metadata(record, "juniper")["advisory_cvss_rating"]["score"] == 8.2
    # An additional conflicting general v4 score is ambiguous, not a reason to
    # silently fall back to 3.1.
    record.cna["metrics"].append(dict(cvssV4_0={**v4, "baseScore": 6.9, "baseSeverity": "MEDIUM"},
                                     scenarios=general))
    assert metadata(record, "juniper")["advisory_cvss_rating"] is None
    # A scenario-specific v4 score does not override the sole general 3.1.
    record.cna["metrics"][0]["scenarios"] = [{"lang": "en", "value": "Specific deployment"}]
    record.cna["metrics"][-1]["scenarios"] = [{"lang": "en", "value": "Other deployment"}]
    assert metadata(record, "juniper")["advisory_cvss_rating"]["cvss_version"] == "3.1"


def test_general_threat_rating_not_a_base_score():
    record = parse(raw("PAN-OS", "Palo Alto Networks"))
    metric = dict(version="4.0", baseScore=5.2, baseSeverity="MEDIUM",
                  vectorString="CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U")
    record.cna["metrics"] = [dict(cvssV4_0=metric, scenarios=[{"lang": "en", "value": "GENERAL"}])]
    data = metadata(record, "palo_alto")
    assert data["advisory_severity"] == "MEDIUM"
    assert data["advisory_cvss_base_score"] is None
    assert data["advisory_cvss_rating"] == {
        "cvss_version": "4.0", "kind": "CVSS-BT", "severity": "MEDIUM", "score": 5.2,
        "vector": metric["vectorString"], "source_pointer": "/containers/cna/metrics/0/cvssV4_0",
    }
    # Specific alternative scores do not override the sole general rating.
    record.cna["metrics"].append(dict(cvssV4_0={**metric, "baseScore": 8.6, "baseSeverity": "HIGH"},
                                     scenarios=[{"lang": "en", "value": "Specific installation"}]))
    assert metadata(record, "palo_alto")["advisory_cvss_rating"] == data["advisory_cvss_rating"]
    record.cna["metrics"][-1]["scenarios"] = [{"lang": "en", "value": "GENERAL"}]
    assert metadata(record, "palo_alto")["advisory_cvss_rating"] is None


@pytest.mark.parametrize("scenarios", [[{"lang": "en", "value": "Appliance only"}],
                                       [{"lang": "en", "value": "GENERAL"}, {"value": "Specific"}], None])
def test_scenario_specific_or_malformed_v31_is_not_global(scenarios):
    record = parse(raw("UniFi Network Application", "Ubiquiti"))
    record.cna["metrics"][0]["scenarios"] = scenarios
    data = metadata(record, "ubiquiti")
    assert data["advisory_cvss_rating"] is None
    assert data["advisory_severity"] is None

def test_titles_preserve_cna_title_and_derive_missing_from_scope_and_problem_type():
    record = parse(raw("UniFi Mobile Routers", "Ubiquiti Inc"))
    assert metadata(record, "ubiquiti")["title"] == "Synthetic CVE List record"
    assert metadata(record, "ubiquiti")["advisory_title_source"] == "cna_title"
    before = evaluate(record, "ubiquiti", AssetSoftware("unifi mobile routers", "7.4.8"))
    del record.cna["title"]
    record.cna["problemTypes"] = [{"descriptions": [{
        "lang": "en", "cweId": "CWE-78",
        "description": "CWE-78: Improper Neutralization of Special Elements used in an OS Command",
    }]}]
    meta = metadata(record, "ubiquiti")
    assert meta["title"] == "UniFi Mobile Routers: OS command injection"
    assert meta["advisory_title_source"] == "cna_problem_type"
    assert meta["vendor_summary"] == "Synthetic vulnerability for testing."
    # The generated title does not alter version matching.
    assert evaluate(record, "ubiquiti", AssetSoftware("unifi mobile routers", "7.4.8")) == before


def test_title_from_explicit_description_or_excerpt_without_inventing_type():
    record = parse(raw("UniFi Network Application", "Ubiquiti"))
    record.cna["title"] = ""
    record.cna["descriptions"] = [{"lang": "en", "value": "A Command Injection vulnerability was reported."}]
    record.cna["problemTypes"] = None
    data = metadata(record, "ubiquiti")
    assert data["title"] == "UniFi Network Application: command injection"
    assert data["advisory_title_source"] == "cna_description"
    record.cna["descriptions"] = [{
        "lang": "en", "value": "A malformed packet can interrupt discovery. Further context.",
    }]
    assert metadata(record, "ubiquiti")["title"] == "A malformed packet can interrupt discovery."
    record.cna["descriptions"] = []
    result = metadata(record, "ubiquiti")
    assert (result["title"], result["advisory_title_source"]) == (ID, "cve_id")


def test_vendor_bulletins_are_direct_cna_links_not_title_claims():
    record = parse(raw("UniFi Network Application", "Ubiquiti"))
    bulletin = "https://community.ui.com/releases/Security-Advisory-bulletin-039-039/01234567-1234-1234-1234-0123456789ab"
    release = "https://uisp.community.ui.com/releases/Synthetic-Release/01234567-1234-1234-1234-0123456789ab"
    record.cna["references"] = [
        {"url": bulletin}, {"url": bulletin}, {"url": release},
        {"url": bulletin.replace("community.ui.com", "community.ui.com.example.test")},
        {"url": bulletin.replace("https:", "http:")}, {"url": bulletin + "?redirect=example.test"},
    ]
    assert metadata(record, "ubiquiti")["cvelist_vendor_references"] == [
        {"label": "Security Advisory Bulletin 039", "url": bulletin},
        {"label": "Ubiquiti release notes", "url": release},
    ]
    assert metadata(record, "palo_alto")["cvelist_vendor_references"] == []
    record.cna["references"] = None
    assert metadata(record, "ubiquiti")["cvelist_vendor_references"] == []
