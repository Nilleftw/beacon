import json
import re

import pytest

from fortiwatch.windows import AssetSoftware, evaluate_windows, parse_month

XML = b"""<cvrfdoc><DocumentTracking><Identification><ID>2025-Mar</ID></Identification>
<Status>Final</Status></DocumentTracking>
<ProductTree><FullProductName ProductID="11923">Windows Server 2022</FullProductName></ProductTree>
<Vulnerability><CVE>CVE-2025-99999</CVE><Notes><Note Type="Tag">Windows Kernel</Note></Notes>
<ProductStatuses><Status Type="Known Affected"><ProductID>11923</ProductID></Status></ProductStatuses>
<Remediations><Remediation Type="Vendor Fix"><ProductID>11923</ProductID>
<Description>9999999</Description><SubType>Security Update</SubType>
<FixedBuild>10.0.20348.200</FixedBuild></Remediation>
<Remediation Type="Vendor Fix"><ProductID>11923</ProductID>
<SubType>SecurityHotpatchUpdate</SubType></Remediation></Remediations></Vulnerability></cvrfdoc>"""
ROWS = {"20348.100": ("2025-02-11", "KB9999998"), "20348.200": ("2025-03-11", "KB9999999"),
        "20348.300": ("2025-04-08", "KB1000000")}


def assess(build="20348.100", product="11923", edition="Standard", track="x64 LTSC", xml=XML):
    record = parse_month(xml, "2025-Mar")["CVE-2025-99999"]
    return evaluate_windows(json.dumps(record).encode(), AssetSoftware(product, build, track, edition), ROWS)


def test_ltsc():
    assert assess().state == "AFFECTED"
    assert assess().fixed_version == "20348.200"
    assert assess("10.0.20348.200").state == "NOT_AFFECTED"
    assert assess("20348.300").state == "NOT_AFFECTED"
    negative = XML.split(b"<Remediations>")[0].replace(b"Known Affected", b"Known Not Affected")
    assert assess(xml=negative + b"</Vulnerability></cvrfdoc>").state == "NOT_AFFECTED"


@pytest.mark.parametrize("kwargs", [
    {"build": ""}, {"build": "20348"}, {"build": "17763.100"}, {"build": "20348.201"},
    {"product": "11924"}, {"product": "12244"}, {"edition": "Azure"}, {"track": "Hotpatch"},
    {"xml": XML.replace(b"Windows Kernel", b".NET")}, {"xml": XML.replace(b"9999999", b"1000000")},
    {"xml": XML.replace(b"20348", b"26100")}, {"xml": XML.replace(b"Known Affected", b"Unknown")},
    {"xml": XML.replace(b"Windows Server 2022", b"Windows Server 2025")},
])
def test_review(kwargs):
    assert assess(**kwargs).state == "UNKNOWN"


def test_catalog_fingerprint_targets_only_evidence_rows():
    from fortiwatch.windows import WindowsEvidence

    reason = "Covered by monthly security update KB9999999 (fixed build 20348.200)"
    initial = WindowsEvidence.from_catalog(ROWS)
    # A new release on any branch should not invalidate existing verified inputs.
    appended = WindowsEvidence.from_catalog({**ROWS, "20348.400": ("2025-05-13", "KB1000001")})
    assert initial.fingerprint("11923", "20348.300", reason) == appended.fingerprint(
        "11923", "10.0.20348.300", reason,
    )
    corrected = WindowsEvidence.from_catalog({**ROWS, "20348.200": ("2025-03-11", "KB1000002")})
    assert initial.fingerprint("11923", "20348.300", reason) != corrected.fingerprint(
        "11923", "20348.300", reason,
    )
    missing = WindowsEvidence.from_catalog({k: v for k, v in ROWS.items() if k != "20348.300"})
    assert initial.fingerprint("11923", "20348.300", reason) != missing.fingerprint(
        "11923", "20348.300", reason,
    )
    # Unknown verdicts need reconsideration when catalog evidence appears.
    assert initial.fingerprint("11923", "20348.400", "Verify build") != appended.fingerprint(
        "11923", "20348.400", "Verify build",
    )
    other = WindowsEvidence.from_catalog({**ROWS, "17763.200": ("2025-03-11", "KB1000010")})
    assert initial.fingerprint("11923", "20348.400", "Verify build") == other.fingerprint(
        "11923", "20348.400", "Verify build",
    )


def test_staleness_does_not_depend_on_evaluation_time():
    from datetime import UTC, datetime, timedelta

    from fortiwatch.windows import EVIDENCE_MAX_AGE, WindowsEvidence

    now = datetime.now(UTC)
    context = WindowsEvidence.from_catalog(ROWS, fresh=frozenset({"CVE-2025-99999"}), now=now)
    assert not context.observation_stale(now)
    assert context.observation_stale(now - EVIDENCE_MAX_AGE - timedelta(seconds=1))
    assert context.observation_stale(None)
    assert context.observation_stale(now + timedelta(seconds=1))
    assert not context.source_stale("CVE-2025-99999")
    assert context.source_stale("CVE-2025-99998")


def test_msrc_index_and_bounded_month_selection():
    from datetime import UTC, datetime, timedelta
    from types import SimpleNamespace

    from fortiwatch.msrc import next_month, parse_index

    data = {"value": [
        {"ID": "2025-Mar", "CurrentReleaseDate": "2025-03-11T08:00:00Z"},
        {"ID": "2025-Feb", "CurrentReleaseDate": "2025-02-11T08:00:00Z"},
        {"ID": "2025-Jan", "CurrentReleaseDate": "2025-01-14T08:00:00Z"},
        {"ID": "2021-Dec", "CurrentReleaseDate": "2021-12-14T08:00:00Z"},
        {"ID": "ADV-0000", "CurrentReleaseDate": "2025-03-11T08:00:00Z"},
    ]}
    index = parse_index(json.dumps(data).encode())
    now = datetime(2025, 3, 12, tzinfo=UTC)
    assert next_month(index, {}, now, 3) == "2025-Mar"
    failed = SimpleNamespace(status="FAILED", completed_at=now, coverage_details={})
    feb = SimpleNamespace(status="COMPLETE", completed_at=now - timedelta(days=40),
                          coverage_details={"vendor_updated": index["2025-Feb"]})
    prior = {"2025-Mar": failed, "2025-Feb": feb}
    assert next_month(index, prior, now, 3) == "2025-Jan"
    assert next_month(index, prior, now + timedelta(minutes=31), 3) == "2025-Mar"
    index["2025-Feb"] = "2025-03-11T08:00:00+00:00"
    assert next_month(index, prior, now, 3) == "2025-Feb"
    with pytest.raises(ValueError):
        parse_index(json.dumps({**data, "@odata.nextLink": "unsupported"}).encode())
    data["value"].append({"ID": "2025-Mar", "CurrentReleaseDate": "2025-03-12T08:00:00Z"})
    with pytest.raises(ValueError):
        parse_index(json.dumps(data).encode())


def test_msrc_product_rating_and_vulnerability_revision_are_explicit():
    from fortiwatch.windows import advisory_facts, advisory_rating

    sample = XML.replace(b"</DocumentTracking>",
        b"<CurrentReleaseDate>2026-03-11T00:00:00Z</CurrentReleaseDate>"
                         b"</DocumentTracking>").replace(
        b"</Vulnerability>", b"""<Threats>
        <Threat Type="Impact"><Description>Elevation of Privilege</Description>
        <ProductID>11923</ProductID></Threat>
        <Threat Type="Severity"><Description>Important</Description>
        <ProductID>11923</ProductID></Threat>
        </Threats><CVSSScoreSets><ScoreSet><ProductID>11923</ProductID><BaseScore>7.8</BaseScore>
        <Vector>CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H</Vector></ScoreSet></CVSSScoreSets>
        <RevisionHistory><Revision><Date>2025-03-11T00:00:00Z</Date><Number>1.0</Number></Revision>
        <Revision><Date>2025-04-08T00:00:00Z</Date><Number>1.1</Number></Revision>
        </RevisionHistory></Vulnerability>""",
    )
    record = parse_month(sample, "2025-Mar")["CVE-2025-99999"]
    assert record["published"] == "2025-03-11T00:00:00Z"
    assert record["updated"] == "2025-04-08T00:00:00Z"
    assert record["document_updated"] == "2026-03-11T00:00:00Z"
    assert advisory_rating(record) == ("HIGH", 7.8)
    facts = advisory_facts(record)
    assert facts["impacts"] == ["Elevation of Privilege"]
    assert facts["privileges"] == ["Low privileges required (CVSS)"]


def optional_result(build="20348.300", *, tag="Role: DNS Server", extra=None, rows=ROWS, **changes):
    record = parse_month(XML, "2025-Mar")["CVE-2025-99999"]
    record.update(components=[tag])
    record.update(changes)
    fixes = record["products"]["11923"]["fixes"]
    if extra is not None:
        fixes.append({**fixes[0], **extra})
    return evaluate_windows(json.dumps(record).encode(), AssetSoftware(
        "11923", build, "x64 LTSC", "Datacenter",
    ), rows)


def test_os_coverage_is_distinct_from_role_and_exposure():
    from fortiwatch.windows import WindowsEvidence, verified_update

    for build in ("20348.100", "20348.200", "10.0.20348.300"):
        result = optional_result(build)
        assert result.exposure == "UNKNOWN"
        assert result.evidence_pointers == ("/products/11923",)
        assert verified_update(result.reason) == ("20348.200", "KB9999999")
        if build == "20348.100":
            assert result.state == "UNKNOWN"
            assert "Verify whether" in result.reason
        else:
            assert result.state == "NOT_AFFECTED"
            assert "regardless of role presence" in result.reason
        original = WindowsEvidence.from_catalog(ROWS).fingerprint("11923", build, result.reason)
        unrelated = WindowsEvidence.from_catalog({**ROWS, "20348.400": ("2025-05-13", "KB1000001")})
        assert unrelated.fingerprint("11923", build, result.reason) == original
        corrected = WindowsEvidence.from_catalog({**ROWS, "20348.200": ("2025-03-11", "KB1000002")})
        assert corrected.fingerprint("11923", build, result.reason) != original


@pytest.mark.parametrize("tag", [None, "", ".NET", "Microsoft Office Word", "Windows Unknown",
                                 "Windows Secure Boot", "SQL Server", "Windows App Installer",
                                 "Windows Recovery Environment Agent", "OpenSSH for Windows",
                                 "Servicing Stack Updates", "Windows Narrator Braille",
                                 "Windows UI XAML Maps MapControlSettings",
                                 "Microsoft Azure Attestation service and Device Health Attestation Service"])
def test_separate_or_unreviewed_packages_are_not_covered(tag):
    result = optional_result(tag=tag)
    assert result.state == "UNKNOWN" and result.fixed_version is None


@pytest.mark.parametrize("extra", [{}, {"SubType": "Security Hotpatch Update", "Description": "1234567"}])
def test_exact_duplicate_or_explicit_other_track(extra):
    assert optional_result(extra=extra).state == "NOT_AFFECTED"


@pytest.mark.parametrize("kwargs", [
    {"extra": {"Description": "9999998", "FixedBuild": "10.0.20348.100"}},
    {"extra": {"URL": "https://support.microsoft.com/help/9999998"}},
    {"extra": {"SubType": "Standalone Security Update"}}, {"extra": {"SubType": "ESU"}},
    {"extra": {"SubType": "Hotpatch"}}, {"extra": {"SubType": None}},
    {"ambiguous_months": ["2025-Mar", "2025-Apr"]},
    {"rows": {**ROWS, "20348.300": ("2025-03-11", "KB1000000")}},
    {"rows": {**ROWS, "20348.300": ("2025-01-11", "KB1000000")}},
    {"rows": {**ROWS, "20348.200": ("2025-03-11", "KB1000000")}},
    {"build": "20348.301"}, {"build": "26100.300"},
])
def test_optional_conflict_or_missing_evidence_has_no_update_claim(kwargs):
    result = optional_result(**kwargs)
    assert result.state == "UNKNOWN" and result.fixed_version is None
    assert not re.search(r"KB[0-9]{7}", result.reason)


def test_catalog_accepts_conventional_oob_but_not_preview_or_hotpatch():
    from fortiwatch.windows import BRANCHES, catalog

    def row(branch, rev, kind, day, kb):
        return "<tr>" + "".join(
            f"<td>{value}</td>" for value in ("LTSC", kind, day, f"{branch}.{rev}", kb)
        ) + "</tr>"

    html = "".join(
        f"<strong>Windows Server {year} (OS build {branch})</strong><table>"
        + row(branch, 100, "2025-03 B", "2025-03-11", "KB9999998")
        + row(branch, 200, "2025-03 OOB", "2025-03-14", "KB9999999")
        + row(branch, 300, "2025-03 D", "2025-03-25", "KB1000000")
        + "</table>" for year, branch in BRANCHES.items()
    )
    html += '<h2 id="windows-server-hotpatch-calendar">Hotpatch</h2>'
    releases = catalog(html)
    assert releases["20348.200"] == ("2025-03-14", "KB9999999")
    assert "20348.300" not in releases
    assert len(releases) == 6
    assert optional_result("20348.100", rows=releases).state == "UNKNOWN"
    assert optional_result("20348.200", rows=releases).state == "NOT_AFFECTED"


@pytest.mark.parametrize("kb,fixed", [("5042322", "20348.2201"), ("5046399", "20348.2751")])
def test_reviewed_winre_fix_is_separate_even_with_newer_os_build(kb, fixed):
    from fortiwatch.windows import verified_update, verified_winre_update

    xml = XML.replace(b"9999999", kb.encode()).replace(b"20348.200", fixed.encode())
    record = parse_month(xml, "2025-Mar")["CVE-2025-99999"]
    record["components"] = ["Windows BitLocker"]
    rows = {**ROWS, "20348.6016": ("2026-12-08", "KB9999001")}
    asset = AssetSoftware("11923", "20348.6016", "x64 LTSC", "Standard")
    result = evaluate_windows(json.dumps(record).encode(), asset, rows)
    assert result.state == "UNKNOWN" and result.fixed_version is None
    assert verified_update(result.reason) is None
    assert verified_winre_update(result.reason, "11923") == (fixed, "KB" + kb)
    assert verified_winre_update(result.reason, "11571") is None
    # Another KB or build cannot inherit the reviewed WinRE evidence.
    record["products"]["11923"]["fixes"][0]["Description"] = "9999999"
    invalid = evaluate_windows(json.dumps(record).encode(), asset, rows)
    assert invalid.state == "UNKNOWN"
    assert verified_winre_update(invalid.reason, "11923") is None
