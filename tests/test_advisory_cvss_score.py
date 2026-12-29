import pytest

from beacon.advisory_metadata import advisory_cvss_base_score, common_cvss_rating


def entry(cve="CVE-2026-12345", *scores):
    return {"cve": cve, "scores": list(scores)}


def cvss(score, severity="CRITICAL", version="3.1"):
    return {"cvss_v3": {"version": version, "baseSeverity": severity, "baseScore": score}}


@pytest.mark.parametrize(("entries", "severity", "expected"), [
    ([entry("CVE-2026-12345", cvss(9.8))], "CRITICAL", 9.8),
    ([entry("CVE-2026-12345", cvss(0, "NONE"))], "NONE", 0.0),
    ([entry("CVE-2026-12345", cvss(9.8), cvss(9.8))], "CRITICAL", 9.8),
    ([entry("CVE-2026-12345", cvss(9.8), cvss(7.5, "HIGH"))], "CRITICAL", 9.8),
    ([entry("CVE-2026-12345", cvss(9.8), cvss(9.1))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(None))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(9.8), cvss(None))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(9.8, version="3.0"))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(9.8))], "HIGH", None),
    ([entry("CVE-2026-12345", cvss(9.8)), entry("CVE-2026-12346", cvss(9.8))], "CRITICAL", 9.8),
    ([entry("CVE-2026-12345", cvss(9.8)), entry(None, cvss(9.8))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(True))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(-1))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(11))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(9.81))], "CRITICAL", None),
    ([], None, None),
])
def test_score_for_displayed_severity(entries, severity, expected):
    assert advisory_cvss_base_score(entries, severity) == expected


def test_common_multi_cve_rating_requires_every_entry_and_score():
    first = entry("CVE-2026-126176", cvss(8.1, "HIGH"))
    second = entry("CVE-2026-126177", cvss(8.1, "HIGH"))
    entries = [first] * 4 + [second] * 3
    assert common_cvss_rating(entries, "HIGH") == {
        "scope": "common", "cvss_version": "3.1", "kind": "CVSS-B", "score": 8.1,
        "severity": "HIGH", "cve_count": 2,
    }
    assert advisory_cvss_base_score(entries, "HIGH") == 8.1
    for extra in (
        entry("CVE-2026-126177"), entry("CVE-2026-126177", cvss(8.0, "HIGH")),
        entry("CVE-2026-126177", cvss(9.1, "CRITICAL")),
        entry("CVE-2026-126177", cvss(None, "HIGH")),
        entry("CVE-2026-126177", cvss(8.1, "HIGH"), cvss(8.1, "HIGH", version="3.0")),
        entry(None, cvss(8.1, "HIGH")),
    ):
        assert advisory_cvss_base_score(entries + [extra], "HIGH") is None
        assert common_cvss_rating(entries + [extra], "HIGH") is None
