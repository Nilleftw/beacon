import pytest

from fortiwatch.advisory_metadata import advisory_cvss_base_score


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
    ([entry("CVE-2026-12345", cvss(9.8)), entry("CVE-2026-12346", cvss(9.8))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(9.8)), entry(None, cvss(9.8))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(True))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(-1))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(11))], "CRITICAL", None),
    ([entry("CVE-2026-12345", cvss(9.81))], "CRITICAL", None),
    ([], None, None),
])
def test_score_for_displayed_severity(entries, severity, expected):
    assert advisory_cvss_base_score(entries, severity) == expected
