"""Global external mail keeps verified context and true per-advisory counts."""

from fortiwatch.global_advisory_recipients import global_digest_mail


def test_compact_grouped_digest():
    advisory = {
        "vendor": "fortinet",
        "id": "FG-IR-99-001",
        "cves": ["CVE-2099-1234", "CVE-2099-5678"],
        "products": ["FortiManager", "FortiAnalyzer"],
        "title": "Synthetic authentication bypass",
        "source_context": [{"cve": "CVE-2099-1234", "description": "May allow unauthorized access."}],
        "severity": "High",
        "cvss_base_score": 8.2,
        "kev_cves": ["CVE-2099-1234"],
        "devices": 17,
        "customer_name": "Sensitive company",
        "hostname": "private-device.example.test",
    }
    plain, html = global_digest_mail(
        [advisory], "https://beacon.example.test/#/advisory-recipients/unsubscribe/token"
    )
    assert html.count("17 affected devices in your subscription scope.") == 1
    assert "Counts are per advisory" in html
    assert "May allow unauthorized access." in html
    assert "FortiManager, FortiAnalyzer" in html
    assert "High 8.2" in html
    assert "KEV: CVE-2099-1234" in html
    for cve in advisory["cves"]:
        assert f'https://www.cve.org/CVERecord?id={cve}">{cve}</a>' in html
    assert "font-size:12px;line-height:16px;color:#c6c6c6;border-top" in html
    assert "Sensitive company" not in html and "private-device" not in html
    assert "#/advisories/" not in html
    assert "Unsubscribe" in plain[-1]


def test_unscored_mail_does_not_invent_score_and_escapes_title():
    advisory = {
        "vendor": "microsoft",
        "id": "CVE-2099-1234",
        "cves": ["CVE-2099-1234"],
        "products": ["Windows Server"],
        "title": "<script>unsafe</script>",
        "source_context": [{"cve": "CVE-2099-9999", "description": "Not matched"}],
        "severity": "Unscored",
        "cvss_base_score": 9.8,
        "kev_cves": [],
        "devices": 1,
    }
    plain, html = global_digest_mail(
        [advisory], "https://beacon.example.test/#/advisory-recipients/unsubscribe/token"
    )
    assert "Unscored" in html and "9.8" not in html
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "Not matched" not in html
    assert "1 affected device in your subscription scope." in plain
    assert html.count(">CVE-2099-1234</a>") == 1
