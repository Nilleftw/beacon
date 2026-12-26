"""Exercise the two real mail renderers with synthetic, unsent alert jobs."""
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from fortiwatch.external_contacts import deliver_external_alert_one
from fortiwatch.finding_alerts import _external_alert_context, deliver_finding_alert_one
from fortiwatch.mail_templates import external_alert_html, render_email
from fortiwatch.smtp_delivery import SMTPSettings


@pytest.mark.parametrize("external", [False, True], ids=["internal", "external"])
def test_rendered_alert_emphasizes_only_cve_id(external, tmp_path):
    cve = "CVE-2026-99999"
    job = SimpleNamespace(
        id=uuid4(), tenant_id=uuid4(), customer="Synthetic Customer",
        address="synthetic@example.test", items=[{
            "cves": [cve], "critical_cves": [cve], "kev_cves": [cve],
            "advisory_title": "Synthetic advisory", "matched_product": "FortiManager",
            "matched_version": "7.4.9", "cve_details": {cve: {
                "description": "Remote code execution", "severity": "CRITICAL", "score": None,
            }},
        }] * 2,
    )
    engine = MagicMock()
    engine.begin.return_value.__enter__.return_value.execute.return_value.one_or_none.return_value = job
    settings = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")
    messages = []

    def capture(*_args, **kwargs):
        messages.append(kwargs)

    if external:
        result = deliver_external_alert_one(engine, settings, "https://beacon.example.test", capture)
    else:
        result = deliver_finding_alert_one(engine, settings, capture)
    assert result == "ACCEPTED"
    assert len(messages) == 1
    message = messages[0]
    plain = message["body"]
    html = message["html_body"]
    if external:
        assert f"{cve}: 2 new matches (Critical, KEV)" in plain
        assert f'href="https://www.cve.org/CVERecord?id={cve}">{cve}</a>' in html
        assert 'background:#a2191f;color:#ffd7d9' in html
        assert 'Synthetic advisory' in html and 'Remote code execution' in html
        assert 'FortiManager 7.4.9 (2 new matches)' in html
        assert 'FortiManager 7.4.9 (2 new matches)' in plain
        assert 'background:#4d5358;color:#f2f4f8' in html
        assert 'text-decoration:underline' in html
        assert '>Unsubscribe</a>' in html
        assert html.count('#/contact-notifications/unsubscribe/') == 1
        assert '#/contact-notifications/unsubscribe/' in plain
        assert 'If the button does not work' not in html
        assert 'background:#0f62fe' not in html
    else:
        assert f"{cve}: 2 matches (includes Critical, KEV)" in plain
        assert f"<strong>{cve}</strong>: 2 matches (includes Critical, KEV)" in html
    assert html.count("<strong>") == 1
    assert "<strong>" not in plain
    (tmp_path / "digest.html").write_text(html)
    (tmp_path / "digest.txt").write_text(plain)


def test_cve_emphasis_is_opt_in_and_does_not_insert_unescaped_text():
    paragraphs = ["CVE-2026-99999: <img>&", "Unrelated CVE-2026-1234: text", "CVE-2026-bad: text"]
    assert "<strong>" not in render_email("Other email", paragraphs)
    html = render_email("Notification", paragraphs, emphasize_cve=True)
    assert "<strong>CVE-2026-99999</strong>: &lt;img&gt;&amp;" in html
    assert html.count("<strong>") == 1


def test_external_alert_handles_kev_only_and_missing_details():
    html = external_alert_html("Customer <example>", [("CVE-2099-11111", 1, "", None, True,
                               [("Vendor advisory title unavailable", "", ["Product unavailable"])])],
                               "https://beacon.example.test/unsubscribe")
    assert "Customer &lt;example&gt;" in html
    assert "1 new match" in html and ">KEV</span>" in html
    assert ">Critical</span>" not in html
    assert "CVSS" not in html
    assert "A device may be affected by more than one CVE." in html
    assert html.count("https://beacon.example.test/unsubscribe") == 1
    empty = external_alert_html("Customer", [], "https://beacon.example.test/unsubscribe")
    assert "No CVE details are available" in empty
    assert "0 affected" not in empty
    with pytest.raises(ValueError):
        external_alert_html("Customer", [], "javascript:alert(1)")
    with pytest.raises(ValueError):
        external_alert_html("Customer", [("CVE-2099-11111<bad>", 1, "Critical", None, True, [])],
                            "https://beacon.example.test/unsubscribe")


def test_external_staged_context_is_scoped_and_never_uses_unrelated_or_inventory_text():
    one, two = "CVE-2099-11111", "CVE-2099-11112"
    row = {
        "vendor": "fortinet", "product": "fortimanager", "version": "7.4.9",
        "hostname": "private-host.example.test", "advisory_title": "Synthetic advisory",
        "matched_cves": [one, two], "matched_impacts": ["Unscoped impact"],
        "source_descriptions": [{"cve": one, "text": "A complete source-specific description."},
                                {"cve": "CVE-2099-99999", "text": "Unrelated source description."}],
        "matched_cvss_scores": [{"cve": one, "severity": "CRITICAL", "score": 9.8},
                                {"cve": one, "severity": "CRITICAL", "score": 9.9}],
    }
    context = _external_alert_context(row, [one, two])
    assert context["matched_product"] == "FortiManager"
    assert context["matched_version"] == "7.4.9"
    assert context["cve_details"][one]["description"] == "A complete source-specific description."
    assert context["cve_details"][one]["score"] is None
    assert context["cve_details"][two]["description"] is None
    assert context["cve_details"][two]["score"] is None
    assert "private-host" not in repr(context) and "Unrelated" not in repr(context)
    unknown = _external_alert_context(
        {**row, "product": "private-product-name", "version": "private version"}, [one],
    )
    assert unknown["matched_product"] is None and unknown["matched_version"] is None


def test_external_numeric_score_and_product_counts_only_when_evidence_agrees():
    cve = "CVE-2099-11111"
    job = SimpleNamespace(
        id=uuid4(), tenant_id=uuid4(), customer="Synthetic Customer", address="synthetic@example.test",
        items=[
            {"cves": [cve], "critical_cves": [cve], "kev_cves": [],
             "advisory_title": "Title A", "matched_product": "Windows Server 2022",
             "matched_version": "20348.100", "cve_details": {cve: {"severity": "CRITICAL", "score": 9.8}}},
            {"cves": [cve], "critical_cves": [cve], "kev_cves": [],
             "advisory_title": "Title B", "matched_product": "Windows Server 2025",
             "matched_version": "26100.100", "cve_details": {cve: {"severity": "CRITICAL", "score": 9.9}}},
        ],
    )
    engine = MagicMock()
    engine.begin.return_value.__enter__.return_value.execute.return_value.one_or_none.return_value = job
    settings = SMTPSettings("127.0.0.1", 587, "starttls", "sender@example.test")
    messages = []
    assert deliver_external_alert_one(engine, settings, "https://beacon.example.test",
                                      lambda *args, **kw: messages.append(kw)) == "ACCEPTED"
    html = messages[0]["html_body"]
    assert "Title A" in html and "Title B" in html
    assert "Windows Server 2022 20348.100 (1 new match)" in html
    assert "Windows Server 2025 26100.100 (1 new match)" in html
    assert ">Critical</span>" in html and "Critical 9.8" not in html and "Critical 9.9" not in html


def test_personal_exact_matched_rating_omits_conflicting_and_missing_numeric_scores():
    from fortiwatch.personal_advisories import _matched_mail_rating

    cve, second = "CVE-2099-11111", "CVE-2099-11112"
    item = {"cve": cve, "severity": "CRITICAL", "score": 9.8}
    assert _matched_mail_rating({"matched_cvss_scores": [item]}, {cve}) == {
        "mail_severity": "CRITICAL", "mail_score": 9.8,
    }
    assert _matched_mail_rating({"matched_cvss_scores": [item]}, {cve, second}) == {
        "mail_severity": "CRITICAL", "mail_score": None,
    }
    assert _matched_mail_rating({"matched_cvss_scores": [item, {**item, "score": 9.9}]}, {cve}) == {
        "mail_severity": "CRITICAL", "mail_score": None,
    }
    assert _matched_mail_rating({"matched_cvss_scores": [{"cve": second, "severity": "HIGH"}]}, {cve}) == {
        "mail_severity": None, "mail_score": None,
    }
