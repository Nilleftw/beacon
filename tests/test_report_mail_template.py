"""Canonical report previews preserve customer scope and safe export markup."""
from copy import deepcopy

import pytest

from beacon.report_mail_template import render_report_mail


@pytest.fixture
def report():
    return {
        "customer": "Synthetic & <Customer>", "title": "Original <advisory> title",
        "advisory_id": "FG-IR-99-001", "vendor": "fortinet", "severity": "High",
        "cvss_base_score": 8.8, "source_url": "https://example.test/vendor?a=2&b=3",
        "cves": ["CVE-2099-11111", "CVE-2099-11112"], "kev_matches": ["CVE-2099-11111"],
        "as_of": "2026-12-25 12:00 UTC", "published": "2026-12-24",
        "asset_count": 45, "customer_count": 2, "customer_uncertain_count": 7,
        "customer_has_unconfirmed_fix": True, "source_context": [
            {"cve": "CVE-2099-11111", "description": "Original <source> description."},
        ],
        "counts": {"affected_firmware": 38, "unresolved": 38, "needs_review": 4,
                   "unassessed": 3, "completed": 0, "fixed": 0, "risk_accepted": 0, "not_affected": 0},
        "remediation_targets": [
            {"product": "FortiManager", "installed_version": f"7.4.{i}", "count": 2,
             "fix": "No compatible fix confirmed" if i % 2 else "7.4.20"} for i in range(12)
        ],
        "remediation_target_groups_omitted": 7, "remediation_target_devices_omitted": 14,
        "rows": [{"device": "private-host.example.test", "owner": "Private assignee"}],
        "next_steps": ["Check uncertain devices."],
        "summary": "Original internal summary",
        "summaries": {"en": "Original English summary", "sv": "Original Swedish summary"},
    }


@pytest.mark.parametrize("kind,locale", [("internal", "en"), ("customer", "en"), ("customer", "sv")])
def test_canonical_template_escaped_identity_scope_and_links(report, kind, locale):
    original = deepcopy(report)
    result = render_report_mail(report, kind, locale)
    html = result["html"]
    assert report == original
    assert f'lang="{locale}"' in html
    assert "cid:beacon-wordmark" in html
    assert "background:#8a3800;color:#ffd9be" in html
    assert "background:#4d5358;color:#f2f4f8" in html
    assert "Original &lt;advisory&gt; title" in html
    assert "Original &lt;source&gt; description." in html
    assert 'width="25%"' in html and "text-align:right" not in html
    assert "https://www.cve.org/CVERecord?id=CVE-2099-11111" in html
    assert "https://example.test/vendor?a=2&amp;b=3" in html
    assert "private-host.example.test" not in html and "Private assignee" not in html
    assert "font-size:12px;line-height:16px" in html
    if kind == "internal":
        assert "Status for all 45 devices" in html
        assert result["plain"] == original["summary"]
    else:
        assert "Status for all" not in html and "Work remaining" not in html
        assert result["plain"] == original["summaries"][locale]
        assert ("38 of 45 registered devices" if locale == "en" else "38 av 45 registrerade enheter") in html
        assert ("14 devices in 7 more version groups" if locale == "en" else
                "14 enheter i 7 ytterligare versionsgrupper") in html


def test_reject_unsafe_links_and_invalid_kind_or_locale(report):
    report["source_url"] = "javascript:alert(1)"
    report["title"] = "<script>alert(1)</script>"
    result = render_report_mail(report, "customer", "en")
    assert "<script>" not in result["html"] and 'href="javascript:' not in result["html"]
    with pytest.raises(ValueError):
        render_report_mail(report, "internal", "sv")
    with pytest.raises(ValueError):
        render_report_mail(report, "other", "en")
    report["counts"] = {}
    with pytest.raises(ValueError):
        render_report_mail(report, "customer", "en")


def test_unknown_and_empty_customer_reports_never_claim_unaffected(report):
    report["asset_count"] = 0
    report["customer_uncertain_count"] = 0
    report["counts"] = {key: 0 for key in report["counts"]}
    report["remediation_targets"] = []
    report["remediation_target_groups_omitted"] = 0
    for language, phrase in [("en", "Your exposure cannot be determined"),
                             ("sv", "Det går därför inte att avgöra om ni är berörda")]:
        result = render_report_mail(report, "customer", language)
        assert phrase in result["html"]


def test_manual_notification_uses_actual_products_and_current_counts_without_subscription(report):
    report["affected_products"] = [{"product": "FortiManager", "installed_version": "7.4.9", "count": 24}]
    report["affected_products_omitted"] = 7
    report["affected_devices_omitted"] = 14
    en = render_report_mail(report, "notification", "en")
    sv = render_report_mail(report, "notification", "sv")
    for result in (en, sv):
        assert "FortiManager" in result["html"] and "7.4.<wbr>9" not in result["html"]
        assert "7.4.9" in result["html"]
        assert "Unsubscribe" not in result["html"] + result["plain"]
        assert "Private assignee" not in result["html"] + result["plain"]
        assert "Work remaining" not in result["html"] + result["plain"]
        assert "new matches" not in result["html"] + result["plain"]
    assert "Devices currently running affected software: 38" in en["html"]
    assert "14 devices in 7 more groups are not shown" in en["plain"]
    assert "Enheter som nu kör en sårbar version: 38" in sv["plain"]


def test_long_customer_subject_keeps_advisory_identifier_within_mail_limit(report):
    report["customer"] = "Long synthetic customer " * 20
    subject = render_report_mail(report, "customer", "en")["subject"]
    assert len(subject) <= 160
    assert subject.endswith(report["advisory_id"])


@pytest.mark.parametrize("language, phrase", [("en", "model compatibility not verified"),
                                              ("sv", "modellkompatibilitet ej verifierad")])
def test_source_fix_caveat_is_preserved_in_customer_html(report, language, phrase):
    report["remediation_targets"] = [{"product": "AOS-CX", "installed_version": "10.13.0003", "count": 1,
                                      "fix": "10.13.0006 (HPE CSAF; model compatibility not verified)"}]
    result = render_report_mail(report, "customer", language)
    assert phrase in result["html"] and "HPE CSAF" in result["html"]
