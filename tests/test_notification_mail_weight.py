"""Exercise the two real mail renderers with synthetic, unsent alert jobs."""
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from fortiwatch.external_contacts import deliver_external_alert_one
from fortiwatch.finding_alerts import deliver_finding_alert_one
from fortiwatch.mail_templates import render_email
from fortiwatch.smtp_delivery import SMTPSettings


@pytest.mark.parametrize("external", [False, True], ids=["internal", "external"])
def test_rendered_alert_emphasizes_only_cve_id(external, tmp_path):
    cve = "CVE-2026-99999"
    job = SimpleNamespace(
        id=uuid4(), tenant_id=uuid4(), customer="Synthetic Customer",
        address="synthetic@example.test", items=[{
            "cves": [cve], "critical_cves": [cve], "kev_cves": [cve],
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
