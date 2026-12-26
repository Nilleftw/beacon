"""One shared brand/theme for the account and notification mail renderers."""
import pytest

from fortiwatch.mail_templates import account_html, render_email

_ORIGIN = "https://beacon.example.test"


def _assert_dark_theme(html: str) -> None:
    assert '<meta name="color-scheme" content="dark">' in html
    assert '<meta name="supported-color-schemes" content="dark">' in html
    assert "background:#161616;color:#f4f4f4" in html
    assert "max-width:600px;background:#262626" in html
    assert "color:#c6c6c6" in html
    assert 'src="cid:beacon-wordmark"' in html
    assert "src=\"http" not in html


@pytest.mark.parametrize(("subject", "title", "action"), [
    ("Beacon account invitation", "Set up your Beacon account", "Set password"),
    ("Beacon recovery email verification", "Verify your recovery email", "Verify email address"),
    ("Beacon password reset", "Reset your password", "Reset password"),
    ("Beacon password changed", "Your password was changed", None),
    ("Beacon recovery email changed", "Your recovery email was changed", None),
    ("Beacon SMTP test", "SMTP test", None),
])
def test_account_templates_share_dark_theme(subject, title, action):
    body = "Synthetic example."
    if action:
        body += f"\n\n{_ORIGIN}/example"
    html = account_html(subject, body)
    assert html is not None
    _assert_dark_theme(html)
    assert title in html
    if action:
        assert action in html
        assert "background:#0f62fe;color:#ffffff" in html
        assert "color:#78a9ff" in html
        assert f"{_ORIGIN}/example" in html


def test_notification_template_preserves_bold_cve_links_and_unsubscribe():
    html = render_email(
        "New matched security advisories", ["CVE-2026-99999: Example"],
        emphasize_cve=True,
        paragraph_links={0: ("Open advisory in Beacon", f"{_ORIGIN}/advisory")},
        footer_link=("Unsubscribe", f"{_ORIGIN}/unsubscribe"),
    )
    _assert_dark_theme(html)
    assert "<strong>CVE-2026-99999</strong>: Example" in html
    assert html.count('style="color:#78a9ff"') == 1
    assert 'style="color:#78a9ff;text-decoration:underline"' in html
    assert 'border-top:1px solid #525252;padding-top:12px' in html
    assert f'{_ORIGIN}/advisory' in html
    assert f'{_ORIGIN}/unsubscribe' in html



def test_notification_footer_links_are_small_visible_and_safe():
    from fortiwatch.mail_templates import notification_footer

    html = notification_footer(("Unsubscribe", f"{_ORIGIN}/unsubscribe"), "from vulnerability notifications.")
    assert "font-size:12px;line-height:16px" in html and "text-decoration:underline" in html
    assert html.count(f"{_ORIGIN}/unsubscribe") == 1
    assert ">Unsubscribe</a> from vulnerability notifications." in html
    assert "background:#0f62fe" not in html
    with pytest.raises(ValueError):
        notification_footer(("Unsubscribe", "javascript:alert(1)"))
    assert "Unsubscribe" not in account_html("Beacon password changed", "Password changed.")
