"""Canonical, escaped report email. Matches the approved Beacon clipboard design.

The SMTP worker embeds the same versioned wordmark using the existing CID.
Only trusted report projections are accepted, never client-supplied content.
"""
from __future__ import annotations

import re
from html import escape
from typing import Any
from urllib.parse import quote, urlsplit

BACKGROUND, PANEL, LAYER, BORDER, TEXT, MUTED, LINK = (
    "#161616", "#262626", "#393939", "#525252", "#f4f4f4", "#c6c6c6", "#78a9ff",
)
WRAP = "overflow-wrap:anywhere;word-break:break-word;"
BASE = f"font-family:Arial,Helvetica,sans-serif;color:{TEXT};font-size:16px;line-height:24px;{WRAP}"
CELL = f"padding:8px;border-bottom:1px solid {BORDER};vertical-align:top;{WRAP}"
TITLE = f"font-size:20px;line-height:28px;font-weight:400;margin:4px 0 8px;color:{TEXT};{WRAP}"
HEADING = f"font-size:16px;line-height:24px;font-weight:600;margin:16px 0 8px;color:{TEXT};"
PARAGRAPH = f"font-size:16px;line-height:24px;margin:8px 0 12px;{WRAP}"
META = f"color:{MUTED};font-size:14px;line-height:20px;margin:8px 0 12px;{WRAP}"
DISCLAIMER = f"color:{MUTED};font-size:12px;line-height:16px;margin:8px 0 0;{WRAP}"
TONES = {
    "critical": ("#a2191f", "#ffd7d9"), "high": ("#8a3800", "#ffd9be"),
    "gray": ("#525252", "#f4f4f4"), "kev": ("#4d5358", "#f2f4f8"),
}
GRADES = {"critical": "Kritisk", "high": "Hög", "medium": "Medel", "low": "Låg",
          "informational": "Information", "none": "Ingen"}
COUNT_KEYS = (
    "affected_firmware", "unresolved", "needs_review", "completed",
    "fixed", "risk_accepted", "unassessed", "not_affected",
)


def _text(value: object) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


def _p(value: object, style: str = PARAGRAPH) -> str:
    return f'<p style="{style}">{escape(str(value))}</p>'


def _heading(value: str) -> str:
    return f'<h3 style="{HEADING}">{escape(value)}</h3>'


def _safe_url(value: object) -> str | None:
    if not isinstance(value, str) or re.search(r"[\s\x00-\x1f]", value):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme == "https" and parts.hostname and not parts.username and not parts.password:
            return value
    except ValueError:
        pass
    return None


def _link(value: object, label: str) -> str:
    url = _safe_url(value)
    return (f'<a href="{escape(url, quote=True)}" style="color:{LINK};text-decoration:underline;{WRAP}" '
            f'target="_blank" rel="noopener noreferrer">{escape(label)}</a>' if url else escape(label))


def _pill(label: str, tone: str) -> str:
    background, foreground = TONES.get(tone, TONES["gray"])
    return (f'<span style="display:inline-block;background:{background};color:{foreground};font-size:14px;'
            f'line-height:20px;padding:2px 8px;border-radius:16px;white-space:nowrap;margin:0 4px 4px 0;">'
            f'{escape(label)}</span>')


def _table(columns: list[str], rows: list[list[object]]) -> str:
    width = f"{100 / len(columns):g}%"
    style = ("width:100%;border-collapse:collapse;table-layout:fixed;font-size:14px;"
             f"line-height:20px;color:{TEXT};")
    head = "".join(
        f'<th scope="col" width="{width}" style="{CELL}background:{LAYER};font-weight:600;text-align:left;'
        f'width:{width};">{escape(column)}</th>' for column in columns
    )
    body = []
    for row in rows:
        tds = []
        for i, val in enumerate(row):
            value = escape(str(val if val is not None else ""))
            if len(columns) == 4 and i in {1, 3}:
                value = re.sub(r"(\d)\.(?=\d)", r"\1.<wbr>", value)
            if i == 0:
                tds.append(f'<th scope="row" style="{CELL}font-weight:400;text-align:left;">{value}</th>')
            else:
                tds.append(f'<td style="{CELL}text-align:left;">{value}</td>')
        body.append("<tr>" + "".join(tds) + "</tr>")
    return (f'<table width="100%" cellspacing="0" cellpadding="0" style="{style}"><thead><tr>{head}</tr>'
            f'</thead><tbody>{"".join(body)}</tbody></table>')


def _kev(report: dict[str, Any], sv: bool, prominent: bool = False) -> str:
    listed = report.get("kev_matches") or []
    if bool(listed) != prominent:
        return ""
    raw = _text(report.get("kev_label"))
    known = raw in {"No listed CVEs in saved catalog", "Not listed"}
    if listed:
        text = "Har utnyttjats i attacker (CISA KEV)" if sv else "Has been used in attacks (CISA KEV)"
        if set(report.get("cves", [])) != set(listed):
            text += ": " + ", ".join(listed[:20])
            if len(listed) > 20:
                text += f" (+{len(listed) - 20} {'fler' if sv else 'more'})"
    elif sv:
        text = "CISA KEV: ingen CVE listad" if known else "CISA KEV: uppgift saknas"
    else:
        text = "CISA KEV: " + ("Not listed" if known else raw or "Unavailable")
    return _p(text, META)


def _snapshot(value: object, sv: bool) -> str:
    stamp = _text(value)
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(?::\d{2}(?:\.\d+)?)?(?:Z|\+00:00)", stamp)
    return (f"{match[1]} {match[2]} UTC" if match else
            stamp or ("Tidpunkt saknas" if sv else "Time unavailable"))


def _header(report: dict[str, Any], sv: bool, label: str, scope: str) -> str:
    cves = report.get("cves") or []
    identifier = _text(report.get("advisory_id"))
    more = (f" (+{len(cves) - 20} {'fler hos leverantören' if sv else 'more in source'})"
            if len(cves) > 20 else "")
    linked_single = bool(identifier and not cves or len(cves) == 1 and cves[0] == identifier)
    source = report.get("source_url")
    if linked_single:
        ids = _link(source, identifier)
    elif cves:
        ids = ", ".join(_link("https://www.cve.org/CVERecord?id=" + quote(cve.upper()), cve)
                        if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve, re.I) else escape(cve)
                        for cve in cves[:20]) + escape(more)
    else:
        ids = escape(identifier or ("ID saknas" if sv else "ID unavailable"))
    title = _text(report.get("title")) or identifier
    raw = _text(report.get("severity"))
    grade = GRADES.get(raw.lower(), "Ej angiven") if sv else raw.capitalize() or "Unscored"
    score = report.get("cvss_base_score")
    if isinstance(score, (int, float)) and type(score) in {int, float} and 0 <= score <= 10:
        grade += f" {score:.1f}"
    tags = _pill(grade, raw.lower()) + (_pill("KEV", "kev") if report.get("kev_matches") else "")
    context = "".join(_p((_text(entry.get("cve")) + ": " if len(cves) > 1 else "")
                         + _text(entry.get("description"))) for entry in report.get("source_context", [])[:2])
    vendor_label = identifier if identifier and cves and identifier not in cves else (
        "Leverantörens säkerhetsmeddelande" if sv else "Vendor advisory"
    )
    vendor = f'<p style="{META}">{_link(source, vendor_label)}</p>' if not linked_single else ""
    published = _text(report.get("published")) or ("Uppgift saknas" if sv else "Unavailable")
    return (
        _p(label, META) + f'<p style="font-size:20px;line-height:28px;margin:8px 0 4px;{WRAP}">'
        f'<strong>{ids}</strong></p><h2 style="{TITLE}">{escape(title)}</h2>{context}'
        f'<p style="margin:8px 0 4px;">{tags}</p>{vendor}'
        + _p(("Publicerad: " if sv else "Published: ") + published, META) + _p(scope, META)
    )


def _targets(report: dict[str, Any], customer: bool, sv: bool) -> str:
    rows = (report.get("remediation_targets") or [])[:12]
    omitted = report.get("remediation_target_groups_omitted", 0)
    if not rows and not omitted:
        return ""
    total = report["counts"]["affected_firmware" if customer else "unresolved"]
    shown = sum(row["count"] for row in rows)
    hidden = report.get("remediation_target_devices_omitted", total - shown)
    known = False
    unknown = False
    table = []
    for row in rows:
        fix = row["fix"]
        if fix == "Not confirmed":
            unknown = True
            fix = ("Kontakta leverantören för råd" if sv else
                   "Check with the vendor" if customer else "Check with vendor")
        elif fix == "No compatible fix confirmed":
            unknown = True
            fix = "Ingen kompatibel fix bekräftad" if sv else fix
        else:
            known = True
            if sv:
                fix = str(fix).replace("; verify separately", "; kontrollera separat").replace(
                    "; model compatibility not verified", "; modellkompatibilitet ej verifierad")
        table.append([row["product"], row.get("installed_version") or ("Okänd" if sv else "Unknown"),
                      row["count"], fix])
    result = _heading("Rekommenderad åtgärd" if sv else "Recommended action")
    if customer:
        result += _p("Uppdatera berörda enheter där en lämplig fix finns." if sv else
                     "Update affected devices where a suitable fix is available.")
    result += _table(["Produkt", "Sårbar version", "Enheter", "Fix / nästa steg"] if sv else
                     ["Product", "Affected version", "Devices", "Fix / next step"], table)
    if known:
        result += _p("Välj en kompatibel version som stöds." if sv else
                     "Choose a compatible, supported version." if customer else
                     "First verified fix shown. Choose a compatible, supported version.", META)
    if customer and (unknown or report.get("customer_has_unconfirmed_fix")):
        result += _p("Om en fix saknas, följ leverantörens råd." if sv else
                     "If no fix is confirmed, follow the vendor's guidance.")
    if omitted:
        result += _p(f"Visar {shown} av {total} berörda enheter. "
                     f"{hidden} enheter i {omitted} ytterligare versionsgrupper visas inte." if sv else
                     f"Showing {shown} of {total} {'affected ' if customer else ''}devices. "
                     f"{hidden} devices in {omitted} more version groups "
                     + ("are not shown." if customer else "are in Excel."))
    return result


def _customer_body(report: dict[str, Any], sv: bool) -> tuple[str, str, str]:
    counts = report["counts"]
    n, affected = report["asset_count"], counts["affected_firmware"]
    uncertain = report["customer_uncertain_count"]
    devices = ("registrerad enhet" if n == 1 else "registrerade enheter") if sv else (
        "registered device" if n == 1 else "registered devices")
    scope = f"{n} {devices} · {'Lägesbild från' if sv else 'Report as of'}: {_snapshot(report['as_of'], sv)}"
    if affected:
        impact = (f"{affected} av {n} {devices} kör en sårbar version." if sv else
                  f"{affected} of {n} {devices} {'is' if affected == 1 else 'are'} "
                  "running affected software.")
    else:
        impact = ("Inga registrerade enheter har bekräftats köra en sårbar version." if sv else
                  "No registered devices are confirmed to be running affected software.")
    body = f'<p style="{PARAGRAPH}"><strong>{escape(impact)}</strong></p>'
    if uncertain:
        body += _p(f"För {uncertain} enhet{'' if uncertain == 1 else 'er'} saknas en säker bedömning."
                   if sv else f"{uncertain} device{'' if uncertain == 1 else 's'} "
                   "could not be assessed with certainty.")
    body += _kev(report, sv, True) + _targets(report, True, sv)
    if not affected and uncertain:
        body += _heading("Rekommenderad åtgärd" if sv else "Recommended action")
    if uncertain:
        body += _p("Kontrollera även enheter där bedömningen är osäker." if sv else
                   "Check devices where the assessment is uncertain.")
    body += _kev(report, sv)
    if n:
        disclaimer = ("Bara registrerade enheter ingår. "
                      "En sårbar version innebär inte att enheten har utsatts "
                      "för en attack." if sv else "Only registered devices are included. "
                      "An affected version does not prove an attack occurred.")
    else:
        disclaimer = ("Inga registrerade enheter ingår. Det går därför inte att avgöra om ni är berörda."
                      if sv else "No registered devices are included. Your exposure cannot be determined.")
    return scope, body, disclaimer


def _internal_body(report: dict[str, Any]) -> tuple[str, str, str]:
    c = report["counts"]
    devices, customers = report["asset_count"], report["customer_count"]
    scope = (f"Report includes {customers} customer{'' if customers == 1 else 's'} · "
             f"{devices} device{'' if devices == 1 else 's'} · Report as of: "
             f"{_snapshot(report['as_of'], False)}")
    impact = f"Devices running affected software: {c['affected_firmware']}"
    body = (_kev(report, False, True) + f'<p style="{PARAGRAPH}"><strong>{impact}</strong></p>'
            + _p(f"Work remaining: {c['unresolved']}")
            + _p("Affected versions may include closed findings.", META)
            + _targets(report, False, False) + _heading(f"Status for all {devices} devices"))
    body += _table(["Status", "Devices"], [
        ["Work remaining", c["unresolved"]], ["Needs review", c["needs_review"]],
        ["Not assessed", c["unassessed"]], ["Completed", c["completed"]], ["Not affected", c["not_affected"]],
    ])
    if c["completed"] or c["fixed"] or c["risk_accepted"]:
        other = max(0, c["completed"] - c["fixed"] - c["risk_accepted"])
        detail = (f"Of the completed work: {c['fixed']} verified fix{'' if c['fixed'] == 1 else 'es'} and "
                  f"{c['risk_accepted']} accepted risk{'' if c['risk_accepted'] == 1 else 's'}")
        if other:
            detail += f" · {other} closed another way"
        body += _p(detail, META)
    steps = [_text(step) for step in report.get("next_steps", []) if not re.match(
        r"^(Plan updates for |Check with the vendor where |No work remains in this report)", _text(step))]
    if steps:
        body += (_heading("Next steps") + f'<ul style="padding-left:20px;{PARAGRAPH}">'
                 + "".join(f"<li>{escape(step)}</li>" for step in steps) + "</ul>")
    return scope, body + _kev(report, False), (
        "Only registered devices are included. "
        "A software match does not prove the vulnerability can be exploited. "
        "Unchecked devices may still be affected."
    )


def _notification_body(report: dict[str, Any], sv: bool) -> tuple[str, str, str, str]:
    """One-time current impact, never internal assignment/workflow or subscription data."""
    n = report["asset_count"]
    affected = report["counts"]["affected_firmware"]
    scope = f"{n} {'registrerade enheter' if sv else 'registered devices'} · "
    scope += ("Lägesbild från: " if sv else "Report as of: ") + _snapshot(report["as_of"], sv)
    impact = (f"Enheter som nu kör en sårbar version: {affected}" if sv else
              f"Devices currently running affected software: {affected}")
    rows = report.get("affected_products") or []
    versions = any(row.get("installed_version") for row in rows)
    groups: dict[tuple[str, str], int] = {}
    for row in rows:
        key = (row["product"], row.get("installed_version") or ("Okänd" if sv else "Unknown"))
        groups[key] = groups.get(key, 0) + row["count"]
    table = [[product, version, count] if versions else [product, count]
             for (product, version), count in groups.items()]
    body = _kev(report, sv, True) + f'<p style="{PARAGRAPH}"><strong>{escape(impact)}</strong></p>'
    lines = [impact]
    if table:
        if versions:
            label = "Berörda produkter och versioner" if sv else "Affected products and versions"
            columns = (["Produkt", "Sårbar version", "Enheter"] if sv else
                       ["Product", "Affected version", "Devices"])
        else:
            label = "Berörda produkter" if sv else "Affected products"
            columns = ["Produkt", "Enheter"] if sv else ["Product", "Devices"]
        body += _heading(label) + _table(columns, table)
        lines += [label, *["• " + " · ".join(str(value) for value in row) for row in table]]
    omitted = report.get("affected_products_omitted", 0)
    if omitted:
        shown = sum(groups.values())
        hidden = report.get("affected_devices_omitted", affected - shown)
        note = (f"Visar {shown} av {affected} berörda enheter. "
                f"{hidden} enheter i {omitted} ytterligare grupper visas inte." if sv else
                f"Showing {shown} of {affected} affected devices. "
                f"{hidden} devices in {omitted} more groups are not shown.")
        body += _p(note)
        lines.append(note)
    uncertain = report.get("customer_uncertain_count")
    if type(uncertain) is int and uncertain > 0:
        note = (f"För {uncertain} enhet{'er' if uncertain != 1 else ''} saknas en säker bedömning." if sv else
                f"{uncertain} device{'' if uncertain == 1 else 's'} could not be assessed with certainty.")
        body += _p(note)
        lines.append(note)
    advice = ("Kontrollera berörda versioner och installera en kompatibel fix som stöds om en finns."
              if sv else "Review affected versions and install a compatible, supported fix where available.")
    if affected:
        body += _heading("Rekommenderad åtgärd" if sv else "Recommended action") + _p(advice)
        lines.append(advice)
    if uncertain:
        action = ("Kontrollera även enheter där bedömningen är osäker." if sv else
                  "Check devices where the assessment is uncertain.")
        body += _p(action)
        lines.append(action)
    body += _kev(report, sv)
    disclaimer = ("Bara registrerade enheter ingår. En sårbar version innebär inte att enheten har utsatts "
                  "för en attack." if sv else "Only registered devices are included. "
                  "An affected version does not prove an attack occurred.")
    if not n:
        disclaimer = ("Inga registrerade enheter ingår. Det går därför inte att avgöra om ni är berörda."
                      if sv else "No registered devices are included. Your exposure cannot be determined.")
    cves = report.get("cves") or []
    grade = _text(report.get("severity"))
    grade = GRADES.get(grade.lower(), "Ej angiven") if sv else grade.capitalize() or "Unscored"
    score = report.get("cvss_base_score")
    if isinstance(score, (int, float)) and type(score) in {int, float} and 0 <= score <= 10:
        grade += f" {score:.1f}"
    from beacon.internal_advisory_report import _cve_links, _kev_text

    source = _safe_url(report.get("source_url"))
    identifier = _text(report.get("advisory_id"))
    cve_label = ", ".join(cves[:20]) if cves else identifier
    if len(cves) > 20:
        cve_label += f" (+{len(cves) - 20} {'fler hos leverantören' if sv else 'more in source'})"
    plain_lines = [
        cve_label,
        _text(report.get("title")), grade,
        *[(_text(entry.get("cve")) + ": " if len(cves) > 1 else "") + _text(entry.get("description"))
          for entry in report.get("source_context", [])[:2]],
        *([f"{identifier}: {source}"] if source else []), *_cve_links(cves, identifier),
        ("Publicerad: " if sv else "Published: ") + _text(report.get("published")),
        scope, _kev_text(cves, report.get("kev_matches") or [], _text(report.get("kev_label")), sv=sv),
        *lines, disclaimer,
    ]
    return scope, body, disclaimer, "\n".join(plain_lines)


def render_report_mail(report: dict[str, Any], kind: str, locale: str) -> dict[str, str]:
    """Return server-generated preview and mail bodies; no recipient or sender data in templates."""
    if (kind not in {"customer", "internal", "notification"} or locale not in {"en", "sv"}
            or kind == "internal" and locale != "en"):
        raise ValueError("Invalid report kind or locale")
    counts = report.get("counts") or {}
    required = ("affected_firmware",) if kind == "notification" else COUNT_KEYS
    if not all(type(counts.get(key)) is int and counts[key] >= 0 for key in required):
        raise ValueError("Incomplete report counts")
    sv = locale == "sv"
    if kind == "customer":
        scope, body, disclaimer = _customer_body(report, sv)
        label = ("Sårbarhetsinformation" if sv else "Vulnerability information")
        label += " · " + _text(report["customer"])
        plain = report["summaries"][locale]
    elif kind == "notification":
        scope, body, disclaimer, plain = _notification_body(report, sv)
        label = "Sårbarhetsnotis" if sv else "Advisory notification"
        if report.get("customer"):
            label += " · " + _text(report["customer"])
        plain = label + "\n" + plain
    else:
        scope, body, disclaimer = _internal_body(report)
        label, plain = "Internal advisory report", report["summary"]
    if not isinstance(plain, str) or not plain:
        raise ValueError("Missing report summary")
    suffix = " · " + _text(report["advisory_id"])
    prefix = "Beacon: "
    subject = prefix + label[:max(0, 160 - len(prefix) - len(suffix))] + suffix
    # Header uses only bounded, single-line text. HTML contains no active markup,
    # links use HTTPS, and the sole image is the stable local CID.
    html = (
        f'<div lang="{locale}" style="{BASE}"><table role="presentation" width="100%" cellspacing="0" '
        f'cellpadding="0" style="background:{BACKGROUND};border-collapse:collapse;table-layout:fixed;">'
        f'<tr><td align="center"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
        f'style="max-width:600px;background:{PANEL};border-collapse:collapse;table-layout:fixed;{BASE}">'
        f'<tr><td style="padding:24px 16px;{BASE}"><img src="cid:beacon-wordmark" alt="Beacon" width="156" '
        f'style="display:block;max-width:100%;height:auto;color:{TEXT};">'
        + _header(report, sv, label, scope) + body + _p(disclaimer, DISCLAIMER)
        + "</td></tr></table></td></tr></table></div>"
    )
    return {"subject": subject, "html": html, "plain": plain}
