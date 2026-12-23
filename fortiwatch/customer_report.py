"""Customer-facing, tenant-scoped meeting snapshot for browser PDF export."""

from __future__ import annotations

from base64 import b64encode
from datetime import UTC, datetime
from hashlib import sha256
from html import escape
from typing import cast

PRINT_SCRIPT = "document.getElementById('print-report').addEventListener('click',()=>window.print());"
PRINT_HASH = b64encode(sha256(PRINT_SCRIPT.encode()).digest()).decode()
REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
    f"base-uri 'none'; form-action 'none'; script-src 'sha256-{PRINT_HASH}'"
)

STYLES = """
* { box-sizing: border-box; }
body { margin: 0; color: #161616; background: #fff; font-family: 'IBM Plex Sans', Arial, sans-serif; }
main { max-inline-size: 52rem; margin-inline: auto; padding: 2rem 1rem; overflow-wrap: anywhere; }
h1 { margin: .5rem 0 1rem; font-size: 2rem; }
h2 { margin: 2rem 0 .5rem; font-size: 1.25rem; break-after: avoid; }
p { line-height: 1.5; margin: .5rem 0; }
.meta { color: #525252; }
.summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: 1rem; }
.summary p { border-block-start: 1px solid #8d8d8d; padding-block-start: .5rem; margin: 0; }
.summary strong { display: block; font-size: 1.5rem; }
article { break-inside: avoid; border-block-start: 1px solid #8d8d8d; padding-block: .75rem; }
h3 { margin: 0; font-size: 1rem; }
@page { size: A4; margin: 16mm; }
@media print {
 .screen { display: none; }
 main { padding: 0; }
 .summary { break-inside: avoid; }
}
"""


def render_customer_report(report: dict[str, object]) -> str:
    """Render only an allowlisted aggregate; no device records leave the server."""
    def value(key: str) -> int:
        return cast(int, report[key])

    name = escape(cast(str, report["customer"]))
    stamp = cast(datetime, report["as_of"]).astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    records = cast(list[dict[str, object]], report["advisories"])
    articles = []
    for row in records:
        identifier = escape(str(row["id"]))
        title = escape(str(row["title"] or row["id"]))
        unresolved = cast(int, row["unresolved"])
        review = cast(int, row["review"])
        next_steps = []
        if unresolved:
            next_steps.append("Planera åtgärd för bekräftat berörda enheter.")
        if review:
            next_steps.append("Bekräfta berörda enheter och kontrollera underlaget.")
        identity = f'<p class="meta">{identifier}</p>' if title != identifier else ""
        articles.append(
            f"<article><h3>{title}</h3>{identity}"
            f"<p>Återstår: {unresolved} · Behöver granskas: {review}</p>"
            f"<p><strong>Nästa steg:</strong> {' '.join(next_steps)}</p></article>"
        )
    n = value("outstanding_advisories")
    details = (
        f"<p>Visar {len(records)} av {n} öppna säkerhetsmeddelanden.</p>{''.join(articles)}"
        if records else "<p>Inga öppna fynd finns i det bedömda underlaget.</p>"
    )
    return f"""<!doctype html>
<html lang="sv"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kundrapport – Beacon</title><style>{STYLES}</style></head>
<body><main>
<p class="screen"><button type="button" id="print-report">Spara som PDF</button>
 Välj Spara som PDF. Avmarkera sidhuvud och sidfot så att webbadressen inte följer med.</p>
<h1>Kundrapport: {name}</h1>
<p class="meta">Nuläge {stamp} · Alla aktiva enheter för kunden ({value("active_devices")})</p>
<h2>Fynd per säkerhetsmeddelande och enhet</h2>
<p class="meta">En enhet kan ha flera fynd.</p>
<div class="summary">
<p>Klart <strong>{value("completed")}</strong></p>
<p>Återstår <strong>{value("unresolved")}</strong></p>
<p>Behöver granskas <strong>{value("review")}</strong></p>
</div>
<p>Verifierade firmwarefixar: {value("fixed")} · Accepterad risk: {value("accepted_risk")} ·
 Övriga avslut: {value("completed") - value("fixed") - value("accepted_risk")}.</p>
<h2>Bedömningstäckning</h2>
<p>Aktiva enheter utan någon bedömning i underlaget: <strong>{value("unassessed_devices")}</strong>.
 De räknas inte som opåverkade. Övriga enheter kan fortfarande ha fynd som behöver granskas.</p>
<h2>Prioriterade säkerhetsmeddelanden</h2>
{details}
</main><script>{PRINT_SCRIPT}</script></body></html>"""
