# Advisory reports and customer information

In the Network & Security or Servers work area, open an advisory, then choose
**Reports & export**. Operators, Technicians and explicitly authorized report
roles can prepare reports in their customer scope; the table's search, filters,
pagination and team selection do not limit this snapshot. Reports and one-time
mail previews cover all nine currently supported vendors, including the shared
CVE List and direct HPE Aruba and Netgate sources.

- **Create internal report** previews a cross-customer status email. It includes
  the linked CVE/advisory ID, vendor title, published date, advisory-level severity
  and positive CISA KEV evidence (or unavailable). It includes a short source description or
  impact where the current matched evidence supports one. Counts distinguish
  unresolved, pending/uncertain, unassessed, completed and assessed not affected.
  A completed finding may be a verified fix, accepted risk or another documented
  decision; it is not automatically a patched asset.
- **Download Excel** uses the same authorized snapshot (not a refreshed view).
  It includes device names, model/product, observed firmware or Windows OS build,
  current assessment status, documented compatible fix/KB when confirmed, work
  status, assigned technician and responsible team. It is for internal use.
- **Customer information** requires selecting one customer and previews a short
  advisory update in English by default; choose Swedish with the Report language selector. This aggregate contains no device or site names,
  IDs, internal notes, or assignment identities. It includes documented targets
  and explicit uncertainty; no matching devices is not proof of no exposure.
  It reports customer impact and recommended action, not internal work status,
  and includes all currently affected installed versions even when a finding has been closed.

Both email previews support formatted HTML and plain text. Copying rich text
doesn't send an email; the browser provides plain text fallback, and the sender
must confirm the recipient and review the result before pasting. Images may be
stripped by the recipient's mail client. The embedded wordmark derives from the
versioned Beacon logo, not a remote or tracking URL. Tables use structural row
and column headers per the [W3C WAI Tables tutorial](https://www.w3.org/WAI/tutorials/tables/).
The templates were reviewed in Chromium. On January 1, 2027, both the English
internal report and Swedish customer report were delivered through the configured
SMTP relay and rendered in Outlook for Mac (dark mode), preserving the inline
wordmark and visible HTML layout. The maintainer accepted this scope; separate
Gmail and mobile report-client tests were deferred.

The rendered report is a timestamped, repeatable-read inventory/advisory snapshot,
not a new device scan, automated remediation or guarantee of complete coverage.
Windows evidence is limited to the supported conventional LTSC OS update path;
stale catalog or inventory assessments never yield a current verified fix. Unknown
vendor remediation remains unconfirmed and directs the reader to vendor guidance.
CVE List CNA and direct-source first-fixed versions are shown only from the
current, exact device assessment with a source label. Model compatibility and
upgrade paths are not verified; known incompatible PAN-OS fixes are not offered.
Plain not-affected assessments are not automatically verified fixes. Scenario-
specific or CVSS Base + Threat scores are not represented as general base scores.
Internal targets group unresolved devices by product, actual installed version and known fix;
customer targets group all current affected versions. Missing fixes are clearly marked.
Each email lists at most 12 groups, with the exact number of remaining groups and devices disclosed. The complete internal worksheet is limited to 5,000 devices and 500
customers; exceeding a limit fails the report rather than silently dropping rows.
The **Send by email** action prepares an addressed server-generated preview for an internal report
or customer information. Review the full recipient and subject, then choose Send email.
SMTP must be enabled and the caller authorized. The status shows whether the configured mail server
accepted the message; this is not proof of inbox delivery. A one-time **Send notification** action
allows up to ten recipients in the selected authorized scope. It describes current affected products
and versions, not new subscriptions, assignments or internal work status. A failed or uncertain send
is not automatically retried by the user interface. The demo does not send mail.
