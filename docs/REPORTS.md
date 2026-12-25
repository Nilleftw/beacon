# Advisory reports and customer information

In the Network & Security or Servers work area, open an advisory, then choose
**Reports & export**. Operators, Technicians and explicitly authorized report
roles can prepare reports in their customer scope; the table's search, filters,
pagination and team selection do not limit this snapshot.

- **Create internal report** previews a cross-customer status email. It includes
  the advisory ID/title, vendor dates, advisory-level severity and positive CISA
  KEV evidence with saved catalog date (or unavailable). Counts distinguish
  unresolved, pending/uncertain, unassessed, completed and assessed not affected.
  A completed finding may be a verified fix, accepted risk or another documented
  decision; it is not automatically a patched asset.
- **Download Excel** uses the same authorized snapshot (not a refreshed view).
  It includes device names, model/product, observed firmware or Windows OS build,
  current assessment status, documented compatible fix/KB when confirmed, work
  status, assigned technician and responsible team. It is for internal use.
- **Customer information** requires selecting one customer and previews a short
  Swedish advisory update. This aggregate contains no device or site names,
  IDs, internal notes, or assignment identities. It includes documented targets
  and explicit uncertainty; no matching devices is not proof of no exposure.

Both email previews support formatted HTML and plain text. Copying rich text
doesn't send an email; the browser provides plain text fallback, and the sender
must confirm the recipient and review the result before pasting. Images may be
stripped by the recipient's mail client. The embedded wordmark derives from the
versioned Beacon logo, not a remote or tracking URL. Tables use structural row
and column headers per the [W3C WAI Tables tutorial](https://www.w3.org/WAI/tutorials/tables/).
The templates were reviewed in Chromium; final rendering and image preservation
in Outlook and Gmail have not been independently verified.

The rendered report is a timestamped, repeatable-read inventory/advisory snapshot,
not a new device scan, automated remediation or guarantee of complete coverage.
Windows evidence is limited to the supported conventional LTSC OS update path;
stale catalog or inventory assessments never yield a current verified fix. Unknown
vendor remediation remains unconfirmed and directs the reader to vendor guidance.
Only groups of unresolved devices with current, documented fixes show a patch
target; the email lists at most 12 groups with the number of additional groups
disclosed. The complete internal worksheet is limited to 5,000 devices and 500
customers; exceeding a limit fails the report rather than silently dropping rows.
No actual customer email is sent from this feature.
