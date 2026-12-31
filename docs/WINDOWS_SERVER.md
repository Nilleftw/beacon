# Windows Server (initial support)

Select **Servers** in Beacon's header. This workspace shares customers, sites,
teams, users, permissions, audit history and finding assignment/status with
**Network & Security**. It filters the server inventory and advisory queues, not
security boundaries. Beacon does not scan servers, install updates, or access
their credentials.

## Enable the source

Open **Settings → Sources → Vendors** and enable Microsoft as an
Operator. This starts automatic Microsoft advisory sync; it is off by default.
Expand Microsoft to check release status and coverage. Offline Compose
disables the Microsoft worker and automatic sync.

For troubleshooting, an operator with source sync permission can request
one month with an authenticated, CSRF-protected
`POST /api/sources/msrc?month=YYYY-MM` while the module is enabled and online.
Check `GET /api/sources/msrc` for progress.

The worker uses the public [MSRC Security Updates CVRF API][msrc] and
[Windows Server release information][release]. No API key is required.
A successful index and monthly build catalog are persisted. The worker checks
these approximately every six hours, then imports one new or revised monthly
document per minute, starting with the newest. A failed month is retried after
30 minutes without blocking other months; an unavailable index is retried after
five minutes. A manual request is serialized with automatic work, uses a
recoverable lease, and retains the result. The current and previous two
calendar years are selected by default, using the shared
**Advisory history** setting (1–3 calendar years); previously imported
months remain eligible for revision checks. Disabling automatic sync prevents
new automatic requests but does not erase source evidence or interrupt an
already running fetch.

Index revision dates are tracked separately from vulnerability-level dates and
evidence. An unchanged CVRF document is not downloaded again. A changed
document does not reopen findings for unrelated CVEs with unchanged
vulnerability revisions. Source coverage shows verified months over known
months, not a guarantee of complete product or CVE coverage. A failed,
unavailable or outdated index, changed release pending import, or failed month
makes corresponding prior assessments stale. An unchanged, revision-confirmed
historical release remains current when the latest index confirms it.

## Import inventory

Use **Inventory → Import CSV → Windows Server CSV example** in Servers.
Use UTF-8 CSV with the customer/site, hostname, vendor `microsoft`, exact
MSRC product, installed full OS build and update revision (UBR), platform,
edition, stable external ID and observation timestamp. For example:

```csv
customer_code,customer_name,site_name,hostname,vendor,product,version,platform,edition,external_id,observed_at
DEMO,Example customer,Example site,srv01.example,microsoft,11923,20348.3207,x64 LTSC,Standard,example-0001,2025-03-10T09:00:00Z
```

The example timestamp and build are historical synthetic inventory values.
Replace them with a recent *actual* observation; do not copy today's date for
an old inventory extract. ISO timestamps require a timezone. The preview
rejects missing/wrong product/build, edition/platform, external ID and invalid
observation date. Re-import the same stable identity with a newer observation
to confirm a current build. Approve version changes in the preview; they trigger
reassessment and retain history. Never use a KB number as the version.

| Conventional x64 LTSC release | Desktop-experience CVRF product | Server Core CVRF product | Build branch |
| --- | --- | --- | --- |
| Windows Server 2019 | 11571 | 11572 | 17763 |
| Windows Server 2022 | 11923 | 11924 | 20348 |
| Windows Server 2025 | 12436 | 12437 | 26100 |

Standard and Datacenter editions with `x64 LTSC` are the initial scope.
A full build such as `20348.3207` or `10.0.20348.3207` is required. The branch
must match the exact product ID; the update revision is not optional.
Product IDs are mapping keys, not evidence that a specific device has the
product: select the correct installation type from your inventory.

## Assessments and workflow

An assessment can be verified only when the vendor product and explicit status
agree, the installed and remediation builds belong to the same conventional
LTSC cumulative update branch, Microsoft documents the exact fixed build
and KB, and installed/fix chronology agrees with the release catalog. Later
verified cumulative security builds (monthly B or out-of-band OOB) can cover an older verified fix.
A missing patch confirms **Affected** only for the six reviewed core tags in
`windows.COMPONENTS` (kernel, kernel memory, kernel-mode drivers, NTFS,
Win32 kernel subsystem and CLFS). Other recognized OS components require a
role or component check when the installed build predates the fix.
No absence of a match is treated as an unaffected verdict.

Advisory details show product and installed build, the recorded observation
time, vendor-reported impact and privilege information when confirmed, applicable
fixed build and KB, and the same claim/assign and status history as network
advisories. An observed new build and verified reassessment are separate from
a technician's workflow decision. Stale source or inventory evidence cannot
close a finding as current. Catalog corrections affecting the installed/fix
rows invalidate the finding and queue reevaluation; adding a new unrelated
release does not reopen a proven finding. Review a stale observation by
re-importing a current inventory record; review stale source evidence by
checking automatic sync and release status in **Sources**.

The default seven-day freshness thresholds are **Beacon policy defaults, not
Microsoft standards**. Administrators may set these in the Compose environment
(1–365 days), then recreate the web service:

- `BEACON_WINDOWS_OBSERVATION_MAX_AGE_DAYS`: installed-build observation age.
- `BEACON_MSRC_MAX_AGE_DAYS`: last valid authoritative source index age.
  Historical months whose exact revision is confirmed by a fresh index do not
  individually expire after this duration.

The initial Windows workflow supports CSV/export, investigation, assignment,
reassessment and [advisory reports](REPORTS.md) with confirmed Windows fix
build and KB grouping. Individual component applicability beyond the supported
conventional LTSC OS update path remains future work.
The current database reconciles candidate product pairs in bounded pages;
full-fleet throughput on very large inventories remains to be measured.

[msrc]: https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API
[release]: https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info

## Interpreting Windows coverage

Microsoft documents that [cumulative Windows Server updates][cu] include
earlier fixes. Beacon checks the [monthly LTSC release history][release] and
the exact product's MSRC Vendor Fix. The installed build and fixed build must
both be conventional B or OOB cumulative releases from the OS history, with
matching branch, consistent dates and revision order, and the exact fixed KB. An identical repeated fix counts once.
Only the explicit `SecurityHotpatchUpdate` and `Security Hotpatch Update`
alternatives are ignored on this track. Microsoft lists Hotpatch separately
in its release calendar. A Hotpatch alone never proves conventional coverage.

For example, when MSRC lists **Role: DNS Server** as Known Affected:

- **Patch covered** means the observed OS build includes the verified fix.
  This counts as Fixed. It says nothing about role presence or exploitation.
- **Needs review** with a verified fix and an older installed build means
  the OS update is missing. Without verified evidence the result remains unresolved. Check whether the role is installed and applicable, then verify
  the new build after updating. Beacon does not infer exposure.
- **Not affected** without a fix requires explicit MSRC Known Not Affected
  status for the exact product without contradictory fix evidence.

The exact tags in `beacon/windows_components.py` permit OS coverage only.
A tag alone cannot prove coverage. New tags require review of servicing scope.
Unrecognized or multiple tags, conflicting conventional updates, mismatched
KBs, ambiguous months and unsupported tracks remain unresolved. Check separate
.NET, application, firmware and ESU inventory, Hotpatch enrollment, and
preview or unsupported servicing packages independently. An OS build
cannot establish that another package or a required configuration is present.
WinRE, servicing stack, OpenSSH Features on Demand, and ambiguous separately
serviced packages remain Needs review. For reviewed WinRE KBs with exact MSRC
product and fixed WinRE build, Beacon presents a separate WinRE fix, not an OS
patch target; the installed WinRE version must be checked independently.
Microsoft documents [separate WinRE servicing][winre] and [reapplication of the latest cumulative update after
OpenSSH installation][openssh].

The overview counts each device and advisory separately, with compact display
for large counts. Hover, focus or tap the compact number to see the exact count.
Open **View server updates**
from Servers → Overview to group open findings by server and verified KB/fixed
build. The Fix column links the verified KB and shows its fixed OS or WinRE build; expand a row
for next steps and CVEs grouped by identical assessment evidence on each page. The group distinguishes
confirmed affected findings, Needs review, and pending reassessment; where
the update cannot be verified it is shown as No verified update. Grouping
does not close any findings; record a fresh installed build after patching
and wait for reassessment. The grouping view still scans relevant finding
evidence on demand; very large inventory performance needs further benchmarking.

### Upgrading from matcher v2

The v3 matcher changes the Windows assessment fingerprint. Update API and
evaluation workers together. Existing results show reassessment pending until
the worker reconciles them in tenant-scoped pages of 500 pairs. It reuses
existing jobs and appends evaluation history. No schema migration or new MSRC
download is needed. Old observations and stale source revisions still require
refresh. Changing the tag set or evidence rules requires another revision bump.

[cu]: https://learn.microsoft.com/en-us/windows/deployment/update/servicing-stack-updates

[winre]: https://learn.microsoft.com/windows-hardware/manufacture/desktop/add-update-to-winre
[openssh]: https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/openssh-server-service-wont-start-error-1053
