# UI inventory and review matrix

This is the scope inventory for Beacon UI reviews, not a second style
standard or a claim that all states passed. Read [STYLE_GUIDE.md](../STYLE_GUIDE.md)
for design rules and [DESKTOP_UI_VERIFICATION.md](DESKTOP_UI_VERIFICATION.md)
for viewport, theme, input and evidence requirements.

A **full review** starts at every route below and follows every reachable branch:
open the row, navigate to the detail, open that detail's disclosure and form,
then check its dialog, errors and return path. If an entry is not reachable with
the test role or fixture, use a synthetic fixture for that role/state or report
it explicitly as **not verified**. Do not mark the parent as covered by a
screenshot of its initial state. For a targeted change, review each affected
entry plus other surfaces using the same changed component.

## Advisory status loading and reuse

[Carbon checks](../web/tests/browser/advisories-loading.spec.mjs)
cover the initial skeleton, searchable catalog with pending counts, status
failure, absent assessments, active Work combinations and deferred count sort.
Check Overview → Advisories → detail → back, session change, named team and
unassigned. Dark desktop 1440/1512 first, then 390/320. Use shared TableView,
Carbon InlineLoading and InlineNotification. Verify no false zero result,
no horizontal overflow, keyboard sort and pointer filters. Light visual review
remains open.

## Review on every applicable entry

- **Structure:** reading order, visible title, heading/body and label/value
  alignment, common insets, peer-panel rhythm, fitting controls and text (no
  unnecessary stretching), no clipping, overlaps or accidental horizontal scroll.
- **Interaction:** opening affordance and row surface, keyboard movement, focus
  visibility and return, independent nested controls, Back and browser history.
  Compare dropdowns open and closed, forms clean/dirty/invalid/pending,
  and dialogs open/confirmed/cancelled as applicable.
- **Content and access:** long names, versions, many results, single result,
  zero records and no filter matches; loading, stale, failure/retry, and
  no access only where meaningful. For workflow pages, keep assessed evidence,
  analyst decision and verified remediation distinct. Use synthetic data;
  exercise writes only in disposable authorized tests.
- **Reference:** Dark Mode on desktop first, then 390/320 px compact reflow.
  Use the extra widths from the verification checklist when grid or breakpoint
  geometry changes. An existing theme must not get a different layout;
  dedicated Light Mode visual approval is reserved for the production gate.

Use the actual rendered view to check layout and alignment; passing an anchor test does not verify appearance.

The last column names **existing Playwright anchors**, not full coverage for
all cells in a row. A dash means no dedicated anchor was assigned yet. Record
review outcomes per ID and depth; do not convert the inventory into a set of
checked boxes shared across releases.

## Legacy frontend route and state inventory

The table below is retained for the legacy frontend and its existing anchor
checker. It is not a map of current Beacon navigation. Use the current
Beacon section below for deployed UI reviews.

| ID | Route | Open through / review | UI elements and required states | Playwright anchors |
|---|---|---|---|---|
| AUTH-01 | login | Signed-out → Sign in; expired/no grant | Wordmark, theme toggle, local user/password and validation, SSO action and error when configured, no workspace data before sign-in. | `requires customer sign-in before showing production data`; `uses local sign-in and shows the authenticated account after reloading` |
| SHELL-01 | shared | Top bar and expanded/collapsed desktop rail / compact Navigation | Wordmark, active marker, icons and focus labels, skip-to-content, all five links, open/Escape/focus return, sticky header and scroll. | `renders branded workspace navigation and keyboard-accessible theme control`; `keeps navigation and header in view and remembers icon-only navigation`; `bypasses the workspace menu and focuses deliberate route changes` |
| SHELL-02 | shared | Account → menu → sign out; theme and view history | Username/context, menu and focus, theme toggle, sign-out pending/failure, expired session, Back/Forward through nested pages. | `uses local sign-in and shows the authenticated account after reloading`; `switches themes and remembers the explicit choice`; `Back and Forward restore site, inventory search, and the same asset's findings` |
| SITES-01 | sites | Sites list → filter/search/page → row or individual count | Title and New site, workspace/site identity, status, counts, destination arrow and links, active/retired, loading/empty/pager; scoped device and finding destinations. | `Sites opens the affected devices or open findings directly with workspace and site intact` |
| SITES-02 | sites | New site → form | Name, primary Save/Add, valid/invalid/pending/error/success, closed state and concurrent submission guard, viewer has no create. | `guards a pending site write against duplicate submission`; `scopes CSV to the selected device and keeps viewers from creating sites` |
| SITES-03 | sites | Manage → rename / Retire / Restore → retired deletion dialog | Chevron, spanning mode, heading/field/action edges, single save, separate lifecycle, name confirmation, cancel/focus/linked-record rejection and permission. | `keeps Site identity separate from workspace-scoped management actions` |
| FIND-01 | findings | Findings → Needs action → sort/search/filter/Page | Page heading, coverage note and catalog link, Team/Site/Customer pickers including search/open/reset, Filters panel, Priority/Finding/Affected/Next step/Progress, KEV, long text and tooltip, no results and stale. | `approved work queue matches the PDF structure and opens an exact action`; `uses a chosen team as the Findings start view and scopes inventory, detail and export`; `Finding navigation uses an arrow and leaves no selected cell surface on return` |
| FIND-02 | findings | Needs verification and Handled → exact row | Same controls and column rhythm, empty states, incomplete evidence, recorded outcome vs verified fix, detail return to correct queue and keyboard focus. | `technician review exposes missing inputs and separates verified fixes from decisions`; `Assets opens a device-scoped queue with the same exact action layout and scoped review tabs` |
| FIND-03 | findings | Recent action notices → group → expanded devices | Permission, group headline/severity and count, unread/empty/error, expanded device links and chevron, no accidental auto-open. | `recent action notices are grouped, scoped and loaded only when opened` |
| FIND-04 | findings | Sites → scoped lists; legacy overview when configured | Site and asset drill-down, group-by, overview counts, expandable advisory/device rows, filters/sort/page, legacy action versus approved action routes, retain scope on return. | `operates the findings work queue across product, decision, sort and asset scopes`; `Back restores a site-scoped open queue and search after visiting System status` |
| DETAIL-01 | findings | Needs action / Needs verification / Handled → Finding details | Back above title, advisory or action identity, aligned What is affected/Next step, source/coverage state, device table/card, hostname before Site, version, progress, chevrons, paging and verified-fixed disclosure. | `approved work queue matches the PDF structure and opens an exact action`; `Assets opens a device-scoped queue with the same exact action layout and scoped review tabs` |
| DETAIL-02 | findings | Finding details → expand device → choose exact advisory if multiple | Nested row has full usable width; compact progress; exact advisory chooser, loading/stale/failed/missing findings, one applicability/exposure summary, vendor impact, decision control. Compare both approved detail paths. | `approved work queue matches the PDF structure and opens an exact action`; `shows evidence and keeps unknown distinct from affected` |
| DETAIL-03 | findings | Expanded device → Vendor guidance and match evidence → Source diagnostics | Open both disclosures; source links and matched remediation, descriptions, CVEs, applicable KEV/EPSS, revision/hash/rule pointers on demand; missing and failed source. Compare insets and no duplicate summary when nested. | `approved work queue matches the PDF structure and opens an exact action`; `shows exact advisory parser status on demand` |
| DETAIL-04 | findings | Expanded device → Record decision → open form and history | Decision, required reason, optional ticket, Stockholm expiry for accepted risk, validity/pending/conflict, history with actor/time. Compare same state with guidance also open, and read-only viewer/retired/stale. | `records an analyst decision with the current evidence identity`; `accepts risk through a Stockholm calendar date without a time picker`; `shows decisions oldest first with Stockholm time and actor` |
| DETAIL-05 | findings | Affected devices → Select devices → Review selected devices → dialog | Explicit selection/clear, short selection column, 2–25 on one page and one advisory, preview names/versions/original decisions, reason, save/cancel/focus, stale rejection/no partial results. No batch action on a multi-advisory group. | `batch decisions preview only explicitly selected devices and require confirmation` |
| DETAIL-06 | findings | Assets → View findings → device queue → Assessment history and CSV | Device identity/context, same three queue states, device-scoped search/sort/open detail, history cards/filters/export scope, deep link, return to its original list. Confirm export does not inherit misleading page-local search semantics. | `Assets opens a device-scoped queue with the same exact action layout and scoped review tabs`; `scopes CSV to the selected device and keeps viewers from creating sites`; `a direct device findings URL has a Back to assets fallback` |
| CAT-01 | findings | Findings → Advisory catalog | Back, search/scope/filters, date and heading sorts, affected product/version preview, severity, Site/device counts, Page, Assessment breakdown → About these counts. | `advisory catalog keeps severity, scope counts and long product names readable` |
| CAT-02 | findings | Catalog → advisory row → affected products/versions, remediation, diagnostics and associated devices | Test simultaneous nested expansions, search full product list, long platforms/versions, grouped vendor fixes collapsed and expanded per product, source diagnostics, Site impact/CMDB links, no matching/no recorded assessments. | `opens source details and CMDB devices beneath an advisory`; `advisory catalog keeps severity, scope counts and long product names readable`; `shows all branch advice once in the imported catalog without devices` |
| ASSET-01 | assets | Assets list → search/team/Site/vendor/product/lifecycle/sort/page | Title with New/Import, hostname then context, external ID and assessments/outcomes, row vs Manage vs View findings, long names and retired/empty states. | `searches the full inventory and filters and sorts server-side`; `Assets show and edit an external ID without changing the route identity` |
| ASSET-02 | assets | New asset → manual form | Site, hostname, product/model/version and identity fields, explicit unsupported products, update-dependent options, Save validation/pending/error/success. | `adds a synthetic asset through the manual form`; `keeps Fortinet Cloud separate and allows an explicit unsupported product` |
| ASSET-03 | assets | Manage → identity → Site/Customer/Team open, search, clear, add value | Cohesive label/control grid, Save changes, disabled/dirty states and stale-save error, explicit new-name flow and existing long value outside initial results. | `asset assignment searches workspace choices and requires explicit entry of new names`; `aligns Site, Team and Customer selectors and separates asset lifecycle from edits` |
| ASSET-06 | assets | New device or Edit device → Model → Add model to catalog or Edit catalog model | Scoped search, typed and existing models, physical and VM choices, focus return, desktop/mobile fit, unchanged installed firmware when choosing or saving a model. | [checkDeviceModels](../web/browser-api-review.cjs) via WEB_MODEL_ONLY=1 |
| ASSET-04 | assets | Manage → Device information and version history → lifecycle / permanent-delete dialog | Model/platform/edition and observation history, no data / transport failure, active/retired/restore, name confirmation, rejection with dependencies, cancel/keyboard return. | `shows manual asset version history`; `confirms permanent deletion only for a retired asset` |
| ASSET-05 | assets | Import assets from CMDB CSV → CSV format → preview → nested corrections/warnings → commit | Upload, template, override choices, file and reconciliation errors, existing vs new device, before/after fields, optional correction disclosure, confirmation and result. | `previews and commits a synthetic CSV through the asset view`; `previews an explicit CMDB reconciliation before applying version changes`; `previews misplaced software fields only after enabling correction` |
| ASSET-07 | assets | Inventory → Devices → Edit selected devices / Inventory → Models → Edit model name | Search and add, leave blank, reject mixed products, duplicate feedback, independent Replace action and focus return. | [Carbon model editing review](../web/tests/browser/model-editing.spec.mjs) |
| STATUS-01 | system-status | System status → Source status → Coverage details and source notices | Aligned feed panels, last complete and latest attempt, no timestamp or stale/partial/failure, progress and diagnostics, official references. | `shows current-feed status in one navigation step, above notification delivery`; `shows missing timestamps without inferring safe coverage from a feed status` |
| STATUS-02 | system-status | Notification delivery → search/status/page → open the delivery row | Device first, advisory/event/status/time, pending/failed/delivered, identifiers and attempts, steady widths after expand, empty/error/forbidden and changing page size without keeping stale cursors. | `notification delivery leads with the device at desktop and compact sizes`; `distinguishes notification loading, transport errors and analyst access`; `keeps notification and audit columns stable when expanding diagnostics` |
| AUDIT-01 | audit | Audit history → dates/events/page → open the event row for Identifiers | Workspace-wide scope, From/To Stockholm, date clearing vs event filter, date validity and no matches, time to second and repeated clock hour, Actor/Object IDs on demand. | `uses a Stockholm calendar week and lets the operator view all Audit dates`; `distinguishes empty Audit history, no filter matches, and request failure`; `shows Audit times to the second and distinguishes the repeated Stockholm hour` |

## Current Beacon (Carbon web app)

Beacon uses the current `web/app` build and navigation. The legacy anchors
above are not evidence for this app. Use `make web-check` or targeted
[Playwright specs](../web/tests/browser/) with synthetic records; verify against
the actual entry point separately. The [real-API browser check](../web/browser-api-review.cjs)
is an additional historical harness and does not by itself prove current coverage.
Review these current paths:

- Customers → New customer → name → create → detail → reload. The
  [directory integration checks](../tests/integration/test_tenant_isolation.py)
  cover permission denial, workspace isolation and audited creation.
- Advisories → Advisory details → Devices: test all Fix availability
  options, including unknown and known incompatibility, plus combined selections,
  reset, status counts and column changes. Check Site ID and the full name on
  hover/focus. See the [classification regression](../web/test-fix-availability.mjs).
- Advisories → Advisory details → Reports & export → Create internal report. Verify scope,
  loading, error/retry, clipboard, optional XLSX and focus return at wide
  and compact widths. Verify formatted paste and plain/manual clipboard fallback;
  see the [email regression](../web/test-advisory-email.mjs).
  Test download and contents with synthetic data; see the
  [workbook regression](../web/test-advisory-workbook.mjs)
  and PostgreSQL tenant checks above.
- Advisory details → Reports & export → Customer information. Check
  explicit single-customer scope, aggregate counts without hostnames or internal notes,
  and both formatted/plain-text previews; no automatic sending. Check Servers work area
  separately using the documented KB and build evidence. See [Reports](REPORTS.md).
  Do not assume a standalone customer PDF is available.
- Customers → edit customer → Sites → create, rename, decommission,
  restore and permanently delete an empty site with exact-name confirmation.
- Customers → All sites or customer Sites → site details and Devices on
  the same page. Check identical site names under different customers,
  retained searches on return, and denied/empty states using the
  [directory browser tests](../web/tests/browser/customer-directory.spec.mjs).
  `WEB_SMOKE_DIRECTORY_ONLY=1` runs the real-API directory flow through
  the final cross-customer and blocked-deletion checks, then exits.
- Settings → System status or Audit log, with current-route state and
  keyboard focus in the desktop header and compact drawer. Account has a
  separate header panel. Verify the source snapshot, recorded attempts and
  last successful sync, audit dates and event filters within the current
  workspace, and synthetic sign-out with the
  [system browser checks](../web/tests/browser/system-views.spec.mjs).
- Inventory → Firmware → Vendor → Product → Branch → Firmware. Verify
  branch/device totals, Inventory only, special-branch filter and release notes.
- Inventory → Import CSV → customer-aware preview → individual or batch
  customer/site approval → import → Customers → browse those devices. Also
  check the editable row, conflicting references, and partial approval.
- Advisories → Advisory details → Devices or Vendor advisory. Check source
  and affected versions, distinct assessed/work/completed/not affected counts,
  search and column filters, visible
  columns and their order, and filtered CSV across pages.
- Advisory details → expand a device → Next step, Assessment evidence,
  Firmware and support (when relevant), Technical details. Hidden fields remain available; current inventory and
  stale evidence are clearly distinguished. Use the row status control or
  **Select devices → Change status / Change assignee** to verify single and batch dialogs
  (customer, devices and preview, cancel, validation and save). Check that
  **Done selecting devices** clears the selection and hides the checkboxes.
  Preserve search, filters and page; view history from the row actions. A
  selection cannot include two customers. Verify assignee assignment/reassignment
  and My work with full names and audit evidence.
- Settings → Teams, Users & roles, Single sign-on, Sources, SMTP, System status,
  Audit log: check every section, enabled/disabled states, permitted editing,
  read-only presentation, error feedback, password/secret masking and return
  paths. Include Notifications and [Maintenance](../web/tests/browser/maintenance-settings.spec.mjs)
  with Operator access, unavailable service and one-time download. Check the
  [assignment bell and history](../web/tests/browser/assignment-notifications.spec.mjs)
  and [grouped server updates](../web/tests/browser/server-updates.spec.mjs).
  Check the active workspace default and all three Help guides in both languages using
  the [Help tests](../web/tests/browser/quick-start.spec.mjs). Verify the running
  version in System status and the Help → About route and the System status version link, including
  keyboard focus, both languages, copied build metadata, and bundled legal links
  using the [About tests](../web/tests/browser/about.spec.mjs).
  Enable integrations only in a disposable synthetic test configuration.
- Historical [Pilot UX browser review](../web/workspace-ux-review.cjs)
  previously exercised a 300-device synthetic advisory at 1512, 390 and 320 px alongside
  the smaller workflow fixtures. [Presentation review](../web/advisory-presentation-review.cjs)
  exercises source disclosure and column preferences. The [built frontend checks](../web/tests/browser/)
  also verify Team selection and Firmware on direct reload.

These anchors apply to the changed routes and states, not to all pilot routes
or to accessibility conformance.

## Automation and ownership

- **Carbon** is the shared component/style standard, not a map of Beacon
  routes. Its [component checklist](https://www.carbondesignsystem.com/getting-started/contributing/component-checklist)
  is the reference for documenting individual components and variants.
- **Playwright is already in this repository.** Run `make ui-review-check`
  for the inventory-to-route/test links, then `make e2e` or focused tests.
  Add geometry assertions for repeatable defects (e.g. panel inset, compact
  tag width, visible focus or overflow) and use
  [visual comparisons](https://playwright.dev/docs/test-snapshots) for stable
  synthetic states where a visual diff adds value. Use consistent Chromium,
  fonts, viewport and fixtures; inspect image diffs, never blindly regenerate.
- **Storybook is optional**, not a new dependency. Its
  [story pattern](https://storybook.js.org/docs/writing-stories) is useful for
  isolated component states. An isolated story does not replace testing the
  same component inside the actual route, nested row, modal or responsive grid.
- When adding a route, overlay, row disclosure or component variant, update the
  relevant entry and add/link a browser anchor for the new path. The legacy inventory checker validates
  legacy route links and named anchors only; update current Beacon test paths
  separately. Neither measures rendered outcomes. In the PR include:
  `ID / clicked path & deepest state / role & fixture / viewport & theme / outcome / evidence`.
  Use **pass / fail / not verified / not applicable** and say why if a relevant
  branch wasn't exercised. For a full review, account for every ID.
