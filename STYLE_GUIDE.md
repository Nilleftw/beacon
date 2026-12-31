# Beacon design specification

Design and accessibility guidance for the Beacon web interface.

## 1. Authority and document ownership

**Security information should be more colorful than the interface itself.**

This file is the design authority for Beacon. The latest owner-approved,
runnable Beacon layouts and shared components take precedence over older
Stitch v8 and legacy frontend examples. Do not copy a superseded mockup or
change an approved layout based on an older screenshot. IBM Carbon remains the basis for
components, interaction, accessibility and focus. Use the project's locked
`@carbon/react` version and approved design tokens. Check each affected component against [IBM Carbon guidance](https://www.carbondesignsystem.com/)
and [Carbon React Storybook](https://react.carbondesignsystem.com/) before editing;
when the Storybook tracks a newer release, confirm support in the installed
version. This independent project is not affiliated with IBM. Desktop
workflows come first; verify compact reflow against the Dark Mode pilot
reference. See §3 for the Light Mode production gate.

| Document | Owns |
|---|---|
| This specification | Active design rules, shared layout and reading order |
| [Component contract](docs/UI_COMPONENT_CONTRACT.md) | Component and interaction mappings to the rules below |
| [Rendered UI checklist](docs/DESKTOP_UI_VERIFICATION.md) | Required release evidence and test scope |
| [UI inventory and state matrix](docs/UI_REVIEW_MATRIX.md) | Every route and nested review path, with browser test anchors |
| [Palette](docs/PALETTE.md) | Numeric color values and theme/semantic mappings |

[Contributing](CONTRIBUTING.md) covers development, evidence and safe test data.
Retired concepts and dated evidence do not override the active rules. Ask the
owner for explicit approval before implementing a deviation from the applicable
visual reference, a Carbon interaction pattern or established tokens, or making
the same component look different between views. A screenshot or mockup does not by itself approve new tokens or visual
special cases. Keep approved decisions until explicitly superseded. A missing reference is a temporary gap: keep the current surface, record
the gap in its review evidence and obtain a reference before redesigning it.
Record only explicitly approved decisions in the register below.

### Approved exceptions

| Scope | Exact exception | Approval and rationale |
|---|---|---|
| Beacon branding | Use the approved light and dark SVG wordmark and B mark. Full wordmark on desktop, mark in compact navigation and favicon; preserve aspect ratio and transparent background. | Owner approved original logo files and theme variants on 2026-12-20. |
| Compact Beacon | Team and account remain reachable from the header; compact advisory and inventory rows maintain device identity and available status/actions. Batch controls may wrap. | Owner approved compact navigation and space-saving device selection. |
| Beacon sign-in, autofilled username and password only | Where the browser exposes the autofill state, use the standard Carbon field and primary text tokens instead of the native fill tint in both themes. Keep browser autofill, keyboard focus, and forced-colors behavior. | Owner selected “Använd Carbons fältfärg” on 2026-12-12. |
| Completed normal-sized status and fully completed list counts | Use the standard readable Carbon text colour with an existing green success indicator; retain the green Completed progress indicator and percentage. Maintain exact status and count semantics. | Owner selected “Ja, grön ikon + läsbar text” on 2026-12-30 after a Light Mode normal-text contrast failure. |
| Header Team dropdown long options only | Ordinary option rows retain 40px minimum and actual height. Allow long exact team names to wrap and increase option height, without changing the trigger, other header menus or selection behaviour. | Owner selected “Ja, radbryt långa namn” on 2026-12-30 to distinguish long same-prefix team names. |

Current approved advisory design (2026-12-21/22): use the shared severity
pill and gray shield KEV tag from [Palette](docs/PALETTE.md#approved-beacon-advisory-tags--2026-12-22)
in every advisory view. Previous Stitch column orders, red KEV badges, and
different per-view tag presentations are superseded. The Overview has four
metrics: Critical advisories, Work remaining, Needs review, and My work.
Advisory details use the owner-approved 2026-12-31 compact Penpot design.
The Devices and Vendor advisory line tabs follow the shared heading. Devices
opens first, with distinct Assessed devices, Work remaining, Completed and Not
affected views and their scope-accurate counts. Genuine unaffected findings are
not Completed workflow decisions. Expanded rows put the next step before
assessment evidence; technical provenance uses a disclosure. Vendor advisory
contains the source summary and the affected/fixed evidence without forcing an
operator to read it during device work. Keep source identifiers and all
security-relevant limitations accessible. Do not duplicate counts with summary
cards or a progress bar; team progress remains available in a disclosure.

Use the [runnable UI references](web/ui-reference/README.md)
for small examples. They do not override this specification.

## 2. Information and domain hierarchy

Separate advisory and device facts with labelled lines, table cells or sentences.
Do not concatenate independent facts, statuses or actions with slash separators.
Keep literal identifiers and source text intact.

An operator must recognize severity, the affected asset/advisory, applicability
and required follow-up quickly. Recommended remediation belongs in the first
expanded finding section when available.

| Level | Content | Placement |
|---|---|---|
| Primary | Severity, asset/advisory identity, applicability, impact and follow-up | Queue rows and relevant summaries |
| Secondary | Remediation, prerequisites, vendor description, decisions, references | Expanded row or contextual panel |
| Technical | Internal IDs, hashes, rule pointers, parser details, raw evidence and jobs | Explicit technical disclosure/Diagnostics |

Keep CVEs and vendor advisory IDs visible where useful. Availability of a field
alone does not justify displaying it. One useful source link per destination is
preferable to repetitions. Remove redundant labels, badges, containers and copy.

Severity, applicability, configuration exposure, analyst workflow and source/feed
health remain distinct. Resolved is a workflow decision, not patch verification.
Vendor not affected is specific to assessed evidence. Unknown, missing coverage
and no recorded assessment never imply safety. None, Unknown and Unscored have
distinct meanings and labels as specified in PALETTE.md.

## 3. Themes and color use

Dark Mode is the design reference for current pilot work, including visual
proposals and desktop-first review. Light Mode must use the same structure,
typography, sizing and behavior; only the color roles may differ. Do not fork
a component or refit the light palette to address a layout problem. Dedicated
Light Mode visual review and any color corrections are a pre-production gate.

Use Carbon theme roles and the approved advisory token mappings in PALETTE.md. Keep independent semantic
names even when values coincide. No direct coupling between identity, severity,
workflow or health. Neutral surfaces dominate through luminance hierarchy;
chromatic color is primarily reserved for meaningful security information.

The approximately 95% neutral / 5% interactive-and-semantic visual-area guidance
is a heuristic for restraint, not a quota, acceptance threshold or pixel-count
test. Security emphasis and actual workflow needs take precedence.

The current web app uses Carbon Gray 100 and White theme interaction roles.
Button fill, link and selection marker follow the corresponding Carbon tokens.
The legacy Olympic Blue palette remains documented for the older frontend. Utilities, ordinary totals,
navigation icons and ordinary text stay neutral. Use labels/markers as well as
color. Do not make every expandable advisory title an accent-colored link.
No gradients, colored panel washes, decorative shadows or glowing treatments.

Preserve existing Light Mode surfaces and the explicit browser-local theme preference. Beacon defaults to Dark Mode when no preference is saved; reloading must not reset a chosen theme. Use theme-specific Carbon interaction roles and approved shared severity tag
colors without replacing Light Mode's neutral foundation.
Shared semantic role names remain stable across themes. Shared layout and behavior must not depend on the active theme. Before
production, verify the existing light presentation remains usable.

## 4. Grid, spacing and geometry

### Carbon reference and local application

Carbon's [2x Grid overview](https://www.carbondesignsystem.com/building-blocks/foundations/2x-grid/overview) uses an 8px geometric
mini-unit, fluid columns for page composition, and shared horizontal and
vertical alignment lines. The two-times concept is a sizing rhythm, not a
mandatory 2-by-2 arrangement or square cards. Fixed, fluid and hybrid layouts
each have a purpose: data tables can use the available width and grow in
height with their contents. Internal data columns are not page-grid columns.

| Carbon reference | Width starts at | Columns |
|---|---:|---:|
| Small | 320px | 4 |
| Medium | 672px | 8 |
| Large | 1056px | 16 |
| X-large | 1312px | 16 |
| Max | 1584px | 16 |

Carbon's [gutter guidance](https://www.carbondesignsystem.com/building-blocks/foundations/2x-grid/guidelines) distinguishes wide
(32px, default), narrow (16px) and condensed (1px) modes. Labeled form inputs
use wide mode when composing on Carbon's grid. In narrower modes the
container can extend toward the gutter to align text; text and labels do not
extend into it. These are upstream reference values, not instructions to
change the padding of existing Beacon components.

For new page scaffolds, design against the 4/8/16 column model. Keep existing
local component breakpoints when their content needs them (e.g. the 760/761px
table-to-card threshold uses available content width, not necessarily viewport
width). Note divergence when it matters, test both sides of any affected
threshold, and do not silently remap the entire app to Carbon breakpoints.
Do not invent a local grid in a single view when the shell already provides one.

### Spacing and shared edges

Use shared spacing tokens: 2, 4, 8, 12, 16, 24, 32, 40, 48 and 64px. Start with
8px within control groups, 16px within sections and 24px between separate tasks.
The [Carbon spacing scale](https://www.carbondesignsystem.com/building-blocks/foundations/spacing/overview) also uses
smaller increments for components; this is not an all-multiples-of-eight rule.
Start the title, toolbar, table and detail blocks on shared reading edges.
Give peer panels the same top line, heading/body inset and gap. Equal-weight
peers use equal spans by default; unequal spans must reflect content or
priority, not ad hoc offsets. Stack the same panels in reading order on narrow
screens without introducing horizontal page scroll.
Use relationship and alignment before adding a border or container. Remove
superseded CSS when migrating a component; do not append another override stack.

Controls use shared compact/normal desktop sizes of 32/40px. Compact screens or
coarse pointers retain at least 44px hit targets, including labels. These are
Beacon sizing adaptations. Default control radius is 0, with documented 2px
exceptions; do not change unrelated components one radius at a time.

Use the shared TableView Carbon density roles: compact (small), standard
(large), and multiline (extra-large with large toolbar/pager). Standard rows
are nominally 48px; multiline rows grow to fit real content. Keep equivalent
roles consistent and preserve usable narrow-screen row patterns.

Desktop table columns own their sort controls when available.
The toolbar still reflects the active sort and offers the choices that do not
have equivalent headings (including date basis and KEV priority). Its full
set remains available in compact mode where headings are not shown.

See the [component contract](docs/UI_COMPONENT_CONTRACT.md) for shared behavior, labels and verification.

## 5. Typography and icons

Retain licensed, locally bundled IBM Plex Sans; use Plex Mono selectively for
technical strings. No runtime font downloads. Use rem equivalents and text
scaling, sentence case, normal tracking and tabular numerals for comparable data.

| Role | Size / line height | Weight | Code |
|---|---|---|---|
| Supporting metadata | 12 / 16px | 400 | `--type-metadata` (`label-01`) |
| Operational body; table text | 14 / 20px | 400 | `--type-body` (`body-01`) |
| Advisory progress counts | 54px desktop / 42px compact | 300 | Carbon `heading-07` / `heading-06`; larger primary count, smaller total |
| Card or panel subtitle; table headers | 14 / 20px | 600 | `--type-subheading` (`heading-01`) |
| Section heading | 20 / 28px | 400 | `--type-section` (`heading-03`) |
| Page heading | 28 / 36px | 400 | `--type-page` (`heading-04`) |

Use these shared page and section roles in the current Beacon UI; older legacy
frontend examples are not authority for current screens.
Shell destination and account icons use local IBM Carbon assets at 20px;
search, clear, filter and pagination use 16px. Glyph size is independent of
the existing control target. Icon-only controls retain accessible names and
decorative icons are hidden from assistive technology. Source and license
are recorded beside Icon; there is no runtime dependency.

Same role, same token regardless of view or theme. Use
[Carbon Productive typography](https://www.carbondesignsystem.com/building-blocks/foundations/typography/type-sets)
as the reference. Ask the owner before introducing an exception or rendering the
same component differently across views.

Important uncertainty, dates and impact must not be reduced to tiny metadata.
Align names/descriptions left and comparable numbers/headings right. Do not
substitute universal bold for hierarchy or apply monospace to all identifiers.

Use Carbon icons. Assess compatibility/license and pin any package before
introducing it; a different icon family requires explicit approval.
Use designed 16px inline/table/action and 20px shell assets; avoid arbitrary
rescaling of local paths and Unicode disclosure/sort symbols. Icons inherit
text color unless they communicate a semantic state. Hide decorative icons from
assistive technology; icon-only actions have accessible names, focus and hit areas.
Do not add an icon to every heading or action.

## 6. Shell and interaction contracts

Primary navigation is Overview, Advisories, Customers, Inventory and Settings.
Overview prioritizes security work across the selected team and links to My work.
Customers owns customer and site navigation; Inventory owns Devices, Firmware
catalog and Models. Settings is a landing page for configuration, accounts,
teams, system status and audit. Help and Account are separate header actions.
Use the approved wordmark and consistent Carbon icons.

Team is a work scope, Site is a physical location and Customer is a distinct
inventory label. Team is not a permission boundary; server-side grants determine
access. A device inherits the customer's responsible team unless explicitly
overridden. Display full assignee names within work; abbreviate verified SSO
names only in the header.

The four compact global header disclosures use one visual contract: 18rem
maximum width, 16px viewport gutter and horizontal padding, a 48px text-only
heading with one divider, and 40px body-compact-01 regular action/selection
rows. Use the same Carbon layer, hover, active and selected tokens. Only
Team and Workspace show a selection checkmark; notification items may wrap
and keep secondary metadata and embedded links. Preserve native listbox
semantics for Team, links for Workspace and genuine Account actions.

Use one visible route heading and predictable navigation placement. Navigation
has a persistent current-state marker and accessible current state. Keep neutral
utility buttons; collapsed navigation must retain accessible labels and helpful
focus/hover descriptions. Review browser history and route focus deliberately if
changing the existing state-based navigation.

The Advisories Content Switcher uses All, Work remaining (default), and
Completed; distinguish no assessment from completed work. In Advisory details
use one device status selector (All devices, Work remaining, Completed), with
counts in the options. Use the same labels at compact widths. Any summary must
use truthful scope and distinguish a displayed count from a selected filter.
Do not introduce a decorative metric or a duplicate destination.

Use button hierarchy according to the task: primary, secondary/outlined,
tertiary/ghost and explicit danger. Read-only pages need no invented primary
action. Use concrete English labels. Navigation/view toggles are not primary
submit actions. Avoid duplicate actions and destinations.

Keep native selects/details where appropriate. Custom multiselects need a full
keyboard/focus/Escape/outside-click contract, long-name handling and bounded
menus. Use checkboxes for independent choices; tabs only for actual related
panels with their keyboard semantics. No cosmetic role="tab" on ordinary buttons.

### Page structure

Settings page and section descriptions use Carbon text-secondary. Keep
headings, actual status and values primary; do not mute errors, warnings,
controls, or actionable links. Use the shared settings description class
for contextual explanatory paragraphs rather than a blanket text-color
override. Longer account and setup instructions belong in Help.

- Place return navigation before the destination title, above content, with
  space separating it from the heading. Use the existing low-emphasis role.
  Carbon places [breadcrumbs](https://www.carbondesignsystem.com/building-blocks/core/components/breadcrumb/guidelines)
  in this area; a single contextual Back control with a left chevron is the Beacon adaptation,
  not a fabricated breadcrumb trail.
- Use the same reading edge for a panel’s title and its content. Adjacent
  panels start on the same row at desktop widths; keep their reading order
  when stacked. Match padding, type roles and control heights across peers.
- Put the item people open first in a device table and its stacked card.
  Keep context such as Site after the device name. A chevron signals expansion
  in place; a straight right arrow signals a separate destination. Both offer
  the whole-row pointer shortcut. Standalone actions remain
  separate and keyboard accessible.
- Use the common toolbar: search on the leading side, scope/filter/sort and
  actions grouped where appropriate, without duplicates. Put a form's Save and
  Cancel when applicable in its shared action area, not beside every input;
  follow the type of surface (in-page form, dialog or wizard) rather than
  imposing one alignment on every action. Keep destructive operations apart.
  See [Carbon tables](https://www.carbondesignsystem.com/building-blocks/core/components/data-table/guidelines) and
  [forms](https://www.carbondesignsystem.com/building-blocks/core/patterns/forms).
- Verify placement and presentation against the actual shared layouts using
  the [rendered UI checklist](docs/DESKTOP_UI_VERIFICATION.md).

## 7. Tables and progressive disclosure

Use a shared anatomy: contextual title, aligned toolbar, semantic column headers,
rows, loading/empty/error treatment, optional expansion and footer. Share small
presentation primitives while retaining per-table column schemas. Do not add
selection checkboxes without a supported batch task. In Inventory and Advisory
details, use the same opt-in Select devices control under Filter. Done selecting
devices hides the checkboxes, clears selection and returns focus to the filter.

Expanded table rows share one disclosure shell and text hierarchy. The Advisory
details evidence panel has stable Next step, Assessment evidence, and Firmware
and support sections, independent of hidden/reordered columns. Do not repeat
visible facts unless the values differ. Preserve hidden evidence and indicate
stale assessment separately from current inventory. Verify headings and values
including after columns are moved or hidden. When a table stacks into one column, keep the same
reading order and use the primary column as the anchor. A current or newly
recorded status is the exception to ordinary body text: the status value may use
the existing heading scale, with a smaller label above it. Keep quoted history
and supporting facts at the normal text size.

Default data text is the operational type style in §5; cell horizontal padding is
16px. Use the named Carbon density states in §4 and allow rows to grow;
never clip titles, uncertainty or controls to enforce a fixed height.

| Table | Primary information and behavior |
|---|---|
| Overview | Priority advisories, severity, KEV, vendor/product, work remaining and completed; My work is separately accessible |
| Advisories | CVE, title, severity and score, KEV, vendor, product, dates and progress; clear work filter |
| Advisory details | Device, Customer / Site (short site ID), model, installed firmware, first fixed, assessment, assignee, status and row actions |
| Inventory | Device before Customer / Site, vendor, model and installed firmware; separate registered product/model evidence |
| Customers / Sites | Name, responsibility, counts and destination; shared back navigation and actions |
| Settings | Clear sections and actions; destructive controls and role checks |
| System status | Source health and notification delivery; attempts/errors under diagnostics |
| Audit | Time/event; identifiers on demand; bounded history |
| Reconciliation preview | Before/after changes, problems and software corrections in review context |

Use the [approved shared advisory tags](docs/PALETTE.md#approved-beacon-advisory-tags--2026-12-22).
Severity and score belong together with matching text color, without a visible
"CVSS" prefix. A neutral KEV badge indicates catalog listing; it is not a device
verdict. Keep source severity separate from applicability and status. Display
missing scores and unavailable evidence truthfully.

Sorting controls have adequate header hit areas, active direction and `aria-sort`.
Retain explicit alternate sorts, including publication and last updated. Avoid
redundant controls unless they support unavailable/hidden-column sorts or mobile
use. Keep server pagination/filter namespaces and unknown-state behavior intact.

Use one obvious destination per row. Compact supplementary content can expand
inline; use the approved standalone detail when the task needs more space.
Nested links and actions remain independent. Vendor guidance must not require
opening parser diagnostics.

Compare neutral unstriped rows with subtle neutral zebra striping during rendered
table review. Neither choice is approved by default. Evaluate scanability and
hover/selected/expanded states on representative dense tables, dark first then
light. Retain zebra only when it improves reading without obscuring state.

At intermediate widths, review column priority/disclosure before simply widening
the table. Preserve the current useful date layout until an alternative is
visually verified. Scroll technical tables within their region. At narrow widths,
responsive rows/lists must preserve labels and associations in the accessibility
tree; CSS-generated labels and hidden headers require screen-reader verification.

Use one pager presentation with endpoint-accurate facts. Display totals/ranges
only when supplied, otherwise truthful page/bound information. Disclose first-100
limits rather than implying complete audit history. Never fabricate a last page.

## 8. Forms, feedback and accessibility

Read views distinguish initial/scoped/page loading, loaded empty, filtered empty,
denied, unavailable and retained stale data. No premature zero/no-events state.
Messages identify an appropriate recovery action without treating all transport
errors as missing authorization. Keep decision-relevant uncertainty visible.
Keep concise advisory scope and exposure warnings above results; detailed source evidence stays available in Details.

Every write exposes pending, success, failure and applicable conflict states.
Prevent duplicate submission while pending, retain drafts and associate field
errors with inputs. Keep generic login errors. File selection, preview and commit
are distinct stages; obsolete previews must be invalidated without weakening
server evidence/hash checks. Use persistent labels and concise contextual feedback.

Preserve quiet refresh: no overwritten edits, unexpected scroll, closed
investigations or stale evidence silently presented as current. Tenant scope,
authorization, exact evidence and workflow semantics do not change for appearance.

Pointer interaction retains normal Carbon idle, hover and selected states rather
than persisting a keyboard focus ring or opening a tooltip on programmatic
pointer focus. Keep DOM focus transfer and restoration, keyboard focus
indicators, tooltip hover/keyboard use, form focus and forced-colors behavior.

Target WCAG 2.2 AA. The palette contract defines actual contrast pairs and focus
construction. Provide visible unclipped focus, logical keyboard order, semantic
tables, clear expansion/sort state and focus restoration after menus/panels.
Selection/errors/security states never rely on color alone. Verify 200% zoom,
320px reflow, touch targets, reduced motion and forced colors. Avoid decorative
animation; use motion only for meaningful state transitions. Palette checks,
generated images and passing builds do not establish full accessibility.

## 9. Delivery and verification

Follow the [rendered UI checklist](docs/DESKTOP_UI_VERIFICATION.md) before
shipping a UI change. Compare approved layouts with running UI, not only
fixtures or generated concepts; inspect the actual affected entry points and
states. Apply no theme or token change without the required approval.

## 10. Reference scope

Layout references checked 2026-12-06. Carbon contributes design principles,
components and reference values; Beacon owns the operational workflow,
local tokens, responsive adaptations and release criteria. No complete Carbon or
WCAG conformance is claimed.
