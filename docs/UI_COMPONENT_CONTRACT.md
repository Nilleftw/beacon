# Beacon component contract

This is the component mapping for [STYLE_GUIDE.md](../STYLE_GUIDE.md), which
owns shared geometry and placement. Read it alongside the
[rendered review checklist](DESKTOP_UI_VERIFICATION.md); this file is not a
second design standard.
Prefer shared components over view-specific variants. A change to an approved
color, type or spacing token, or a component that looks different in two
views for the same purpose, needs explicit approval.

## Carbon compliance

Read the geometry and presentation rules below subject to the latest owner-approved Beacon visual reference in STYLE_GUIDE.md. Older Stitch and legacy examples are historical. Interaction, accessibility
and approval requirements still apply.

Treat user suggestions as input about the workflow and check the proposed
interaction against IBM's official Carbon guidelines before implementing it.
If the proposed interaction conflicts with Carbon, look up a supported Carbon
component or pattern that meets the same workflow need and propose that solution.
If meeting the need still requires an exception, explain the specific conflict
and obtain explicit approval before implementing the exception.

| Purpose | Contract | Reference |
|---|---|---|
| Layout and panels | Use shared reading edges and spacing roles; peer panels align at their tops and keep matching header/body insets. Keep domain columns separate from the page grid. See [Grid and geometry](../STYLE_GUIDE.md#4-grid-spacing-and-geometry). | [2x Grid](https://www.carbondesignsystem.com/building-blocks/foundations/2x-grid/guidelines) |
| Product and navigation | Product-name role in the top bar. Stable destinations follow the [shell specification](../STYLE_GUIDE.md#6-shell-and-interaction-contracts); desktop top navigation and compact disclosure. The compact panel closes with Escape and returns focus. Account and theme use the same square, borderless header action at 40 px desktop and 44 px compact, independent of theme. | [UI shell header](https://www.carbondesignsystem.com/building-blocks/core/components/ui-shell-header/guidelines), [left panel](https://www.carbondesignsystem.com/building-blocks/core/components/ui-shell-left-panel/guidelines) |
| Table and row actions | Use the shared standard and information-rich density roles; multiline evidence may expand. Every openable row offers a whole-row pointer shortcut and a native keyboard control. An inline disclosure uses a right/down chevron and exposes its expanded state. A separate destination uses a straight right arrow and no expanded state. Independent links, form controls and text selection do not trigger the row. Sortable headings own desktop column sorts. | [Data table](https://www.carbondesignsystem.com/building-blocks/core/components/data-table/guidelines) |
| Search and filters | Common search and clear; a separate filter reset never clears search text or changes Site. A touch tap opens a searchable list without focusing its text field; the user taps Search to type. Keyboard opening still focuses search. Keep the menu in the visible viewport when the keyboard resizes it. Table column filters use the common funnel; show it on hover/focus or while active, with a scoped Filters entry point in compact card views. Compose the official Carbon for IBM Products SidePanel and Carbon React controls, following [Filtering](https://www.carbondesignsystem.com/building-blocks/core/patterns/filtering) and [Select](https://www.carbondesignsystem.com/building-blocks/core/components/select/guidelines). A short exclusive group uses RadioButtonGroup; longer exclusive lists use Dropdown or a searchable ComboBox. Multi-select uses stable-order checkboxes. Keep package styles local to the controls; reuse before recreating. Apply selections before pagination and keep the trigger available at zero results. Search or workspace scope can remain above a table. Known page-local search is labeled. Site selection only appears where applied, and Audit says it is workspace-wide. Group-by choices switch a query, not tab panels. | [Search](https://www.carbondesignsystem.com/building-blocks/core/components/search/guidelines), [Dropdown](https://www.carbondesignsystem.com/building-blocks/core/components/dropdown/guidelines) |
| Pagination | Same footer order and control labels. Direct page selection when the total is known; ordinal and arrows otherwise. No invented totals or row-range counter. | [Pagination](https://www.carbondesignsystem.com/building-blocks/core/components/pagination/guidelines) |
| Inventory forms and feedback | Shared field and button roles, bounded desktop field columns, and separated lifecycle actions in Sites and Assets. Site uses the same searchable selector as Team and Customer in Assets; creation uses the same Site field and requires a selection. Hardware and version history are a secondary disclosure. Keep exact-name confirmation, site authorization and CSV preview. Feedback distinguishes no records, no matches, loading, failure and stale data. | [Text input](https://www.carbondesignsystem.com/building-blocks/core/components/text-input/guidelines), [Notification](https://www.carbondesignsystem.com/building-blocks/core/components/notification/guidelines), [Danger modal](https://www.carbondesignsystem.com/building-blocks/core/components/modal/guidelines) |
| Finding and audit details | Source-listed affected versions appear in a compact preview and full searchable table with platform preserved. Configuration exposure, software applicability, vendor severity and analyst decisions are distinct concepts. Diagnostics and identifiers use a secondary disclosure and keep their domain-specific names. Raw advisory, assessment and archive revisions remain in data and API evidence rather than the visible interface. About exposes the installed version and an explicit copy action for version/build support information; System status links to About by version. Audit and notification details expose only copyable correlation references, not raw internal identifiers. Certificate fingerprints remain available for identity verification. Apply [page structure](../STYLE_GUIDE.md#page-structure) to all detail entry points. | [Accordion](https://www.carbondesignsystem.com/building-blocks/core/components/accordion/guidelines) |
| Icons and accessibility | Decorative icons are hidden from assistive technology; icon buttons have accessible names and tooltips. Core Carbon icons are bundled and licensed locally. Keep the existing keyboard and contrast checks. Dark Mode is the pilot design reference; verify light color roles before production. | [Icons](https://www.carbondesignsystem.com/building-blocks/foundations/icons/guidelines), [verification](DESKTOP_UI_VERIFICATION.md) |

### Data table specifications

Use the [IBM Data Table specifications](https://www.carbondesignsystem.com/building-blocks/core/components/data-table/specifications) as the reference for actual rendered geometry, not as visual inspiration. Use Carbon's supported size variants and tokens; don't introduce alternate measurements. In the Carbon workbench, single-line tables use large rows, toolbar and pagination. Advisories use the large variant with compact, bounded previews. Reserve extra-large for tables that need it for multiline content; pair it with the large toolbar and pagination. Expanded panels retain the documented insets. Use the shared `ColumnAlignedDetails` for layouts designed to follow visible columns. The Advisory details expanded evidence panel instead uses a stable section grid, including when columns are hidden or moved. Server updates uses that same reading grid, with Next step preceding CVE findings, normal-weight secondary status and workflow labels, and separators only between finding groups. Its toolbar uses the shared expandable search. My work uses the directory summary fact layout and the same Assessment tag as Advisory details, with the separate read-only workflow Status; the aggregate Needs review count remains server-derived and the queue remains across all teams. The 2026-12-31 owner-approved Penpot reference (Server updates — Advisory details pattern) preserves current member evidence and pagination. Use the shared DeviceSelectionButton and useDeviceSelection for opt-in device batch selection in Inventory and Advisory details. Advisory product lists remain available in full in the expanded row and as filter options. Page headings are separate from DataTable titles. Column-level filters use the official [Carbon disclosure pattern](https://www.carbondesignsystem.com/building-blocks/core/patterns/disclosures#settings-and-filter-menus) (icon button, Popover, form controls and Apply) through the single shared TableView. The column trigger is a sibling of the sort button, not nested in it. Multi-select is an OR within a field and AND across fields; select-all targets the search matches, not all options or table rows.


## Deliberate functional constraints

- Native date inputs retain the system date picker and explicit Stockholm
  labeling. Display timestamps using YYYY-MM-DD HH:MM:SS with 24-hour time through
  the shared formatter; preserve the underlying instant and displayed time zone.
- The responsible-team filter is server-side text search across the inventory.
  It does not pretend a paginated subset is a complete team selector. Unassigned
  is shown on records without a team; a dedicated full-inventory unassigned
  filter would need explicit server semantics, not a local inference.
- Published versus updated and KEV priority are still available in the sort
  control. Compact views keep all sort options when headings are not shown.
- Table density is a minimum, not a reason to clip names, advisory descriptions,
  true multi-line software versions, or evidence. No palette exception or
  security verdict changes are required.


### CISA KEV tag

Use the shared `KevTag` and `SeverityTag` from
`frontend/src/AdvisoryTags.tsx` in both frontends. Follow the [approved palette](PALETTE.md#approved-beacon-advisory-tags--2026-12-22): gray KEV tag with shield,
visible KEV label, and shared severity pills. Keep Not listed distinct from
Unavailable. KEV identifies a CVE listing, not a local device verdict. Keep
applicability, status counts and filtering separate.

### Operational record disclosures

- Use the shared neutral chevron disclosure for content that opens in place.
  For tabular records, the primary label is a native button and the row is a
  pointer shortcut; keyboard and pointer open the same full-width continuation.
  Use the navigation arrow only for a destination, not for toggling content.
- Keep the row and its open continuation on one neutral surface in both themes.
  Color is reserved for an existing semantic status, severity, focus or link
  role. Selecting a record does not change it into a colored card.
- Show a short summary before the disclosure: delivery status before attempts
  and errors, audit event before identifiers, software applicability/exposure
  and decision before assessment evidence. Keep relevant device remediation
  visible without opening catalog-only product groups.

Follow Carbon’s [empty states pattern](https://www.carbondesignsystem.com/building-blocks/core/patterns/empty-states): replace an empty data table, including its column headers and count/pagination footer, with a contextual empty state. Keep available create/import or recovery actions. Retain search and filters when they can recover results; distinguish actual empty data, no matches, loading and failures. Preserve the results-region focus across loading and empty-to-populated transitions.

Use the shared pager on server-paginated operational lists and drilldowns.
Provide 25 (default), 50 and 100 and preserve scope when changing the size.
Use Page X of Y only with a real total; cursor-based logs use Page X.

Inventory follows the owner-approved 2026-12-31 Penpot reference: shared line
tabs and contextual settings links after the corresponding list; multiline
device and catalog rows use Carbon XL density. Catalog count notes accompany
the count or pagination, not the heading. Device records place Edit in the
page heading, show assignment and device facts on a bounded wrapping grid,
and separate decommission from routine actions. Branch lifecycle dates remain
source-linked and use side-by-side facts where space permits; unknown and
inventory-only evidence retains explicit labels. No changes to permissions,
assessment or inventory counting semantics.
