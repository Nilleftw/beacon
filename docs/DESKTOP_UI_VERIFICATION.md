# Desktop UI verification

## Required on every UI change

Use the [UI inventory and state matrix](UI_REVIEW_MATRIX.md) for scope. For a full
review, account for all rows, including nested branches; for a change, cover the
affected IDs and related shared components. Record the innermost open state.

Open each changed path in the rendered app using the same route as the user.
Inspect desktop first (1440 px), then mobile (390 px and 320 px for reflow),
using Dark Mode as the design reference during the pilot. Keep layout,
typography and behavior identical in Light Mode; only color may differ.
Dedicated Light Mode visual approval is required before production. For page
scaffolding or breakpoint changes, add the [Carbon
reference widths](../STYLE_GUIDE.md#carbon-reference-and-local-application)
and both sides of each affected local threshold; 1440/390/320 alone is not
sufficient for a grid change. Compare at least one existing view that uses the same component
or layout role, and compare the approved reference when there is one. Check
both the overview and the states affected by the change: opened detail or row,
key form or dialog, and relevant empty/error state. Use representative long
names or text so clipping and wrapping are visible.

| Check | What must hold |
|---|---|
| Navigation and actions | Back is before the title, separated from it. Primary and secondary actions look and sit like the corresponding actions elsewhere. No stranded or competing controls. |
| Alignment and spacing | Page title, toolbar, table and corresponding detail edges align. Panel heading and body share the same inset. Similar cards line up and their text has consistent density; unequal spans must have a content or priority reason. Compare variants of the same indicator side by side, including icon and label start positions and baseline in rows with short and wrapped titles. |
| Reading order | The item you open precedes its context (device before Site). Stacked layouts preserve this order. A long label does not hide a control, overlap another element, or cause page-wide scrolling. |
| Row and keyboard | An openable row responds outside the title and uses a chevron for inline expansion or a straight arrow for a destination. Nested controls retain their actions. Verify the outer card and its opened panel share the intended surface and inset, including after a real emulated touch tap and on return. Check keyboard focus. |
| Tokens and visual hierarchy | Heading, body and control roles use shared tokens. Review the rendered reference theme and keep the shared layout theme-independent. Obtain explicit approval before a token or same-component visual exception. |

Visual review is required even if Playwright is green. Turn repeatable layout
defects into assertions (for example bounding boxes, alignment, column order or
overflow), not just an element-exists test. Record tested routes, widths,
themes and states in the PR, with visual evidence when useful. Verify any
shipped pilot changes at the same entry point before reporting completion.
Report unchecked cases as unverified, not passed.

## Contrast and keyboard baselines

Use the shared components and named roles in [STYLE_GUIDE.md](../STYLE_GUIDE.md).
The [palette report](CONTRAST_REPORT.md) checks the token combinations. The
browser test `keeps sampled desktop work-queue text legible in both themes`
also resolves rendered foregrounds and backgrounds, including transparent
layers, in Chromium at 1440 × 900.

Historical contrast sample: targets covered the wordmark, current navigation link, page heading, the former three
Findings card labels, and the Filters button. The lowest observed ratio across
these seven targets was 17.94:1 in light mode and 11.19:1 in dark mode, above the
conservative 4.5:1 [WCAG text criterion](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)
used by that test. This legacy sample is not evidence for the current Beacon layout.
For current advisory tags, use the shared-component browser tests and render
both themes; distinguish the approved severity palette from KEV listing.

Keep the desktop keyboard regression for route changes, search clearing,
filters, the Danger modal, and visible focus. The compact navigation
disclosure additionally checks Escape, focus return and normal link activation.
Browser tests and palette checks are not a screen-reader review or a claim of
WCAG conformance. Additional states, non-text boundaries, zoom and assisted-use
testing remain separate checks.
