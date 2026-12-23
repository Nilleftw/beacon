# Beacon / Carbon UI reference

Start here when choosing a UI pattern. [STYLE_GUIDE.md](../../STYLE_GUIDE.md)
is the authority; the examples do not override it or authorize redesigns.
Imports are directly from the locked Carbon React package (`@carbon/react`
1.122.1 at introduction). These examples use synthetic data only. They are a
standalone Vite entry point, not an app route or deployment target. No API,
login, database, external fonts or runtime data fetches are needed.

Run from `web` with its existing pinned package manager:

```sh
pnpm install --frozen-lockfile
pnpm dev:ui-reference
```

Open the loopback address that Vite prints. To verify the production build
locally, with Playwright's Chromium already installed:

```sh
pnpm build:ui-reference
pnpm test:ui-reference
```

| Example | IBM rule and React story | What the reference demonstrates |
|---|---|---|
| Device table | [Data table specifications](https://www.carbondesignsystem.com/building-blocks/core/components/data-table/specifications), [Sorting story](https://react.carbondesignsystem.com/?path=/story/components-datatable-sorting--default) | Use Carbon's large row and toolbar variants. Sort on the heading and use the native toolbar search. |
| Vendor filter | [Filtering pattern](https://www.carbondesignsystem.com/building-blocks/core/patterns/filtering), [Dropdown guidelines](https://www.carbondesignsystem.com/building-blocks/core/components/dropdown/guidelines), [Filterable MultiSelect story](https://react.carbondesignsystem.com/?path=/story/components-multiselect--filterable) | Search a list of vendor choices and combine selections in one category. Typing in the picker searches its options, not the table. This is a standalone category-filter example, not a replacement for the existing shared column filters. |
| Review dialog | [Modal guidelines](https://www.carbondesignsystem.com/building-blocks/core/components/modal/guidelines), [Modal story](https://react.carbondesignsystem.com/?path=/story/components-modal--default) | State the number of selected devices and name the action. Initial focus lands on the required input. Escape cancels without changing rows and returns focus to the launcher. |
| Batch review | [Data table guidelines](https://www.carbondesignsystem.com/building-blocks/core/components/data-table/guidelines), [Batch actions story](https://react.carbondesignsystem.com/?path=/story/components-datatable-batch-actions--default), [Inline notification story](https://react.carbondesignsystem.com/?path=/story/components-notifications-inline--default) | Batch bar appears with a selection and matches row height. Select all applies to visible rows. Filter changes clear selection; a successful review changes only selected devices, clears the selection, announces the result and moves focus to the persistent filter because the launcher is gone. Nothing persists across reload. This is not an audit or permission example. |

When adapting one of these patterns, report the exact IBM rule/story and the
rendered route, theme, viewport and states checked. Include pointer and keyboard
results, untested paths and any approved exception. Confirm the current story
API against the installed package before copying a new variant.

**Verification (2026-12-10):** Chromium/Playwright at 1440 × 900 in Carbon
Gray 100. Verified the nominal 48 px table header, body row, toolbar and batch
bar; pointer search and filter; keyboard sort, visible row selection and modal
activation; initial focus, Escape and focus return without a change; required
input and keyboard submission; scoped row updates, success feedback and cleared
selection. Inspected rendered screenshots of the table and open modal. No
exceptions apply to these examples. The current Beacon SVG product header is not part of this historical harness.
No pilot, other browser, assistive-technology or Light Mode verification is
claimed.
