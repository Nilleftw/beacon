# Beacon web interface

This directory contains the deployed web interface, its browser tests and a
standalone UI lab. The interface uses React and the IBM Carbon design system.
From the repository root, `make build` builds the application; `make start`
serves it with the configured API. Use `make demo-web` for the synthetic demo.

## Static interactive demo

The [interactive demo](pages-demo/README.md) runs the current deployed
frontend with a synthetic, in-memory API and no account, database or live feed.
Use this entry for the public GitHub Pages site, not the standalone UI lab.

From `web`, with Node.js 24 and pnpm 11.25.0:

```sh
pnpm install --frozen-lockfile
pnpm exec vite build --config vite.pages.config.mjs
pnpm exec playwright install chromium
node pages-demo/review.mjs
```

The reviewed static artifact is `web/pages-dist/`. See the linked guide for
previewing and publishing an approved build.

## Run the standalone UI lab

Use Node.js 24 and the pinned pnpm version in package.json.

```sh
cd web
pnpm install --frozen-lockfile
pnpm dev
```

Open the loopback URL printed by Vite. Try Advisories, opening an advisory,
editing a device status, and opening Inventory from its site. Product,
firmware and model are separate from device identity.

## What this preview can test

One workspace uses 228 synthetic devices, 150 fictional customers and
318 public vendor advisories. The snapshot contains no workplace inventory.
Inventory changes and analyst statuses are browser-local, not shared between
users. Editing firmware invalidates the snapshot assessment, but no live
backend rematching takes place. The CSV chooser is not a working importer.
Do not place workplace data in this preview, its fixture, the Git history,
PRs or CI artifacts. A separate restricted test deployment with the actual
API and storage must be verified before an approved sanitized CMDB import.

## Browser checks

Install Chromium with `pnpm exec playwright install chromium` (see
Playwright's system prerequisites). Against the running preview, set
`REVIEW_URL` to its loopback URL and run:

- `pnpm test:tables`: shared table geometry, filters and tooltips.
- `pnpm test:navigation`: shell and page destinations.
- `pnpm test:inventory`: edits, lifecycle and batch selection.
- `pnpm test:archive`: public advisory snapshot and the advisory workbench.
- `pnpm test:firmware`: firmware catalog and selectors.

Older scenario/review scripts are retained for reference and do not describe
the current test entry point. The existing main CI does not run these suites.

## API-backed application

The application uses a separate entry point in `app/` and the authenticated, same-origin
Beacon API. The advisory catalog checks exact CVEs against the latest
persisted official CISA KEV snapshot using the existing source import. Its
affected-version preview and the revision detail derive explicit Fortinet
CSAF ranges from the same authorized stored revisions. These are display
facts, not asset verdicts. If a KEV snapshot or an explicit vendor range is
unavailable, the application does not infer a result. No static enrichment files
need to be published alongside the build.
Team-aware browsing also requires the API's authenticated `/api/teams`
catalog and `team_scope` filters on assets, findings and findings overview.

Build and verify in isolation:

```sh
pnpm run build
pnpm run test:browser
```

The build goes to `dist/`. The current browser suite starts Vite preview on
loopback using the built app and intercepts requests with synthetic API responses.
Run a focused spec with `pnpm test:browser -- tests/browser/<name>.spec.mjs`.
Older manual review scripts may refer to retired layouts and labels; do not
use them as release evidence without updating and verifying their expectations. The tenant-grant tests run separately against
disposable PostgreSQL via the repository's `make integration`.

## UI pattern reference

See [ui-reference/README.md](ui-reference/README.md) for standalone Carbon
examples and their desktop Dark Mode browser checks.
