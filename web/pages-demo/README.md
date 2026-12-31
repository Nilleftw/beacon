# Beacon interactive demo

This standalone Vite entry uses the normal Beacon frontend and an in-memory synthetic API. It does not need a database or credentials and does not connect to Beacon deployments or live advisory feeds. The synthetic `demo-operator` sees Operator menus and both work areas. Assignment, finding status, local sign-in protection settings and selected notification preferences (including Microsoft advisory-email approval/revocation) are simulated and reset on reload; Reports & export renders synthetic snapshots. Other administrative writes, credential handling, mail, backup requests, CSV uploads and external integrations are disabled. Use fictional information only. The demo includes fictional Fortinet, Cisco, Juniper, Palo Alto Networks, Ubiquiti, MikroTik RouterOS, HPE Aruba AOS-CX, Netgate pfSense CE and Plus, and Windows Server inventory across three synthetic customers, including affected, explicitly unaffected and unknown assessments. It does not represent actual vulnerability assessments. The expanded archive-backed firmware/version examples use fictional release metadata; they are not vendor compatibility or upgrade recommendations. Real model names may show a static sample of the reviewed public lifecycle or compatibility evidence from the production reference; this is not a live vendor lookup. The explicitly synthetic retired model, all inventory, advisory IDs, assessments and remediation targets remain fictional.

From `web`, install the locked dependencies with `pnpm install --frozen-lockfile`, then run:

```sh
pnpm exec vite build --config vite.pages.config.mjs
```

Help → About identifies the static demo version from the source manifest; Copy version information includes the source revision when built from a clean Git checkout. An exported or modified
checkout reports an unrecorded revision rather than claiming a published build.
The bundled license and notices remain readable without contacting another site.

The build uses relative asset URLs so it works from a local server or any GitHub Pages project path. Preview it locally with `python3 -m http.server 4188 --bind 127.0.0.1 --directory pages-dist` and open `http://127.0.0.1:4188/`. Before publishing, verify that `.nojekyll` exists at the generated site root. Publish only that directory as the site artifact. The main Beacon image and deployment are unaffected. Review the intended released revision and all bundled notices before updating Pages.

### Required local prepublish check

From `web`, after installing the locked dependencies and Chromium
(`pnpm exec playwright install chromium`), run this **single command** on the
exact clean release checkout before updating Pages:

```sh
node pages-demo/prepublish.mjs
```

This command rebuilds `pages-dist`, verifies the required artifact files, runs
the synthetic fixture/API tests and all three existing browser reviews
(`review.mjs`, `review-expanded.mjs`, and `review-counts.mjs`) on that same
artifact. The reviews use temporary loopback HTTP servers with the actual
`/beacon/` project entry path, cover desktop Dark Mode, keyboard and mouse,
mobile layouts, all nine vendors, synthetic workflow changes and reset,
advisory/assessment/report count parity, source evidence, inventory, About
revision, and disabled real integrations. They reject external requests or
page errors. The prepublish command stops on any failed check, refuses an
unrecorded source revision, and verifies that the artifact did not change.
It prints the verified source revision, artifact digest and separate temporary
screenshot directories. No production service, CI workflow or publication
is triggered. Review the rendered screenshots and inspect the resulting
artifact before publishing it; do not rebuild between verification and
publication.

## Publish after public-release approval

Default project URL: https://nilleftw.github.io/beacon/ (no custom domain needed).
[GitHub Pages publishing instructions](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site).

1. Build and review the exact approved release checkout as described above.
   Inspect the **generated** `web/pages-dist`: no real customer names, data
   exports, secret files, source maps, advisory downloads or configuration.
   Only the static site, synthetic fixtures, brand assets, templates and
   third-party license notices belong here.
2. Ensure the repository has been approved for public access. Do not publish
   this site to a private repo expecting the demo itself to be private.
3. For the initial publish, copy only the verified artifact into a fresh
   standalone checkout (not the Beacon source repository). Run the following
   from the approved release checkout, with authenticated GitHub access:

   ```sh
   (
   set -eu
   artifact="$(pwd)/web/pages-dist"
   test -f "$artifact/index.html"
   test -f "$artifact/.nojekyll"
   publish="$(mktemp -d)"
   cp -a "$artifact/." "$publish/"
   git -C "$publish" init -b gh-pages
   git -C "$publish" add .
   git -C "$publish" commit -m "Publish Beacon interactive demo"
   git -C "$publish" remote add origin https://github.com/Nilleftw/beacon.git
   git -C "$publish" push origin HEAD:gh-pages
   )
   ```

   If the branch already exists, use a checkout of the existing `gh-pages`
   branch and replace its contents with the newly reviewed artifact; do not
   force-push or merge application source into the Pages publishing branch.
4. In repository **Settings → Pages**, choose **Deploy from a branch**,
   branch `gh-pages`, folder `/(root)` and Save. The separate branch and
   `.nojekyll` avoid rebuilding Beacon or changing the Docker image. GitHub
   still runs its Pages deployment workflow; do not retry failed deployments
   without understanding the error.
5. Verify the default URL from an unauthenticated browser: Overview, Advisory
   details, cross-customer assignment, status change, inventory and theme.
   Reload and confirm changes reset. No actual user account or real API
   requests should occur.

For later public demo updates, repeat the local build and review before updating
the artifact branch. Do not automatically publish from application pushes.

The update notification and check preference use explicitly fictional, in-memory
release state (sample v99.0.1). Dismissal and toggles reset on reload. No release
API requests, update downloads or production settings are accessed.

The API tokens page displays explicitly fictional token metadata only. Issuance, copying and revocation are disabled; no credentials or real token requests are present in the demo.
