import { expect, test, type Locator, type Page } from "@playwright/test";

async function openColumn(page: Page, name: string) {
  const desktop = page.getByRole("button", { name, exact: true });
  const button = desktop.or(page.getByRole("button", { name: "Filters", exact: true }));
  await button.click();
  const panel = page.getByRole("dialog");
  await expect(panel).toBeVisible();
  return { button, panel };
}

async function applyColumn(page: Page, name: string, value: string, type: "checkbox" | "radio" = "radio") {
  const { panel } = await openColumn(page, name);
  const option = panel.getByRole(type, { name: value, exact: true });
  const control = panel.getByRole("combobox");
  if (type === "radio" && await control.count()) {
    await control.click();
    await panel.getByRole("option", { name: value, exact: true }).click();
  } else {
    await option.focus();
    await option.press("Space");
    await expect(option).toBeChecked();
  }
  await panel.getByRole("button", { name: "Apply filters", exact: true }).click();
}

async function chooseDropdown(trigger: Locator, choice: string | { label: string }) {
  await trigger.scrollIntoViewIfNeeded();
  await trigger.click();
  const id = await trigger.getAttribute("aria-controls");
  if (!id) throw new Error("Dropdown did not open");
  const list = trigger.page().locator(`[id="${id}"]`);
  const option = typeof choice === "string" ? list.locator(`[role="option"][data-value=${JSON.stringify(choice)}]`) : list.getByRole("option", { name: choice.label, exact: true });
  await option.click();
}

async function goToWorkspaceView(page: Page, name: string) {
  const menu = page.getByRole("navigation", { name: "Workspace" });
  await expect(menu).toBeVisible();
  const button = menu.getByRole("button", { name: "Navigation", exact: true });
  const link = menu.getByRole("link", { name, exact: true });
  if (await button.isVisible() && !(await link.isVisible())) await button.click();
  await link.click();
}

const context = {
  name: "Synthetic Customer A",
  coverage: "CURRENT_RSS_ONLY",
  applicability_limit: "NO_NEGATIVE_SAFETY_VERDICTS",
  advisory_description_coverage: { available: 49, total: 50 },
};
const siteA = "123e4567-e89b-12d3-a456-426614174000";
const siteB = "123e4567-e89b-12d3-a456-426614174001";

const findings = [
  {
    asset_id: "asset-a",
    site_id: siteA,
    vendor: "fortinet",
    vendor_advisory_id: "FG-IR-26-247",
    latest_revision_sha256: "a".repeat(64),
    latest_asset_fingerprint: "b".repeat(64),
    match_state: "AFFECTED",
    exposure_state: "UNKNOWN",
    reason: "explicit known_affected rule matches installed product and version",
    evidence_pointers: ["/vulnerabilities/2/product_status/known_affected/0"],
    evaluated_at: "2026-11-25T12:00:00Z",
    hostname: "manager.example",
    product: "fortimanager",
    version: "7.4.9",
    source_url: "https://filestore.fortinet.com/fortiguard/psirt/example.json",
    advisory_title: "Improper certificate validation in RADIUS protocol",
    advisory_description: { text: "Fortinet reports that a rogue RADIUS server may impersonate the legitimate server.",
      source_url: "https://fortiguard.fortinet.com/psirt/FG-IR-26-247",
      sha256: "d".repeat(64), fetched_at: "2026-11-27T11:00:00Z" },
    source_descriptions: [{ cve: "CVE-2026-126232",
      text: "The matched RADIUS vulnerability may allow server impersonation.",
      source_url: "https://fortiguard.fortinet.com/psirt/FG-IR-26-247",
      source_pointer: "/vulnerabilities/2/references/0" }],
    matched_cves: ["CVE-2026-126232"],
    matched_impacts: ["Improper access control"],
    matched_cvss_scores: [{ cve: "CVE-2026-126232", severity: "HIGH",
      cvss_version: "3.1", source_pointer: "/vulnerabilities/2/scores/0" }],
    evaluation_stale: false,
    workflow_state: "NEW",
  },
  {
    asset_id: "asset-b",
    site_id: siteB,
    vendor: "fortinet",
    vendor_advisory_id: "FG-IR-26-247",
    latest_revision_sha256: "a".repeat(64),
    latest_asset_fingerprint: "c".repeat(64),
    match_state: "UNKNOWN",
    exposure_state: "UNKNOWN",
    reason: "unsupported installed version or build",
    evidence_pointers: [],
    evaluated_at: "2026-11-25T12:00:00Z",
    hostname: "unknown.example",
    product: "fortimanager",
    version: "7.4.9 build6002",
    source_url: "https://filestore.fortinet.com/fortiguard/psirt/example.json",
    advisory_title: "Improper certificate validation in RADIUS protocol",
    matched_cves: [],
    matched_cvss_scores: [],
    evaluation_stale: true,
    recheck_reason: "ASSET",
    workflow_state: "RECHECK_PENDING",
  },
];

test.beforeEach(async ({ page }) => {
  await page.route("**/auth/session", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/findings/overview?*", (route) => {
    const all = new URL(route.request().url()).searchParams.get("include_unresolved") === "true";
    const groups = [{ vendor: "fortinet", advisory_id: "FG-IR-26-247",
      title: "Improper certificate validation in RADIUS protocol", affected_assets: 1,
      open_decisions: 1, completed_decisions: 0,
      matched_severity: "HIGH",
      published_date: "2026-11-10", updated_date: "2026-11-16",
      advisory_severity: "HIGH", cves: ["CVE-2026-126232"],
      affected_products: ["FortiManager", "FortiAnalyzer"],
      site_impact: [
        { site_id: siteA, site_name: "Synthetic Site", affected_assets: 1, uncertain_assets: 0 },
        { site_id: siteB, site_name: "Synthetic Other Site", affected_assets: 0, uncertain_assets: 2 },
      ],
      component: "API",
      descriptions: [{ cve: "CVE-2026-126232", text: "RADIUS certificate validation may allow server impersonation.",
        source_url: "https://fortiguard.fortinet.com/psirt/FG-IR-26-247" }],
      unresolved_assets: 1, pending_recheck: 0, no_product_status_assets: 1,
      not_affected_assets: 1 }];
    return route.fulfill({ json: { items: all ? [...groups, { vendor: "fortinet",
      advisory_id: "FG-IR-26-210", title: "Synthetic unresolved advisory",
      affected_assets: 0, unresolved_assets: 1, pending_recheck: 0,
      no_product_status_assets: 0, not_affected_assets: 0,
      source_incomplete: true }] : groups,
      total_groups: all ? 2 : 1, vendor_options: ["fortinet", "cisco"], affected_advisories: 1, affected_assets: 1,
      open_affected_findings: 1,
      unresolved_assessments: 2, no_product_status_assessments: 1,
      not_affected_assessments: 1 } });
  });
  await page.route(/\/api\/findings\?.*advisory_id=/, (route) => {
    const scoped = new URL(route.request().url()).searchParams.has("asset_id");
    return route.fulfill({ json: { items: scoped ? [findings[0]] : [...findings, {
      ...findings[1], asset_id: "asset-c", hostname: "no-status.example",
      evaluation_stale: false, reason: "advisory has no FortiOS product status",
    }, { ...findings[1], asset_id: "asset-d", hostname: "vendor-excluded.example",
      match_state: "NOT_AFFECTED", evaluation_stale: false,
      reason: "explicit known_not_affected rule matches installed FortiOS version",
    }] } });
  });
  await page.route(/\/api\/findings\?limit=25&match_state=/, (route) => route.fulfill({
    json: { items: findings.filter((item) => item.match_state === "UNKNOWN") },
  }));
  await page.route("**/api/context", (route) => route.fulfill({ json: context }));
  await page.route("**/api/findings?limit=25", (route) => route.fulfill({ json: { items: findings } }));
  await page.route("**/api/findings?limit=25&vendor=fortinet", (route) => route.fulfill({ json: { items: findings } }));
  await page.route("**/api/assets?limit=25", (route) => route.fulfill({ json: { items: [
    { id: "asset-a", site_id: siteA, hostname: "manager.example", vendor: "fortinet", product: "fortimanager",
      version: "7.4.9", last_verified_at: "2026-11-25T12:00:00Z",
      assessment: { affected: 1, unknown: 0, pending_recheck: 0 } },
  ] } }));
  await page.route("**/api/sites", (route) => route.fulfill({ json: { items: [
    { id: siteA, name: "Synthetic Site" },
    { id: siteB, name: "Synthetic Other Site" },
  ] } }));
  await page.route("**/api/sites?selected_site_id=*", (route) => route.fulfill({ json: { items: [
    { id: siteA, name: "Synthetic Site" },
    { id: siteB, name: "Synthetic Other Site" },
  ] } }));
  await page.route("**/api/audit?*", (route) => route.fulfill({ json: { items: [
    { id: "event-1", actor_id: "synthetic-actor", action: "ASSET_CREATED",
      object_id: "asset-a", created_at: "2026-11-25T12:00:00Z" },
  ] } }));
  await page.route("**/api/notifications?limit=25", (route) => route.fulfill({ json: { items: [
    { id: "synthetic-event", asset_id: "asset-a", vendor_advisory_id: "FG-IR-26-247",
      event_type: "NEW_AFFECTED", status: "PENDING", attempts: 0,
      last_error_type: null, created_at: "2026-11-25T12:00:00Z" },
  ] } }));
});

test("opens site findings in the authorized workspace from the MSP overview", async ({ page }) => {
  const workspaceB = "323e4567-e89b-12d3-a456-426614174000";
  await page.route("**/api/msp/overview?*", (route) => {
    const search = new URL(route.request().url()).searchParams.get("search");
    return route.fulfill({ json: { has_more: false, items: search === "unmatched" ? [] : [{
      workspace_id: workspaceB, workspace: "Synthetic Customer B", site_id: siteB,
      site: "Remote Site", assets: 8, affected_assets: 3, open_findings: 4, uncertain_assets: 2,
    }] } });
  });
  await page.route(`**/api/context?workspace_id=${workspaceB}`, (route) =>
    route.fulfill({ json: { ...context, name: "Synthetic Customer B" } }));
  await page.route("**/api/sites?selected_site_id=*&workspace_id=*", (route) =>
    route.fulfill({ json: { items: [{ id: siteB, name: "Remote Site" }] } }));
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await goToWorkspaceView(page, "Sites");
  const link = page.getByRole("link", { name: "View open findings for Remote Site in Synthetic Customer B" });
  await expect(link).toBeVisible();
  await expect(page.getByText("Synthetic Customer B", { exact: true })).toBeVisible();
  await page.getByRole("searchbox", { name: "Search sites or workspaces" }).fill("unmatched");
  await expect(page.getByText("No sites match your search.")).toBeVisible();
  await page.getByRole("searchbox", { name: "Search sites or workspaces" }).clear();
  const scoped = page.waitForRequest((request) => {
    const url = new URL(request.url());
    return url.pathname === "/api/findings/overview" && url.searchParams.get("workspace_id") === workspaceB
      && url.searchParams.get("site_id") === siteB;
  });
  await expect(link.locator(".row-navigation")).toBeVisible();
  await link.locator("xpath=ancestor::tr").locator('[data-label="Assets"]').click();
  await scoped;
  await expect(page.getByRole("combobox", { name: "Site for findings and asset impact" })).toHaveAttribute("data-value", siteB);
  await expect(page.getByText("Synthetic Customer B", { exact: true })).toBeVisible();
});

test("keeps Site identity separate from workspace-scoped management actions", async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const workspaceA = "323e4567-e89b-12d3-a456-426614174000";
  const workspaceB = "323e4567-e89b-12d3-a456-426614174001";
  await page.route(/\/api\/context\?workspace_id=/, route => route.fulfill({
    json: { ...context, tenant_id: workspaceA, can_manage_sites: true },
  }));
  await page.route("**/api/msp/overview?*", route => route.fulfill({ json: { items: [
    { workspace_id: workspaceA, workspace: "Synthetic Customer A", site_id: siteA,
      site: "Local Site", assets: 1, affected_assets: 1, open_findings: 1, uncertain_assets: 0 },
    { workspace_id: workspaceB, workspace: "Synthetic Customer B", site_id: siteB,
      site: "Remote Site", assets: 1, affected_assets: 1, open_findings: 1, uncertain_assets: 0 },
  ] } }));
  await page.goto(`/?page=sites&workspace=${workspaceA}`);
  await page.getByRole("button", { name: "Filter by lifecycle", exact: true }).click();
  await expect(page.getByRole("radio", { name: "Active sites" })).toBeChecked();
  await page.keyboard.press("Escape");
  const local = page.getByRole("row", { name: /^View open findings for Local Site/ });
  await expect(local.getByRole("rowheader").getByRole("button")).toHaveCount(0);
  const manage = local.locator('[data-label="Actions"]').getByRole("button", { name: "Manage Local Site" });
  const chevron = manage.locator("svg path");
  await expect(chevron).toBeVisible();
  const closed = await chevron.getAttribute("d");
  await manage.press("Enter");
  await expect(manage).toHaveAttribute("aria-expanded", "true");
  await expect(chevron).not.toHaveAttribute("d", closed!);
  const panel = page.getByRole("region", { name: "Manage Local Site" });
  await expect(panel).toBeVisible();
  await expect(panel.getByRole("textbox", { name: "Site name" })).toHaveCSS("min-height", "44px");
  const lifecycle = panel.getByRole("group", { name: "Lifecycle" });
  await expect(lifecycle.getByRole("button", { name: "Retire site" })).toBeVisible();
  expect(await lifecycle.getByRole("button", { name: "Retire site" }).evaluate((node) => node.closest("form"))).toBeNull();
  for (const theme of ["light", "dark"]) {
    if (await page.locator("html").getAttribute("data-theme") !== theme) {
      await page.getByRole("button", { name: `Switch to ${theme} mode`, exact: true }).click();
    }
    await expect(panel.getByRole("heading")).toHaveCSS("font-weight", "400");
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
      await page.mouse.move(10, 70);
      await page.screenshot({ path: testInfo.outputPath(`sites-open-1440-${theme}.png`), animations: "disabled" });
    }
  }
  for (const width of [760, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    const field = panel.getByRole("textbox", { name: "Site name" });
    const [bounds, form, input] = await Promise.all([
      local.boundingBox(), panel.boundingBox(), field.boundingBox(),
    ]);
    expect(form!.width).toBeGreaterThan(bounds!.width - 28);
    expect(input!.width).toBeGreaterThan(form!.width - 36);
    expect(input!.width).toBeGreaterThan(200);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1" && width === 320) {
      await panel.scrollIntoViewIfNeeded();
      await page.screenshot({ path: testInfo.outputPath("sites-open-320-dark.png"), animations: "disabled" });
    }
  }
  await manage.press("Enter");
  await expect(manage).toHaveAttribute("aria-expanded", "false");
  await expect(page.getByRole("row", { name: /Remote Site/ }).getByRole("button")).toHaveCount(0);
});

test("updates idle inventory without losing edits or scroll position", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, can_assign_team: true } }));
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.clock.install();
  let requests = 0;
  let version = "7.4.9";
  let unavailable = false;
  let holdNextRead = false;
  let readHeld = false;
  let releaseRead = () => {};
  await page.route("**/api/assets?limit=25", async (route) => {
    requests++;
    if (holdNextRead) {
      holdNextRead = false;
      await new Promise<void>((resolve) => { releaseRead = resolve; readHeld = true; });
    }
    if (unavailable) return route.fulfill({ status: 503 });
    return route.fulfill({ json: { total: 15, items: Array.from({ length: 15 }, (_, index) => ({
      id: `asset-${index}`, site_id: siteA, hostname: index === 0 ? "manager.example" : `other-${index}.example`,
      vendor: "fortinet", product: "fortimanager", version,
      last_verified_at: "2026-11-25T12:00:00Z",
      assessment: { affected: 1, unknown: 0, pending_recheck: 0 },
    })) } });
  });
  await page.route("**/api/assets/asset-0", (route) => route.fulfill({ json: {
    platform: null, edition: null, model: null, observations: [], observations_truncated: false,
  } }));
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  const manager = page.getByRole("row").filter({ has: page.getByRole("rowheader").filter({ hasText: "manager.example" }) });
  await expect(manager).toContainText("7.4.9");
  await expect(page.locator(".auto-refresh-note:visible")).toHaveText("Auto-updates when idle");
  await expect(page.getByRole("button", { name: "Refresh", exact: true })).toHaveCount(0);
  const initialRequests = requests;
  version = "7.4.10";
  await page.clock.fastForward(31_000);
  await expect(manager).toContainText("7.4.10");
  expect(requests).toBeGreaterThan(initialRequests);

  // A read already in flight must not apply if editing begins before it finishes.
  version = "7.4.12";
  holdNextRead = true;
  await page.clock.fastForward(31_000);
  await expect.poll(() => readHeld).toBe(true);
  await manager.getByRole("button", { name: /^Manage / }).click();
  const input = page.getByLabel("Software version", { exact: true });
  await input.fill("7.4.11");
  await input.blur();
  const beforeEditing = requests;
  const completed = page.waitForResponse((response) => response.url().endsWith("/api/assets?limit=25"));
  releaseRead();
  await completed;
  await page.clock.fastForward(31_000);
  await expect(input).toHaveValue("7.4.11");
  await expect(manager).toContainText("7.4.10");
  expect(requests).toBe(beforeEditing);

  await manager.getByRole("button", { name: /^Manage / }).click();
  await page.evaluate(() => window.scrollTo(0, 300));
  const position = await page.evaluate(() => window.scrollY);
  expect(position).toBeGreaterThan(0);
  await page.clock.fastForward(31_000);
  expect(await page.evaluate(() => window.scrollY)).toBe(position);
  expect(requests).toBe(beforeEditing);

  await page.evaluate(() => {
    window.scrollTo(0, 0);
    (document.activeElement as HTMLElement | null)?.blur();
  });
  unavailable = true;
  await page.clock.fastForward(31_000);
  await expect(page.getByText("Automatic update failed. Displayed data may be stale; retrying automatically when idle.")).toBeVisible();
  await expect(manager).toContainText("7.4.10");
  unavailable = false;
  await page.clock.fastForward(31_000);
  await expect(manager).toContainText("7.4.12");
  await expect(page.getByText("Automatic update failed. Displayed data may be stale; retrying automatically when idle.")).toHaveCount(0);
});

test("refreshes the overview in place but pauses expanded investigations", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.clock.install();
  let requests = 0;
  let affected = 1;
  await page.route("**/api/findings/overview?*", (route) => {
    requests++;
    return route.fulfill({ json: {
      items: [{ vendor: "fortinet", advisory_id: "FG-IR-26-247", title: "Synthetic polling advisory",
        affected_assets: affected, open_decisions: affected, unresolved_assets: 0,
        pending_recheck: 0, no_product_status_assets: 0, not_affected_assets: 0 }],
      total_groups: 1, affected_advisories: 1, affected_assets: affected,
      open_affected_findings: affected, unresolved_assessments: 0,
      no_product_status_assessments: 0, not_affected_assessments: 0,
    } });
  });
  await page.goto("/");
  const advisory = page.getByRole("row", { name: /Synthetic polling advisory/ });
  await expect(advisory).toContainText("1 device");
  affected = 2;
  await page.clock.fastForward(31_000);
  await expect(advisory).toContainText("2 devices");
  const button = advisory.getByRole("button", { name: /Synthetic polling advisory/ });
  await button.click();
  await expect(page.getByRole("region", { name: "CMDB devices for FG-IR-26-247" })).toBeVisible();
  const beforeExpanded = requests;
  affected = 3;
  await page.clock.fastForward(31_000);
  expect(requests).toBe(beforeExpanded);
  await expect(button).toHaveAttribute("aria-expanded", "true");
  await expect(advisory).toContainText("2 devices");
  await button.click();
  await page.evaluate(() => {
    window.scrollTo(0, 0);
    (document.activeElement as HTMLElement | null)?.blur();
  });
  await page.clock.fastForward(31_000);
  await expect(advisory).toContainText("3 devices");
});

test("opens the Cisco summary and official source beneath an IOS XE advisory", async ({ page }) => {
  const source = "https://www.cisco.com/.well-known/csaf/2026/cisco-sa-synthetic.json";
  await page.route(/\/api\/findings\?.*advisory_id=/, (route) => route.fulfill({ json: { items: [{
    ...findings[0], vendor: "cisco", vendor_advisory_id: "cisco-sa-synthetic",
    hostname: "ios-xe.example", product: "ios_xe", version: "17.9.1x1", source_url: source,
    matched_cves: ["CVE-2026-900001"], matched_cvss_scores: [], source_descriptions: [],
    advisory_title: "Synthetic IOS XE advisory",
  }] } }));
  await page.route("**/api/findings/overview?*", (route) => route.fulfill({ json: {
    items: [{ vendor: "cisco", advisory_id: "cisco-sa-synthetic", title: "Synthetic IOS XE advisory",
      cves: ["CVE-2026-900001"], affected_products: ["Cisco IOS XE Software", "Meraki MX"],
      affected_version_groups: [{ product: "Cisco IOS XE Software", versions: ["17.9.4", "17.9.10"] }],
      affected_assets: 1, open_decisions: 1,
      unresolved_assets: 0, pending_recheck: 0, not_affected_assets: 0,
      no_product_status_assets: 0, advisory_description: "Synthetic vendor summary.", source_url: source }],
    total_groups: 1, affected_advisories: 1, affected_assets: 1, open_affected_findings: 1,
    unresolved_assessments: 0, no_product_status_assessments: 0, not_affected_assessments: 0,
  } }));
  await page.goto("/");
  const product = page.getByRole("row", { name: /Synthetic IOS XE advisory/ }).locator('[data-label="Affected products"]');
  await expect(product).toContainText("17.9.4, 17.9.10");
  await expect(product).not.toContainText("17.9.1x1");
  await expect(product).toContainText("Meraki MX");
  await expect(product).toContainText("Versions not available");
  await page.getByRole("button", { name: /Synthetic IOS XE advisory/i }).click();
  const detail = page.getByRole("region", { name: "Details for cisco-sa-synthetic" });
  await expect(detail.getByText("Synthetic vendor summary.")).toBeVisible();
  await expect(detail.getByRole("link", { name: "Open official Cisco CSAF export" })).toHaveAttribute("href", source);
  await expect(page.getByRole("button", { name: /ios-xe\.example/ })).toBeVisible();
  const software = page.getByRole("row", { name: /ios-xe\.example/ }).locator('[data-label="Software"]');
  await expect(software).toContainText("Cisco / IOS XE");
  await expect(software).not.toContainText("ios_xe");
  await expect(software.locator(".software-release")).toHaveText("17.9.1x1");
  await page.locator(".overview-table").screenshot({ path: "/tmp/fortiwatch-ios-xe-overview.png" });
});

test("opens source details and CMDB devices beneath an advisory", async ({ page }) => {
  await page.route("**/api/advisories/fortinet/FG-IR-26-247/revisions/*", (route) => route.fulfill({
    json: { content_sha256: "a".repeat(64), parse_status: "PARSED",
      imported_at: "2026-11-25T12:00:00Z", issues: [],
      fortinet_remediations: { incomplete: false, items: [
        { vulnerability_index: 2, pointer: "/vulnerabilities/2/remediations/0",
          product_ids: ["FortiManager"], details: "Upgrade FortiManager to the vendor-listed fixed release." },
      ] } },
  }));
  await page.route("**/api/findings/overview?*", (route) => route.fulfill({ json: {
    items: [{ vendor: "fortinet", advisory_id: "FG-IR-26-247", revision_sha256: "f".repeat(64),
      title: findings[0].advisory_title, advisory_severity: "HIGH", matched_severity: "HIGH",
      cves: findings[0].matched_cves, affected_products: ["FortiManager", "FortiAnalyzer"],
      affected_assets: 1, unresolved_assets: 1, pending_recheck: 0, no_product_status_assets: 1,
      not_affected_assets: 1, component: "API",
      descriptions: [{ cve: "CVE-2026-126232", text: "RADIUS certificate validation may allow server impersonation.",
        source_url: "https://fortiguard.fortinet.com/psirt/FG-IR-26-247" }],
      site_impact: [{ site_id: siteA, site_name: "Synthetic Site", affected_assets: 1, uncertain_assets: 0 },
        { site_id: siteB, site_name: "Synthetic Other Site", affected_assets: 0, uncertain_assets: 2 }],
    }],
    total_groups: 1, affected_advisories: 1, affected_assets: 1, open_affected_findings: 1,
    unresolved_assessments: 1, no_product_status_assessments: 1, not_affected_assessments: 1,
  } }));
  await page.setViewportSize({ width: 1920, height: 1080 });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Findings", exact: true })).toBeVisible();
  await expect(page.getByLabel("Finding overview counts")).toContainText("Needs action");
  await expect(page.getByRole("row", { name: /Improper certificate validation/ })).toContainText("1");
  await expect(page.getByRole("row", { name: /Improper certificate validation/ })
    .getByLabel("Vendor CVSS severity HIGH")).toBeVisible();
  await expect(page.getByRole("article")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Show detailed findings" })).toHaveCount(0);
  await page.screenshot({ path: "/tmp/fortiwatch-overview-desktop.png", fullPage: true });
  const advisoryRow = page.locator(".overview-table > table > tbody > tr").first();
  await page.getByRole("button", { name: /View advisory/ }).click();
  const expandedRow = advisoryRow.locator("xpath=following-sibling::tr[1]");
  await expect(expandedRow).toHaveClass(/overview-expanded-row/);
  const remedy = expandedRow.getByRole("region", { name: "Vendor remediation" });
  await expect(remedy).toContainText("Upgrade FortiManager to the vendor-listed fixed release.");
  const remediationBox = await remedy.boundingBox();
  const deviceTableBox = await expandedRow.locator(".overview-device-table").boundingBox();
  expect(remediationBox!.y).toBeLessThan(deviceTableBox!.y);

  await expect(advisoryRow).toContainText("CVE-2026-126232");
  await expect(advisoryRow).toContainText("FortiManager");
  await expect(expandedRow.locator(".overview-site-impact")).toContainText("Synthetic Site1 affected, 0 uncertain");
  await expect(expandedRow.locator(".overview-site-impact")).toContainText("Synthetic Other Site0 affected, 2 uncertain");
  await expect(expandedRow.locator(".overview-advisory-detail")).toContainText("RADIUS certificate validation may allow server impersonation.");
  await expect(expandedRow.locator(".overview-advisory-detail")).toContainText("PSIRT component: API");
  await expect(expandedRow.locator(".overview-advisory-detail")).not.toContainText("Not specified in imported source");
  await expect(expandedRow.locator(".overview-advisory-detail .severity-pill")).toHaveCount(0);
  await expect.poll(() => expandedRow.locator(".overview-device-table").evaluate(
    (element) => Math.round(element.getBoundingClientRect().top))).toBeLessThan(1080);
  await expect(expandedRow.getByRole("row", { name: /manager.example/ })).toContainText("Affected");
  await expect(expandedRow.getByRole("row", { name: /manager.example/ })).toContainText("Synthetic Site");
  await expect(expandedRow.getByRole("row", { name: /manager.example/ })
    .locator('[data-label="Assessment"]')).toHaveText("Affected");
  await expect(expandedRow.getByRole("row", { name: /manager.example/ }).locator(".severity-pill")).toHaveCount(0);
  await expect(expandedRow.getByRole("row", { name: /manager.example/ }).locator('[data-label="Software"]')).toContainText("Fortinet / FortiManager");
  await expect(expandedRow.getByRole("row", { name: /unknown.example/ })).toContainText("Pending recheck");
  await expect(expandedRow.getByRole("row", { name: /no-status.example/ })).toContainText("No FortiOS status");
  await expect(expandedRow.getByRole("row", { name: /vendor-excluded.example/ })).toContainText("Vendor not affected");
  const identity = expandedRow.getByRole("button", { name: "manager.example", exact: true });
  const deviceColumns = () => expandedRow.locator(".overview-device-table > table > thead th").evaluateAll((cells) =>
    cells.map((cell) => {
      const { x, width } = cell.getBoundingClientRect();
      return { x, width };
    }));
  const before = await deviceColumns();
  await identity.focus();
  await page.keyboard.press("Enter");
  await expect(identity).toHaveAttribute("aria-expanded", "true");
  await expect(expandedRow.getByRole("columnheader", { name: "Details", exact: true })).toHaveCount(0);
  await expect(expandedRow.locator("article.finding")).toHaveCount(1);
  await page.screenshot({ path: "/tmp/fortiwatch-inline-finding-desktop.png", fullPage: true });
  await expect(page.getByRole("heading", { name: "Findings", exact: true })).toBeVisible();
  await expect(expandedRow.getByRole("article")).toContainText("Details for manager.example");
  await expect(expandedRow.getByRole("article")).toContainText("CVE-2026-126232");
  await expect(expandedRow.getByRole("article").getByText("The matched RADIUS vulnerability may allow server impersonation.", { exact: false })).toBeHidden();
  await expect(expandedRow.getByRole("article")).not.toContainText("Upgrade FortiManager to the vendor-listed fixed release.");
  await expect(expandedRow.getByRole("article")).not.toContainText("Review vendor guidance and plan an update.");
  await expect(expandedRow.getByRole("article").getByText("Decisions and notes")).toBeVisible();
  const article = expandedRow.getByRole("article");
  const technical = article.getByText("Source diagnostics", { exact: true });
  await expect(technical).toBeVisible();
  await expect(article.locator(".finding-assessment")).toContainText("The vendor rule includes this installed product and version.");
  await expect(article.getByText(findings[0].reason, { exact: true })).toBeHidden();
  await expect(article.getByText("Parse status:", { exact: true })).toBeHidden();
  await technical.click();
  await expect(article.getByText(findings[0].reason, { exact: true })).toBeVisible();
  await expect(article.getByText("The matched RADIUS vulnerability may allow server impersonation.", { exact: false })).toBeVisible();
  await expect(article.locator("code").filter({ hasText: /^fortimanager$/ })).toBeVisible();
  await expect(article.getByText("Parse status:", { exact: true })).toBeVisible();
  const after = await deviceColumns();
  expect(after).toHaveLength(before.length);
  for (const [index, column] of after.entries()) {
    expect(Math.abs(column.x - before[index].x)).toBeLessThanOrEqual(1);
    expect(Math.abs(column.width - before[index].width)).toBeLessThanOrEqual(1);
  }
  await technical.click();
  await expect(article.getByText("Parse status:", { exact: true })).toBeHidden();
  await expect(article.locator(".finding-assessment")).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Switch to dark mode" }).click();
  await page.screenshot({ path: "/tmp/fortiwatch-open-device-mobile.png", fullPage: true });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await identity.click();
  await expect(identity).toHaveAttribute("aria-expanded", "false");
  await expect(expandedRow.getByRole("article")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Findings", exact: true })).toBeVisible();
  expect(await expandedRow.getByRole("row", { name: /manager.example/ }).locator("td").first()
    .evaluate((element) => element.getBoundingClientRect().width)).toBeGreaterThan(250);
  await page.screenshot({ path: "/tmp/fortiwatch-inline-devices-mobile.png", fullPage: true });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.getByRole("button", { name: /Hide advisory/ }).click();
  await expect(page.locator(".overview-expanded-row")).toHaveCount(0);
});

test("shows critical severity once when the matching device has the same score", async ({ page }) => {
  await page.route("**/api/findings/overview?*", (route) => route.fulfill({ json: {
    items: [{ vendor: "fortinet", advisory_id: "FG-IR-26-247",
      title: "Synthetic critical advisory", affected_assets: 1,
      not_affected_assets: 0, unresolved_assets: 0, pending_recheck: 0,
      no_product_status_assets: 0, matched_severity: "CRITICAL" }],
    total_groups: 1, affected_advisories: 1, affected_assets: 1,
    not_affected_assessments: 0, unresolved_assessments: 0,
    no_product_status_assessments: 0,
  } }));
  await page.route(/\/api\/findings\?.*advisory_id=/, (route) => route.fulfill({ json: {
    items: [{ ...findings[0], matched_cvss_scores: [{
      ...findings[0].matched_cvss_scores[0], severity: "CRITICAL",
    }] }],
  } }));
  await page.goto("/");
  await expect(page.getByRole("row", { name: /Synthetic critical advisory/ })
    .getByLabel("Vendor CVSS severity CRITICAL")).toBeVisible();
  await page.getByRole("button", { name: /View advisory/ }).click();
  await expect(page.getByRole("row", { name: /manager.example/ })
    .locator('[data-label="Assessment"]')).toHaveText("Affected");
});

test("keeps device-specific severity and actual decisions visible without redundant badges", async ({ page }) => {
  await page.route(/\/api\/findings\?.*advisory_id=/, (route) => route.fulfill({ json: {
    items: [
      findings[0],
      { ...findings[0], asset_id: "lower", hostname: "lower.example",
        matched_cvss_scores: [{ ...findings[0].matched_cvss_scores[0], severity: "MEDIUM" }] },
      { ...findings[0], asset_id: "unrated", hostname: "unrated.example", matched_cvss_scores: [] },
      { ...findings[1], asset_id: "unmapped", hostname: "unmapped.example", product: "FortiGate 70G",
        evaluation_stale: false, workflow_state: "NEW" },
      { ...findings[1], asset_id: "excluded", hostname: "excluded.example", match_state: "NOT_AFFECTED",
        evaluation_stale: false, workflow_state: "NEW" },
      { ...findings[1], asset_id: "reviewed", hostname: "reviewed.example",
        evaluation_stale: false, workflow_state: "NOT_APPLICABLE" },
    ],
  } }));
  await page.goto("/");
  const summary = page.locator(".overview-table > table > tbody > tr").first();
  await expect(summary.locator(".asset-impact-summary")).toContainText("1 device");
  await expect(summary.locator(".asset-impact-summary .workflow-summary")).toHaveText("2 uncertain");
  await summary.getByRole("button", { name: /View advisory/ }).click();
  const devices = page.getByRole("region", { name: "CMDB devices for FG-IR-26-247" });
  await expect(devices.getByRole("columnheader", { name: "Software", exact: true })).toBeVisible();
  const affected = devices.getByRole("row", { name: /manager\.example/ });
  await expect(affected.locator('[data-label="Assessment"]')).toHaveText("Affected");
  await expect(affected.locator(".severity-pill")).toHaveCount(0);
  await expect(affected.getByText("No decision", { exact: true })).toBeVisible();
  await expect(devices.getByRole("row", { name: /lower\.example/ }).locator(".severity-pill"))
    .toHaveText("Medium");
  await expect(devices.getByRole("row", { name: /unrated\.example/ }).getByLabel("Vendor CVSS severity UNSCORED")).toHaveText("Unscored");
  const unmapped = devices.getByRole("row", { name: /unmapped\.example/ });
  await expect(unmapped.locator('[data-label="Software"] .software-unmapped')).toHaveText("FortiGate 70G (unmapped)");
  await expect(unmapped.locator('[data-label="Decision"]')).toHaveText("—");
  await expect(devices.getByRole("row", { name: /excluded\.example/ }).locator('[data-label="Decision"]')).toHaveText("—");
  await expect(devices.getByRole("row", { name: /reviewed\.example/ })).toContainText("Not applicable");
  await page.getByRole("button", { name: "Switch to dark mode" }).click();
  await expect(unmapped.locator('[data-label="Software"] .software-unmapped')).toHaveCSS("font-family", /IBM Plex Sans/);
  const mediumTag = devices.getByRole("row", { name: /lower\.example/ }).locator(".severity-pill");
  const unscoredTag = devices.getByRole("row", { name: /unrated\.example/ }).locator(".severity-pill");
  await expect(mediumTag).toHaveClass(/cds--tag--gray/);
  await expect(mediumTag).toHaveCSS("color", await unscoredTag.evaluate((element) => getComputedStyle(element).color));
  await expect(mediumTag).toHaveCSS("background-color", await unscoredTag.evaluate((element) => getComputedStyle(element).backgroundColor));
});

test("searches and filters advisories before pagination without losing input focus", async ({ page }) => {
  await page.route("**/api/findings/overview?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    const high = { vendor: "fortinet", advisory_id: "FG-IR-26-247",
      title: "RADIUS certificate validation", cves: ["CVE-2026-126232"],
      matched_severity: "HIGH", affected_assets: 2, not_affected_assets: 0,
      unresolved_assets: 0, pending_recheck: 0, no_product_status_assets: 0 };
    const critical = { ...high, advisory_id: "FG-IR-26-248", title: "Critical test advisory",
      cves: ["CVE-2026-999999"], matched_severity: "CRITICAL", affected_assets: 1 };
    const matches = [critical, high].filter((item) =>
      (!params.has("search") || `${item.advisory_id} ${item.title} ${item.cves.join(" ")}`
        .toLowerCase().includes(params.get("search")!.toLowerCase()))
      && (!params.has("severity") || item.matched_severity === params.get("severity")));
    const offset = Number(params.get("offset") ?? 0);
    return route.fulfill({ json: { items: matches.slice(offset, offset + Number(params.get("limit"))),
      total_groups: matches.length, affected_advisories: 2, affected_assets: 2,
      unresolved_assessments: 0, no_product_status_assessments: 0,
      not_affected_assessments: 0 } });
  });
  await page.goto("/");
  await expect(page.locator(".overview-table > table > tbody > tr").first()).toContainText("FG-IR-26-248");
  const search = page.getByRole("searchbox", { name: "Search advisories" });
  await search.fill("CVE-2026-126232");
  await expect(page.getByRole("combobox", { name: "Scope", exact: true })).toHaveAttribute("data-value", "affected");
  await expect(page.getByRole("row", { name: /RADIUS certificate validation/ })).toBeVisible();
  await expect(page.getByRole("row", { name: /Critical test advisory/ })).toHaveCount(0);
  await expect(search).toBeFocused();
  await applyColumn(page, "Filter by severity", "Critical");
  await expect(page.getByText("No advisories match these filters.")).toBeVisible();
  await (await openColumn(page, "Filter by severity")).panel.getByRole("button", { name: "Reset filters", exact: true }).click();
  await expect(page.getByRole("row", { name: /RADIUS certificate validation/ })).toBeVisible();
});

test("keeps advisories without FortiOS status available but collapsed in details", async ({ page }) => {
  await page.route("**/api/findings?limit=25", (route) => route.fulfill({ json: { items: [
    ...findings, { ...findings[1], asset_id: "asset-c", hostname: "no-status.example",
      evaluation_stale: false, reason: "advisory has no FortiOS product status" },
    { ...findings[1], asset_id: "asset-d", hostname: "vendor-excluded.example",
      product: "fortianalyzer", version: "7.4.12", match_state: "NOT_AFFECTED", evaluation_stale: false,
      reason: "explicit known_not_affected rules cover installed product and version" },
  ] } }));
  await page.goto("/?view=details");
  await expect(page.locator("article.finding")).toHaveCount(2);
  await page.getByRole("button", { name: "Show 1 assessment without FortiOS product status on this page" }).click();
  await expect(page.locator("article.finding")).toHaveCount(3);
  await page.getByRole("button", { name: "Show 1 vendor-not-affected assessment on this page" }).click();
  await expect(page.locator("article.finding")).toHaveCount(4);
  await page.getByRole("button", { name: /Show 2 unresolved or pending recheck assessments/ }).click();
  await expect(page.getByRole("article").filter({ hasText: "no-status.example" })).toContainText("The advisory has no FortiOS product status.");
  const excluded = page.getByRole("article").filter({ hasText: "vendor-excluded.example" });
  await expect(excluded).toContainText("Vendor not affected");
  await expect(excluded).toContainText("The vendor lists this installed version as not affected by this advisory.");
});

test("explains an official source with no vulnerability entries", async ({ page }) => {
  await page.route("**/api/findings?limit=25", (route) => route.fulfill({ json: { items: [{
    ...findings[1], source_incomplete: true, evaluation_stale: false,
  }] } }));
  await page.goto("/?view=details");
  await page.getByRole("button", { name: /Show 1 unresolved or pending recheck assessment/ }).click();
  await expect(page.getByText("The official structured advisory has no vulnerability entries", {
    exact: false,
  })).toBeVisible();
  await page.getByRole("button", { name: "Show overview" }).click();
  await chooseDropdown(page.getByRole("combobox", { name: "Scope", exact: true }), "assessed");
  await expect(page.getByRole("row", { name: /Synthetic unresolved advisory/ })).toContainText("Source incomplete");
});

test("requires customer sign-in before showing production data", async ({ page }) => {
  await page.route("**/auth/session", (route) => route.fulfill({ json: { authenticated: false } }));
  await page.goto("/?view=details");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await expect(page.getByLabel("Workspace ID")).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in with Microsoft" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Finding details", exact: true })).toHaveCount(0);
  await expect(page.locator(".workspace-site-control")).toHaveCount(0);
});

test("uses the system dark preference when no theme is saved", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/?view=details");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.getByRole("button", { name: "Switch to light mode" })).toBeVisible();
  const background = await page.locator("html").evaluate((element) =>
    getComputedStyle(element).backgroundColor);
  expect(background).toBe("rgb(17, 19, 20)");
});

test("renders branded workspace navigation and keyboard-accessible theme control", async ({ page }, testInfo) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  const brand = page.locator(".topbar .brand");
  async function checkProductLogo(theme: "dark" | "light", compact = false) {
    const logo = brand.getByRole("img", { name: "Beacon", exact: true });
    const asset = `/brand/beacon-${compact ? "mark" : "wordmark"}-on-${theme}.svg`;
    await expect(logo).toBeVisible();
    await expect.poll(() => logo.evaluate((image: HTMLImageElement) => new URL(image.currentSrc).pathname))
      .toBe(asset);
    const dimensions = await logo.evaluate((image: HTMLImageElement) => ([image.naturalWidth, image.naturalHeight]));
    expect(dimensions).toEqual([compact ? 64 : 300, 64]);
    await expect(page.locator('link[rel="icon"]')).toHaveAttribute("href", `/brand/beacon-mark-on-${theme}.svg`);
    await expect(page).toHaveTitle("Beacon — Findings");
  }
  await checkProductLogo("light");
  await page.screenshot({path:testInfo.outputPath("legacy-brand-light.png"),animations:"disabled"});
  const nav = page.getByRole("navigation", { name: "Workspace" });
  await expect(nav.getByRole("link", { name: "Findings", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(nav).toHaveCSS("flex-direction", "column");
  await expect(page.locator(".topbar")).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await expect(page.locator(".topbar")).toHaveCSS("height", "56px");
  await expect(page.locator(".topbar").getByRole("combobox", { name: "Site for findings and asset impact", exact: true })).toHaveCount(0);
  await expect(page.getByRole("group", { name: "Findings controls" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Findings", exact: true })).toBeVisible();
  const toggle = page.getByRole("button", { name: "Switch to dark mode" });
  await expect(toggle).toHaveText("");
  await expect(toggle).toHaveCSS("border-radius", "0px");
  await expect(toggle).toHaveCSS("border-top-width", "0px");
  await expect(toggle).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
  await expect(toggle).toHaveCSS("color", "rgb(0, 0, 0)");
  await expect(toggle.locator("svg circle")).toHaveCount(1);
  await expect(toggle.locator("svg")).toHaveAttribute("aria-hidden", "true");
  await toggle.focus();
  const tip = toggle.locator("..").locator(".shell-icon-tooltip");
  await expect(tip).toBeVisible();
  await toggle.press("Escape");
  await expect(tip).toBeHidden();
  await page.keyboard.press("Enter");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.getByRole("button", { name: "Switch to light mode" })).toBeFocused();
  await expect(page.getByRole("button", { name: "Switch to light mode" })).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
  await expect(page.getByRole("button", { name: "Switch to light mode" })).toHaveCSS("color", "rgb(236, 236, 239)");
  await expect(page.getByRole("button", { name: "Switch to light mode" })).toHaveCSS("border-top-width", "0px");
  await expect(page.getByRole("button", { name: "Switch to light mode" }).locator("svg circle")).toHaveCount(0);
  await expect(page.locator("html")).toHaveCSS("background-color", "rgb(17, 19, 20)");
  await expect(page.locator(".topbar")).toHaveCSS("background-color", "rgb(26, 26, 27)");
  await checkProductLogo("dark");
  await page.screenshot({path:testInfo.outputPath("legacy-brand-dark.png"),animations:"disabled"});
  await page.setViewportSize({ width: 390, height: 844 });
  await checkProductLogo("dark", true);
  await page.screenshot({path:testInfo.outputPath("legacy-brand-mobile.png"),animations:"disabled"});
  await expect(page.locator(".topbar").getByRole("combobox", { name: "Site for findings and asset impact", exact: true })).toHaveCount(0);
  await expect(page.getByRole("group", { name: "Findings controls" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Findings", exact: true })).toBeVisible();
  await expect(nav).toHaveCSS("flex-direction", "row");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test("keeps sampled desktop work-queue text legible in both themes", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  for (const theme of ["light", "dark"]) {
    if (theme === "dark") await page.getByRole("button", { name: "Switch to dark mode", exact: true }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await expect(page.getByRole("heading", { name: "Findings", exact: true })).toBeVisible();
    await expect(page.locator(".findings-summary-card > strong")).toHaveCount(3);
    const pairs = await page.locator([
      ".topbar .brand", ".workspace-nav .nav-link[aria-current]", ".page-heading h1",
      ".findings-summary-card > strong", ".workqueue-toolbar .queue-search input",
    ].join(",")).evaluateAll((elements) => {
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = 1;
      const paint = canvas.getContext("2d", { willReadFrequently: true })!;
      const channels = (color: string) => {
        paint.clearRect(0, 0, 1, 1);
        paint.fillStyle = color;
        paint.fillRect(0, 0, 1, 1);
        const [r, g, b, a] = paint.getImageData(0, 0, 1, 1).data;
        return [r, g, b, a / 255];
      };
      const blend = (top: number[], bottom: number[]) =>
        [0, 1, 2].map((i) => top[i] * (top[3] ?? 1) + bottom[i] * (1 - (top[3] ?? 1)));
      const luminance = (color: number[]) => color.reduce((sum, channel, index) => {
        const c = channel / 255;
        return sum + [0.2126, 0.7152, 0.0722][index] * (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
      }, 0);
      return elements.map((element) => {
        const layers: number[][] = [];
        for (let current: Element | null = element; current; current = current.parentElement) {
          const color = channels(getComputedStyle(current).backgroundColor);
          if (color.length >= 3) layers.unshift(color);
        }
        const background = layers.reduce((base, layer) => blend(layer, base), [255, 255, 255]);
        const foreground = blend(channels(getComputedStyle(element).color), background);
        const lum = [luminance(foreground), luminance(background)].sort((a, b) => b - a);
        return { label: element.textContent?.trim(), ratio: (lum[0] + 0.05) / (lum[1] + 0.05) };
      });
    });
    expect(pairs.length).toBeGreaterThanOrEqual(7);
    for (const pair of pairs) expect(pair.ratio, `${theme}: ${pair.label}`).toBeGreaterThanOrEqual(4.5);
    console.log(`Sampled ${theme} contrast: ${pairs.map(({label, ratio}) => `${label}: ${ratio.toFixed(2)}:1`).join("; ")}`);
  }
});

test("keeps navigation and header in view and remembers icon-only navigation", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.route("**/api/assets?limit=25", (route) => route.fulfill({ json: {
    total: 40, items: Array.from({ length: 40 }, (_, index) => ({
      id: `asset-${index}`, site_id: siteA, hostname: `device-${index}.example`,
      vendor: "fortinet", product: "fortios", version: "7.4.13",
      last_verified_at: "2026-11-25T12:00:00Z",
    })),
  } }));
  await page.goto("/");
  const nav = page.getByRole("navigation", { name: "Workspace" });
  await goToWorkspaceView(page, "Assets");
  await expect(page.getByText("device-39.example", { exact: true })).toBeVisible();
  const expandedWidth = (await nav.boundingBox())!.width;
  const rowPositions = () => nav.locator(".nav-link, .nav-collapse").evaluateAll((buttons) =>
    buttons.map((button) => {
      const rect = button.getBoundingClientRect();
      const icon = button.querySelector("svg")!.getBoundingClientRect();
      return { top: rect.top, height: rect.height, iconX: icon.left + icon.width / 2, iconY: icon.top + icon.height / 2 };
    }));
  await expect(nav.locator("button").last()).toHaveClass("nav-collapse");
  await page.evaluate(() => window.scrollTo(0, 500));
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(0);
  expect(Math.abs((await page.locator(".topbar").boundingBox())!.y)).toBeLessThanOrEqual(1);
  const headerBottom = await page.locator(".topbar").evaluate((element) => element.getBoundingClientRect().bottom);
  expect(Math.abs((await nav.boundingBox())!.y - headerBottom)).toBeLessThanOrEqual(1);
  const expandedRows = await rowPositions();
  await nav.getByRole("button", { name: "Collapse navigation" }).click();
  expect(await rowPositions()).toEqual(expandedRows);
  await expect(nav.getByRole("button", { name: "Expand navigation" })).toHaveAttribute("aria-expanded", "false");
  await expect(nav.getByRole("link", { name: "Assets", exact: true })).toHaveAttribute("aria-current", "page");
  expect((await nav.boundingBox())!.width).toBeLessThan(expandedWidth / 2);
  await expect(nav.getByRole("link", { name: "Assets", exact: true }).locator(".nav-label")).toBeHidden();
  await page.reload();
  await expect(nav.getByRole("button", { name: "Expand navigation" })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(nav).toHaveCSS("flex-direction", "row");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  const compact = nav.getByRole("button", { name: "Navigation", exact: true });
  await expect(nav.getByRole("link", { name: "Findings", exact: true })).toHaveCount(0);
  await compact.press("Enter");
  await expect(compact).toHaveAttribute("aria-expanded", "true");
  await expect(nav.getByRole("link", { name: "Findings", exact: true }).locator(".nav-label")).toBeVisible();
  await nav.getByRole("link", { name: "Findings", exact: true }).focus();
  await page.keyboard.press("Escape");
  await expect(compact).toBeFocused();
  await expect(compact).toHaveAttribute("aria-expanded", "false");
  await goToWorkspaceView(page, "Audit history");
  await expect(page.getByRole("heading", { name: "Audit history" })).toBeFocused();
  await expect(compact).toHaveAttribute("aria-expanded", "false");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test("keeps Findings cards predictable in Light and Dark", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  const nav = page.getByRole("navigation", { name: "Workspace" });
  const assetsIcon = nav.getByRole("link", { name: "Assets", exact: true }).locator("svg");
  const findingsNav = nav.getByRole("link", { name: "Findings", exact: true });
  const metrics = page.getByLabel("Finding overview counts");
  const action = metrics.getByRole("button", { name: /Needs action/ });
  const catalog = metrics.getByRole("button", { name: /Advisory catalog/ });
  for (const theme of ["light", "dark"]) {
    if (theme === "dark") await page.getByRole("button", { name: "Switch to dark mode" }).click();
    await expect(metrics.getByRole("button").locator("strong")).toHaveText([
      "Needs action", "Needs verification", "Handled",
    ]);
    await expect(action.locator("strong")).toHaveCSS("font-weight", "600");
    await expect(metrics.getByRole("button", { name: /Handled/ }).locator("strong")).toHaveCSS("font-weight", "600");
    await expect(assetsIcon).toHaveCSS("color", theme === "light" ? "rgb(33, 99, 69)" : "rgb(236, 236, 239)");
    await expect(findingsNav).not.toHaveCSS("box-shadow", "none");
    await action.focus();
    await expect(action).toBeFocused();
    await action.press("Enter");
    await expect(action).toHaveAttribute("aria-pressed", "true");
    await expect(action.locator(".metric-selection-mark")).toBeVisible();
    await expect(catalog).toHaveAttribute("aria-pressed", "false");
    await catalog.click();
    await expect(page.getByRole("combobox", { name: "Scope", exact: true })).toHaveAttribute("data-value", "imported");
    await expect(action).toHaveAttribute("aria-pressed", "false");
    await expect(catalog).toHaveAttribute("aria-pressed", "true");
  }
});

test("keeps the metric strip and advisory search readable across viewport sizes", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  const metrics = page.getByLabel("Finding overview counts");
  await expect(metrics).toBeVisible();
  await expect(metrics.locator(".findings-summary-card")).toHaveCount(3);
  const metricBoxes = () => metrics.locator(".findings-summary-card").evaluateAll((items) =>
    items.filter(item => item.getClientRects().length).map((item) => item.getBoundingClientRect().top));
  expect(new Set(await metricBoxes()).size).toBe(1);
  const search = page.getByRole("searchbox", { name: "Search advisories" });
  expect((await search.boundingBox())?.width ?? 0).toBeGreaterThanOrEqual(320);
  const toolbar = page.locator(".workqueue-toolbar");
  const controls = await toolbar.locator(":scope > *").evaluateAll((items) =>
    items.filter(item => item.getClientRects().length).map((item) => item.getBoundingClientRect().top));
  expect(new Set(controls).size).toBe(1);
  await expect(page.getByRole("combobox", { name: "Vendor", exact: true })).toBeHidden();
  await expect(page.locator(".workqueue-view > button").first()).toHaveCSS("border-top-width", "0px");
  await expect(page.locator(".workqueue-view > button").first()).toHaveCSS("border-bottom-width", "2px");
  const nav = page.getByRole("navigation", { name: "Workspace" });
  await expect(nav.locator('.nav-link > svg[aria-hidden="true"]')).toHaveCount(5);
  await expect(nav.locator('.nav-link > svg[width="20"][height="20"]')).toHaveCount(5);
  await expect(page.locator(".queue-search > svg").first()).toHaveAttribute("width", "16");
  await page.setViewportSize({ width: 390, height: 844 });
  expect(new Set(await metricBoxes()).size).toBe(3);
  await expect(search).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Scope", exact: true })).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Sort by", exact: true })).toBeVisible();
  const { button, panel } = await openColumn(page, "Filter by vendor");
  await expect(panel.getByRole("group", { name: "Vendor", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  await expect(button).toBeFocused();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test("aligns severity labels and unscored symbols in both themes", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize({ width: 1512, height: 900 });
  const group = {
    vendor: "fortinet", title: "Synthetic advisory", affected_assets: 1,
    open_decisions: 1, completed_decisions: 0,
    unresolved_assets: 0, pending_recheck: 0, no_product_status_assets: 0,
    not_affected_assets: 0, affected_products: ["FortiOS"],
    published_date: "2026-11-10", cves: [],
  };
  await page.route("**/api/findings/overview?*", (route) => route.fulfill({ json: {
    items: [
      { ...group, advisory_id: "FG-IR-26-099", advisory_severity: "CRITICAL" },
      { ...group, advisory_id: "FG-IR-26-100", advisory_severity: "HIGH" },
      { ...group, advisory_id: "FG-IR-26-101", advisory_severity: "NONE" },
      { ...group, advisory_id: "FG-IR-26-102" },
    ],
    total_groups: 4, affected_advisories: 4, affected_assets: 1,
    open_affected_findings: 4, unresolved_assessments: 0,
    no_product_status_assessments: 0, not_affected_assessments: 0,
  } }));
  await page.goto("/");
  const table = page.locator(".advisory-date-table");
  const high = table.getByLabel("Vendor CVSS severity HIGH").locator(":scope > span");
  const none = table.getByLabel("Vendor CVSS severity NONE").locator(":scope > span");
  const unratedBadge = table.getByLabel("Vendor CVSS severity UNSCORED");
  const unrated = unratedBadge.locator(":scope > span");
  for (const mode of ["light", "dark"]) {
    if (mode === "dark") await page.getByRole("button", { name: "Switch to dark mode" }).click();
    await expect(unrated).toHaveText("Unscored");
    await expect(unrated).toBeVisible();
    const critical = table.getByLabel("Vendor CVSS severity CRITICAL");
    await expect(critical).toHaveClass(/cds--tag--red/);
    await expect(table.getByLabel("Vendor CVSS severity HIGH")).toHaveClass(/severity-pill-high/);
    await expect(unratedBadge).toHaveClass(/cds--tag--gray/);
    await expect(table.locator(".advisory-severity-column")).toContainText("Vendor CVSS");
    await expect(unratedBadge).toHaveCSS("font-size", await high.evaluate((el) => getComputedStyle(el).fontSize));
    const x = (await high.boundingBox())!.x;
    expect(Math.abs((await none.boundingBox())!.x - x)).toBeLessThanOrEqual(1);
    expect(Math.abs((await unrated.boundingBox())!.x - x)).toBeLessThanOrEqual(1);
  }
});

test("keeps advisory hierarchy and impact columns readable across themes and viewports", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  for (const mode of ["light", "dark"]) {
    if (mode === "dark") await page.getByRole("button", { name: "Switch to dark mode" }).click();
    for (const scope of ["affected", "imported"]) {
      await page.setViewportSize({ width: 1440, height: 900 });
      await chooseDropdown(page.getByRole("combobox", { name: "Scope", exact: true }), scope);
      const table = page.locator(".overview-table.advisory-date-table > table");
      await expect(table).toBeVisible();
      const row = table.locator(":scope > tbody > tr").first();
      await expect(row.locator(".overview-advisory-button > span").first()).toHaveClass("overview-title");
      await expect(row.locator(".overview-vendor-id")).toHaveText("FG-IR-26-247");
      await expect(row.locator(".overview-cves")).toHaveText("CVE-2026-126232");
      await expect(row.locator('[data-label="Vendor"]')).toHaveText("Fortinet");
      await expect(row.getByLabel("Vendor CVSS severity HIGH")).toHaveText("High");
      for (const width of [1440, 1024, 768, 740, 390]) {
        await page.setViewportSize({ width, height: 900 });
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
        await expect(row.locator(".overview-title")).toHaveCSS("font-size", "14px");
        await expect(row.locator(".overview-title")).toHaveCSS("line-height", "20px");
        const dates = row.locator(".advisory-dates");
        await expect(dates.locator("time")).toHaveText(["2026-11-10", "2026-11-16"]);
        expect(await dates.evaluate((cell) => cell.scrollWidth <= cell.clientWidth + 1)).toBe(true);
        const dateLines = dates.locator(":scope > div > div");
        await expect(dateLines).toHaveCount(2);
        for (const line of await dateLines.all()) {
          await expect(line.locator("span")).toHaveCSS("font-weight", "400");
          await expect(line.locator("time")).toHaveCSS("font-weight", "600");
        }
        const queueWidth = (await page.locator(".finding-overview").boundingBox())!.width;
        const laptopTable = queueWidth >= 761 && queueWidth < 1000;
        expect(await dateLines.evaluateAll((lines, stacked) => lines.every((line) => {
          const label = line.querySelector("span");
          const date = line.querySelector("time");
          if (!label || !date) return false;
          const labelBox = label.getBoundingClientRect();
          const dateBox = date.getBoundingClientRect();
          return (stacked ? dateBox.top >= labelBox.bottom - 1 : Math.abs(labelBox.top - dateBox.top) <= 1)
            && dateBox.right <= line.getBoundingClientRect().right + 1;
        }), laptopTable)).toBe(true);
        const datePositions = await dates.locator("time").evaluateAll((values) =>
          values.map((value) => value.getBoundingClientRect().left));
        expect(Math.abs(datePositions[0] - datePositions[1])).toBeLessThanOrEqual(1);
        if (queueWidth >= 761) {
          const header = table.locator(":scope > thead th");
          await expect(header.nth(3)).toContainText("Dates");
          await expect(header.nth(4)).toContainText("Vendor CVSS");
          await expect(header.nth(5)).toContainText("Open affected devices");
          await expect(row.locator('[data-label="Vendor CVSS"]')).toHaveCSS("display", "table-cell");
          const severityFits = await row.locator('[data-label="Vendor CVSS"]').evaluate((cell) => {
            const badge = cell.querySelector(".severity-pill")!;
            return badge.getBoundingClientRect().right <= cell.getBoundingClientRect().right
              && badge.scrollWidth <= badge.clientWidth + 1;
          });
          expect(severityFits).toBe(true);
        } else {
          await expect(row.locator('[data-label="Vendor CVSS"]')).toBeVisible();
          await expect(table.locator("..")).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
          await expect(row).toHaveCSS("background-color", mode === "dark" ? "rgb(28, 28, 30)" : "rgb(255, 255, 255)");
          expect(await table.locator("..").evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
          const bounds = (await table.boundingBox())!;
          for (const cell of await row.locator(":scope > td").all()) {
            const rect = (await cell.boundingBox())!;
            expect(rect.x + rect.width).toBeLessThanOrEqual(bounds.x + bounds.width + 1);
          }
        }
        if (scope === "affected") {
          const metrics = page.getByLabel("Finding overview counts");
          const cards = metrics.locator(".findings-summary-card");
          const tops = await cards.evaluateAll((elements) => elements.map((el) => el.getBoundingClientRect().top));
          if (queueWidth >= 761) expect(new Set(tops).size).toBe(1);
          await expect(cards.first()).toContainText("Needs action");
          await expect(cards.first().locator(".metric-selection-mark")).toBeHidden();
        }
        await page.screenshot({ path: `/tmp/fortiwatch-refinement-${mode}-${scope}-${width}.png`, fullPage: true });
      }
    }
  }
});

test("provides 44 pixel touch targets on mobile forms and disclosures", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, can_assign_team: true } }));
  await page.setViewportSize({ width: 390, height: 844 });
  let signedIn = false;
  await page.route("**/auth/session", (route) => route.fulfill({ json: {
    authenticated: signedIn, auth_mode: "local", ...(signedIn ? { username: "operator" } : {}),
  } }));
  await page.route("**/auth/local/login", (route) => {
    signedIn = true;
    return route.fulfill({ status: 204 });
  });
  await page.route("**/api/assets/asset-a", (route) => route.fulfill({ json: {
    platform: null, edition: null, model: null, observations: [], observations_truncated: false,
  } }));
  await page.route("**/api/findings/asset-a/fortinet/FG-IR-26-247/workflow", (route) =>
    route.fulfill({ json: { items: [] } }));
  await page.route("**/api/advisories/fortinet/FG-IR-26-247/revisions/*", (route) =>
    route.fulfill({ json: { content_sha256: "a".repeat(64), parse_status: "PARSED",
      imported_at: "2026-11-25T12:00:00Z", issues: [] } }));
  async function checkTargets(view: string) {
    // Visibility and dimensions must come from the same DOM snapshot. The
    // Findings pager can unmount its arrows after a single-page response.
    const undersized = await page.locator(".app-shell").evaluate((shell) =>
      Array.from(shell.querySelectorAll("button,input,select,textarea,summary,a[href]")).flatMap((el) => {
        if (!el.getClientRects().length || getComputedStyle(el).visibility !== "visible") return [];
        if (el instanceof HTMLInputElement && el.type === "hidden") return [];
        const candidates = el instanceof HTMLInputElement && ["checkbox", "radio"].includes(el.type)
          ? [el, ...Array.from(el.labels ?? [])] : [el];
        if (candidates.some((target) => {
          const rect = target.getBoundingClientRect();
          return rect.width >= 43.99 && rect.height >= 43.99;
        })) return [];
        const rect = el.getBoundingClientRect();
        return [{ control: el.getAttribute("aria-label") ?? el.textContent?.trim().slice(0, 80) ?? el.id,
          width: rect.width, height: rect.height }];
      }));
    expect(undersized, view).toEqual([]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth), view).toBeLessThanOrEqual(390);
  }
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible();
  await checkTargets("Sign in");
  await expect(page.getByLabel("Username")).toHaveCSS("min-height", "44px");
  await page.getByLabel("Username").fill("operator");
  await page.getByLabel("Password").fill("synthetic-password-123");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator(".overview-table")).toBeVisible();
  await page.getByRole("button", { name: "User menu" }).click();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
  await checkTargets("Account");
  await page.keyboard.press("Escape");
  await page.getByText("Assessment breakdown", { exact: true }).click();
  await page.getByRole("button", { name: /View advisory/ }).click();
  await page.getByRole("button", { name: "manager.example", exact: true }).click();
  await page.getByRole("button", { name: "Decisions and notes" }).click();
  await page.getByRole("combobox", { name: "Decision", exact: true }).selectOption("ACCEPTED_RISK");
  await expect(page.getByLabel("Expiry date (required)")).toBeVisible();
  await checkTargets("Findings and decision");
  await goToWorkspaceView(page, "Assets");
  await page.getByText("Import assets from CMDB CSV", { exact: true }).click();
  await page.getByLabel("Import mode").selectOption("reconcile");
  await page.getByText("New asset", { exact: true }).click();
  await page.getByRole("button", { name: /^Manage / }).click();
  await expect(page.getByLabel("Software version", { exact: true })).toBeVisible();
  await checkTargets("Inventory, import and edit");
  for (const [view, selector, disclosure] of [
    ["Findings", ".advisory-date-table", null],
    ["System status", ".notification-table", "Unavailable"],
    ["Audit", ".audit-table", "Asset created"],
  ] as const) {
    await goToWorkspaceView(page, view === "Audit" ? "Audit history" : view);
    await expect(page.locator(selector)).toBeVisible();
    if (disclosure) await page.getByText(disclosure, { exact: true }).click();
    else {
      await page.getByRole("button", { name: /View advisory/ }).click();
      await expect(page.getByRole("group", { name: "Findings pagination" })).not.toContainText("Updating…");
    }
    await checkTargets(view);
  }
});

test("keeps mobile Findings paging controls tappable across pages", async ({ page }) => {
  const groups = Array.from({ length: 26 }, (_, index) => ({
    vendor: "fortinet", advisory_id: `FG-IR-26-${200 + index}`,
    title: `Synthetic mobile advisory ${index + 1}`, cves: [],
    affected_assets: 1, open_decisions: 1, completed_decisions: 0,
    unresolved_assets: 0, pending_recheck: 0, no_product_status_assets: 0,
    not_affected_assets: 0, matched_severity: "HIGH",
  }));
  await page.route("**/api/findings/overview?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    const offset = Number(params.get("offset") ?? 0);
    const limit = Number(params.get("limit") ?? 25);
    return route.fulfill({ json: {
      items: groups.slice(offset, offset + limit), total_groups: groups.length,
      affected_advisories: groups.length, affected_assets: 1, open_affected_findings: groups.length,
      unresolved_assessments: 0, no_product_status_assessments: 0, not_affected_assessments: 0,
    } });
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  const pager = page.getByRole("group", { name: "Findings pagination" });
  const previous = pager.getByRole("button", { name: "Previous", exact: true });
  const next = pager.getByRole("button", { name: "Next", exact: true });
  await expect(page.getByText("Synthetic mobile advisory 25", { exact: true })).toBeVisible();
  await expect(previous).toBeDisabled();
  await expect(next).toBeEnabled();
  for (const control of [previous, next]) {
    const bounds = await control.boundingBox();
    expect(bounds?.width).toBeGreaterThanOrEqual(44);
    expect(bounds?.height).toBeGreaterThanOrEqual(44);
  }
  await next.click();
  await expect(page.getByText("Synthetic mobile advisory 26", { exact: true })).toBeVisible();
  await expect(next).toBeDisabled();
  await previous.press("Enter");
  await expect(page.getByText("Synthetic mobile advisory 25", { exact: true })).toBeVisible();
});

test("operates the findings work queue across product, decision, sort and asset scopes", async ({ page }) => {
  const requests: URLSearchParams[] = [];
  const group = {
    vendor: "fortinet", advisory_id: "FG-IR-26-247",
    title: "Synthetic work queue advisory", cves: ["CVE-2026-126232"],
    affected_products: ["FortiManager"], affected_assets: 1, open_decisions: 1,
    completed_decisions: 0, unresolved_assets: 1, pending_recheck: 0,
    no_product_status_assets: 0, not_affected_assets: 0, matched_severity: "HIGH",
  };
  await page.route("**/api/findings/overview?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    if (params.get("limit") !== "1") requests.push(params);
    const assets = [{
      asset_id: "asset-a", hostname: "manager.example", site_name: "Synthetic Site",
      vendor: "fortinet", product: "fortimanager", version: "7.4.9",
      affected_findings: 1, uncertain_assessments: 1, not_affected_assessments: 0,
      open_decisions: 1, completed_decisions: 0,
      severity_counts: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, NONE: 0, UNRATED: 0 },
    }];
    return route.fulfill({ json: {
      items: params.get("group_by") === "asset" ? [] : [group],
      assets: params.get("group_by") === "asset" ? assets : undefined,
      total_groups: 1, affected_advisories: 1, affected_assets: 1,
      open_affected_findings: 1, unresolved_assessments: 1,
      no_product_status_assessments: 0, not_affected_assessments: 0,
      product_options: [{ vendor: "fortinet", product: "fortimanager" }],
    } });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  await expect(page.getByText("Synthetic work queue advisory")).toBeVisible();
  await applyColumn(page, "Filter by product", "Fortinet / FortiManager", "checkbox");
  await expect.poll(() => requests.at(-1)?.getAll("software")).toEqual(['["fortinet","fortimanager"]']);
  await applyColumn(page, "Filter by site and decision status", "With open findings");
  await expect.poll(() => requests.at(-1)?.get("decision")).toBe("OPEN");
  await expect(page.getByRole("searchbox", { name: "Search advisories" })).toHaveCSS("font-weight", "400");
  const sort = page.getByRole("combobox", { name: "Sort by", exact: true });
  await expect(sort).toHaveCSS("font-weight", "400");
  await expect(page.getByRole("combobox", { name: "Order", exact: true })).toHaveCount(0);
  await sort.click();
  const toolbarChoices = page.getByRole("listbox", { name: "Sort by" });
  await expect(toolbarChoices.getByRole("option", { name: "Priority, KEV first" })).toBeVisible();
  await expect(toolbarChoices.locator('[data-value="open:desc"]')).toHaveCount(0);
  await sort.press("Escape");
  await page.getByRole("button", { name: "Open affected devices", exact: true }).click();
  await expect.poll(() => requests.at(-1)?.get("sort")).toBe("open");
  await expect(page.getByText("Synthetic work queue advisory")).toBeVisible();
  await page.getByRole("button", { name: "Open affected devices", exact: true }).click();
  await expect(sort).toHaveAttribute("data-value", "open:asc");
  await expect.poll(() => requests.at(-1)?.get("sort")).toBe("open");
  await expect(page.getByText("Synthetic work queue advisory")).toBeVisible();
  await expect.poll(() => requests.at(-1)?.get("direction")).toBe("asc");
  await chooseDropdown(page.getByRole("combobox", { name: "Per page" }), "25");
  await expect.poll(() => requests.at(-1)?.get("limit")).toBe("25");
  await page.getByRole("button", { name: "By asset", exact: true }).click();
  await expect.poll(() => requests.at(-1)?.get("group_by")).toBe("asset");
  await expect(page.locator(".asset-workqueue-table")).toBeVisible();
  await expect(sort).toHaveAttribute("data-value", "open:desc");
  await expect(page.getByRole("button", { name: "By asset", exact: true })).toHaveAttribute("aria-pressed", "true");
  const device = page.locator(".asset-workqueue-table").getByRole("button", { name: /manager.example/ });
  await expect(device).toBeVisible();
  const deviceRow = page.locator(".asset-workqueue-table").getByRole("row", { name: /manager.example/ });
  await expect(deviceRow.locator('[data-label="High"]')).toHaveText("1");
  await expect(deviceRow.locator('[data-label="High"] .severity-high')).toHaveCSS("background-color", "rgb(166, 75, 0)");
  await expect(deviceRow.locator('[data-label="High"] .assessment-count-affected')).toHaveCount(0);
  await expect(deviceRow.locator('[data-label="Affected"] .assessment-count-affected')).toHaveText("1");
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(sort).toBeVisible();
  await expect(deviceRow.locator('[data-label="Open"]')).toHaveText("1");
  const aligned = await deviceRow.locator(".workqueue-value").evaluateAll((values) => {
    const edges = values.map((value) => value.getBoundingClientRect().right);
    return Math.max(...edges) - Math.min(...edges) < 1;
  });
  expect(aligned).toBe(true);
  await expect(page.locator(".asset-workqueue-table")).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
  await chooseDropdown(sort, "uncertain:asc");
  await expect.poll(() => requests.at(-1)?.get("sort")).toBe("uncertain");
  await expect.poll(() => requests.at(-1)?.get("direction")).toBe("asc");
  await expect(device).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await device.click();
  await expect.poll(() => requests.at(-1)?.get("asset_id")).toBe("asset-a");
  await expect.poll(() => requests.at(-1)?.get("sort")).toBe("published");
  await expect(sort).toHaveAttribute("data-value", "published:desc");
  await expect(page.getByText("Synthetic work queue advisory")).toBeVisible();
  await expect(page.getByText("Advisories for", { exact: false })).toBeVisible();
  await page.getByRole("button", { name: "Back to devices" }).click();
  await expect(page.locator(".asset-workqueue-table")).toBeVisible();
  await page.getByLabel("Finding overview counts").getByRole("button", { name: /Needs verification/ }).click();
  await expect.poll(() => requests.at(-1)?.get("uncertain_only")).toBe("true");
  await expect(page.locator(".queue-context").getByText("Uncertain assessments", { exact: true })).toBeVisible();
  await expect(sort).toHaveAttribute("data-value", "uncertain:desc");
  await page.getByLabel("Finding overview counts").getByRole("button", { name: /Advisory catalog/ }).click();
  await expect.poll(() => requests.at(-1)?.get("sort")).toBe("published");
  await expect(sort).toHaveAttribute("data-value", "published:desc");
});

test("loads local IBM Plex typography and uses restrained navigation weights", async ({ page }) => {
  await page.goto("/");
  const nav = page.getByRole("navigation", { name: "Workspace" });
  await expect(nav.getByRole("link", { name: "Findings", exact: true })).toHaveCSS("font-weight", "500");
  await expect(nav.getByRole("link", { name: "Assets", exact: true })).toHaveCSS("font-weight", "400");
  const heading = page.getByRole("heading", { name: "Findings", exact: true });
  await expect(heading).toHaveCSS("font-weight", "400");
  expect(await heading.evaluate((element) => getComputedStyle(element).fontFamily)).toContain("IBM Plex Sans");
  const loaded = await page.evaluate(async () => {
    const faces = await Promise.all([400, 500, 600, 700].map((weight) =>
      document.fonts.load(`${weight} 16px "IBM Plex Sans"`)));
    const mono = await document.fonts.load('400 16px "IBM Plex Mono"');
    return [...faces, mono].every((group) => group.length > 0 && group.every((face) => face.status === "loaded"));
  });
  expect(loaded).toBe(true);
});

test("switches themes and remembers the explicit choice", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/?view=details");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.getByRole("button", { name: "Switch to dark mode" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "Switch to light mode" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
});

test("lists imported Fortinet advisories without an asset finding", async ({ page }) => {
  const exportUrl = "https://filestore.fortinet.com/fortiguard/psirt/csaf_example_fg-ir-26-247.json";
  await page.route("**/api/findings/overview?*", (route) => {
    if (!new URL(route.request().url()).searchParams.has("include_unassessed")) return route.fallback();
    return route.fulfill({ json: {
      items: [{ vendor: "fortinet", advisory_id: "FG-IR-26-247", title: "RADIUS certificate validation",
        revision_sha256: "a".repeat(64), source_export_url: exportUrl,
        source_url: "https://fortiguard.fortinet.com/psirt/FG-IR-26-247",
        cves: ["CVE-2026-126232"], affected_products: ["FortiManager"],
        advisory_severity: "HIGH", has_assessments: false, affected_assets: 0,
        unresolved_assets: 0, pending_recheck: 0, no_product_status_assets: 0, not_affected_assets: 0,
        component: "API", advisory_description: "The matched RADIUS vulnerability may allow server impersonation." }],
      total_groups: 1, affected_advisories: 0, affected_assets: 0, open_affected_findings: 0,
      unresolved_assessments: 0, no_product_status_assessments: 0, not_affected_assessments: 0,
    } });
  });
  await page.route("**/api/advisories/fortinet/FG-IR-26-247/revisions/*", (route) => route.fulfill({ json: {
    content_sha256: "a".repeat(64), parse_status: "INCOMPLETE",
    imported_at: "2026-11-25T12:00:00Z", issues: ["Synthetic parser issue"],
  } }));
  await page.goto("/");
  await chooseDropdown(page.getByRole("combobox", { name: "Scope", exact: true }), "imported");
  const advisory = page.locator(".advisory-date-table > table > tbody > tr").first();
  await expect(advisory).toContainText("CVE-2026-126232");
  await expect(advisory).toContainText("FortiManager");
  await expect(advisory).toContainText("No recorded assessments");
  await expect(advisory.getByLabel("Vendor CVSS severity HIGH")).toBeVisible();
  await expect(page.getByText("The matched RADIUS vulnerability may allow server impersonation.")).toHaveCount(0);
  await advisory.getByRole("button", { name: /View advisory/ }).click();
  await expect(page.getByText("The matched RADIUS vulnerability may allow server impersonation.")).toBeVisible();
  await expect(page.getByText("PSIRT component: API")).toBeVisible();
  await expect(page.locator(".overview-device-table")).toHaveCount(0);
  const parser = page.getByText("Source diagnostics (1 issue)", { exact: true });
  await expect(parser).toBeVisible();
  await expect(page.getByText("Synthetic parser issue", { exact: true })).toBeHidden();
  await parser.click();
  await expect(page.getByText("Synthetic parser issue", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Official CSAF source" })).toHaveAttribute("href", exportUrl);
  await expect(page.getByLabel("Findings pagination").getByRole("button", { name: "Next" })).toHaveCount(0);
  await expect(page.getByLabel("Findings pagination")).toContainText("1 advisory");
});

test("lists imported Cisco advisories and filters the catalog by exact source products", async ({ page }) => {
  const source = "https://www.cisco.com/.well-known/csaf/2026/cisco-sa-synthetic.json";
  const requests: URLSearchParams[] = [];
  await page.route("**/api/findings/overview?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    if (!params.has("include_unassessed")) return route.fallback();
    requests.push(params);
    return route.fulfill({ json: {
      items: [{ vendor: "cisco", advisory_id: "cisco-sa-synthetic", title: "Synthetic IOS XE advisory",
        revision_sha256: "a".repeat(64), source_url: source, source_export_url: source,
        cves: ["CVE-2026-900001"], advisory_description: "Synthetic Cisco summary.",
        affected_products: ["Cisco IOS XE Software"], has_assessments: false,
        affected_assets: 0, unresolved_assets: 0, pending_recheck: 0,
        no_product_status_assets: 0, not_affected_assets: 0 }],
      total_groups: 1, affected_advisories: 0, affected_assets: 0, open_affected_findings: 0,
      unresolved_assessments: 0, no_product_status_assessments: 0, not_affected_assessments: 0,
      vendor_options: ["fortinet", "cisco"],
      product_options: [{ vendor: "cisco", product: "Cisco IOS XE Software" }],
    } });
  });
  await page.route("**/api/advisories/cisco/cisco-sa-synthetic/revisions/*", (route) => route.fulfill({
    json: { content_sha256: "a".repeat(64), parse_status: "INCOMPLETE",
      imported_at: "2026-11-28T12:00:00Z", issues: [] },
  }));
  await page.goto("/");
  await chooseDropdown(page.getByRole("combobox", { name: "Scope", exact: true }), "imported");
  const row = page.getByRole("row", { name: /Synthetic IOS XE advisory/ });
  await expect(row).toContainText("No recorded assessments");
  await expect(row.locator('[data-label="Vendor"]')).toHaveText("Cisco");
  await applyColumn(page, "Filter by vendor", "Cisco", "checkbox");
  await expect.poll(() => requests.at(-1)?.getAll("vendors")).toEqual(["cisco"]);
  await applyColumn(page, "Filter by product", "Cisco / Cisco IOS XE Software", "checkbox");
  await expect.poll(() => requests.at(-1)?.getAll("catalog_products")).toEqual(['["cisco","Cisco IOS XE Software"]']);
  expect(requests.at(-1)?.has("software")).toBe(false);
  await row.getByRole("button").click();
  await expect(page.getByText("Synthetic Cisco summary.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Open official Cisco CSAF export" })).toHaveAttribute("href", source);
  await page.locator(".advisory-date-table").screenshot({ path: "/tmp/fortiwatch-ios-xe-catalog.png" });
  await chooseDropdown(page.getByRole("combobox", { name: "Scope", exact: true }), "affected");
  await expect(page.getByRole("row", { name: /Synthetic IOS XE advisory/ })).toHaveCount(0);
});

test("scopes catalog asset impact by site without removing source advisories", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.route("**/api/advisories/fortinet/FG-IR-26-247/revisions/*", (route) => route.fulfill({ json: {
    content_sha256: "a".repeat(64), parse_status: "INCOMPLETE",
    imported_at: "2026-11-25T12:00:00Z", issues: [],
  } }));
  await page.route("**/api/assets?*site_id=*", (route) => route.fulfill({ json: { items: [] } }));
  await page.route("**/api/findings?*site_id=*", (route) => route.fulfill({ json: { items: [] } }));
  await page.route("**/api/findings/overview?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    if (!params.has("include_unassessed")) return route.fallback();
    const assessed = params.get("site_id") === siteA;
    return route.fulfill({ json: {
      items: [{ vendor: "fortinet", advisory_id: "FG-IR-26-247", revision_sha256: "a".repeat(64),
        title: "RADIUS certificate validation", cves: ["CVE-2026-126232"], affected_products: ["FortiManager"],
        advisory_severity: "HIGH", has_assessments: assessed, affected_assets: assessed ? 1 : 0,
        unresolved_assets: assessed ? 1 : 0, pending_recheck: 0, no_product_status_assets: 0,
        not_affected_assets: 0, site_impact: assessed ? [{ site_id: siteA, site_name: "Synthetic Site",
          affected_assets: 1, uncertain_assets: 1 }] : [] }],
      total_groups: 1, affected_advisories: assessed ? 1 : 0, affected_assets: assessed ? 1 : 0,
      open_affected_findings: 0, unresolved_assessments: assessed ? 1 : 0,
      no_product_status_assessments: 0, not_affected_assessments: 0,
    } });
  });
  await page.goto(`/?site=${siteA}`);
  await chooseDropdown(page.getByRole("combobox", { name: "Scope", exact: true }), "imported");
  const advisory = page.locator(".advisory-date-table > table > tbody > tr").first();
  await expect(advisory).toContainText("1 affected");
  await expect(advisory.locator(".asset-impact-summary .workflow-summary")).toHaveText("1 uncertain");
  await advisory.getByRole("button", { name: /View advisory/ }).click();
  const siteImpact = page.locator(".overview-impact-head .overview-site-impact");
  const siteRow = siteImpact.getByRole("listitem");
  await expect(siteRow).toContainText("Synthetic Site");
  await expect(siteRow).toContainText("1 affected, 1 uncertain");
  const parser = page.getByLabel("Source and parser details").locator(".parser-detail");
  await expect(parser).toBeVisible();
  for (const theme of ["light", "dark"]) {
    if (theme === "dark") await page.getByRole("button", { name: "Switch to dark mode" }).click();
    for (const width of [1440, 1024, 740, 390]) {
      await page.setViewportSize({ width, height: 900 });
      const mainTable = page.locator(".advisory-date-table");
      const expanded = mainTable.locator(":scope > table > tbody > .overview-expanded-row");
      await expect(expanded).toBeVisible();
      const bounds = (await mainTable.boundingBox())!;
      const expandedBounds = (await expanded.boundingBox())!;
      expect(expandedBounds.x + expandedBounds.width).toBeLessThanOrEqual(bounds.x + bounds.width + 1);
      expect(await mainTable.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
      await expect(siteRow).toHaveCSS("border-bottom-width", "0px");
      await expect(parser).toHaveCSS("border-top-width", "0px");
      expect((await siteImpact.boundingBox())!.width).toBeLessThanOrEqual(400);
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    }
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await chooseDropdown(page.getByRole("combobox", { name: "Site for findings and asset impact", exact: true }), siteB);
  await expect(page.getByRole("combobox", { name: "Scope", exact: true })).toHaveAttribute("data-value", "imported");
  await expect(advisory).toContainText("No recorded assessments");
  await expect(page.getByText("FG-IR-26-247")).toBeVisible();
});

test("reports historical coverage independently of a limited RSS run", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: {
    ...context, source_health: { status: "COMPLETE", discovered: 50, attempted: 1,
      imported: 1, failure_count: 0, completed_at: "2026-11-26T10:00:00Z" },
    last_complete_sync: null,
    fortinet_history: {
      latest: { status: "PARTIAL", catalog_total: 370, confirmed: 369, gaps: 1, failed: 0,
        products: ["FortiOS", "FortiManager"], finished: true, recorded_at: "2026-11-29T09:00:00Z" },
      last_finished: null,
    },
  } }));
  await page.goto("/?view=details");
  const notice = page.locator(".coverage-notice");
  await expect(notice).toHaveText("Coverage is limited — absence of a finding does not mean safe");
  await expect(page.getByText("Coverage details", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "View system status", exact: true }).click();
  await expect(page.getByRole("heading", { name: "System status", level: 1 })).toBeVisible();
  const fortinet = page.getByRole("region", { name: "Fortinet current feed" });
  await expect(fortinet).toContainText("Limited");
  await expect(fortinet).toContainText("No complete sync");
  const coverage = page.locator("details.system-coverage");
  await expect(coverage).not.toHaveAttribute("open", "");
  await coverage.getByText("Coverage details", { exact: true }).click();
  await expect(coverage.getByText("369 of 370 usable exports", { exact: true })).toBeVisible();
  await expect(coverage.getByText("1 advisory needs source review.", { exact: true })).toBeVisible();
  await expect(coverage.getByText(/Bounded IOS XE coverage/)).toBeVisible();
});

test("uses local sign-in and shows the authenticated account after reloading", async ({ page }) => {
  let signedIn = false;
  await page.route("**/auth/session", (route) => route.fulfill({
    json: signedIn ? { authenticated: true, auth_mode: "local", username: "operator" }
      : { authenticated: false, auth_mode: "local" },
  }));
  let submitted: unknown = null;
  await page.route("**/auth/local/login", (route) => {
    submitted = route.request().postDataJSON();
    signedIn = true;
    return route.fulfill({ status: 204 });
  });
  await page.route("**/auth/logout", (route) => {
    expect(route.request().method()).toBe("POST");
    signedIn = false;
    return route.fulfill({ status: 204 });
  });
  await page.goto("/?view=details");
  await page.getByLabel("Username").fill("operator");
  await page.getByLabel("Password").fill("synthetic-password-123");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Finding details", exact: true })).toBeVisible();
  expect(submitted).toEqual({ username: "operator", password: "synthetic-password-123" });
  const account = page.getByRole("button", { name: "User menu" });
  await page.mouse.move(0, 0);
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    const target = width <= 640 ? "44px" : "40px";
    const geometry = async () => {
      const mode = await page.locator("html").getAttribute("data-theme");
      const theme = page.getByRole("button", { name: mode === "dark" ? "Switch to light mode" : "Switch to dark mode" });
      for (const button of [theme, account]) {
        await expect(button).toHaveCSS("border-radius", "0px");
        await expect(button).toHaveCSS("border-top-width", "0px");
        await expect(button).toHaveCSS("width", target);
        await expect(button).toHaveCSS("height", target);
        await expect(button).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
        await expect(button.locator("svg")).toHaveCSS("width", "20px");
      }
      return [await theme.boundingBox(), await account.boundingBox()];
    };
    const light = await geometry();
    await page.getByRole("button", { name: "Switch to dark mode" }).press("Enter");
    expect(await geometry()).toEqual(light);
    await page.getByRole("button", { name: "Switch to light mode" }).press("Enter");
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await account.hover();
  await expect(account).not.toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
  await account.focus();
  const accountTip = account.locator("..").locator(".shell-icon-tooltip");
  await expect(accountTip).toHaveText("User menu");
  await expect(accountTip).toBeVisible();
  await account.press("Escape");
  await expect(accountTip).toBeHidden();
  await account.click();
  await expect(account).toHaveAttribute("aria-expanded", "true");
  await expect(page.locator(".account-identity")).toContainText("operator");
  await page.keyboard.press("Escape");
  await expect(account).toBeFocused();
  await expect(account).toHaveAttribute("aria-expanded", "false");
  await page.reload();
  await account.click();
  await expect(page.locator(".account-identity")).toContainText("operator");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible();
  await expect(account).toHaveCount(0);
});

test("site selection requests only that site's findings", async ({ page }) => {
  await page.route(/\/api\/findings\?limit=25&site_id=/, (route) => route.fulfill({
    json: { items: findings.filter((item) => item.site_id === siteA) },
  }));
  await page.route(/\/api\/assets\?limit=25&site_id=/, (route) => route.fulfill({
    json: { items: [{ id: "asset-a", site_id: siteA, hostname: "manager.example",
      vendor: "fortinet", product: "fortimanager", version: "7.4.9",
      last_verified_at: "2026-11-25T12:00:00Z" }] },
  }));
  await page.goto("/?view=details");
  await chooseDropdown(page.getByRole("combobox", { name: "Site for findings and asset impact", exact: true }), siteA);
  await expect(page.getByRole("article")).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "manager.example" })).toBeVisible();
});

test("adds a synthetic asset through the manual form", async ({ page }) => {
  let created = false;
  let submitted: Record<string, unknown> | null = null;
  await page.route("**/api/assets", (route) => {
    if (route.request().method() === "POST") {
      created = true;
      submitted = route.request().postDataJSON() as Record<string, unknown>;
      return route.fulfill({ status: 201, json: { id: "synthetic-new-asset" } });
    }
    return route.fulfill({ json: { items: [
      { id: "asset-a", site_id: siteA, hostname: "manager.example", vendor: "fortinet",
        product: "fortimanager", version: "7.4.9", last_verified_at: "2026-11-25T12:00:00Z" },
    ] } });
  });
  await page.goto("/?view=details");
  await goToWorkspaceView(page, "Assets");
  await page.getByRole("button", { name: "New asset", exact: true }).click();
  await page.getByLabel("Hostname").fill("new.example");
  await page.getByRole("combobox", { name: "Product", exact: true }).selectOption("fortimanager");
  await page.getByLabel("Version", { exact: true }).fill("7.4.9");
  const submit = page.getByRole("button", { name: "Add asset" });
  await expect(submit).toBeDisabled();
  await page.getByRole("region", { name: "Create asset" }).locator("form").evaluate((form: HTMLFormElement) => form.requestSubmit());
  expect(created).toBe(false);
  await chooseDropdown(page.getByRole("combobox", { name: "Site", exact: true }), siteA);
  await submit.click();
  await expect(page.getByText("Asset created. Advisory evaluation is queued.")).toBeVisible();
  expect(created).toBe(true);
  expect(submitted).toMatchObject({ site_id: siteA, vendor: "fortinet", product: "fortimanager" });
});

test("keeps Fortinet Cloud separate and allows an explicit unsupported product", async ({ page }) => {
  const submitted: string[] = [];
  await page.route("**/api/assets", (route) => {
    if (route.request().method() === "POST") {
      submitted.push((route.request().postDataJSON() as { product: string }).product);
      return route.fulfill({ status: 201, json: { id: `synthetic-${submitted.length}` } });
    }
    return route.fulfill({ json: { items: [] } });
  });
  await page.goto("/?view=details");
  await goToWorkspaceView(page, "Assets");
  await page.getByRole("button", { name: "New asset", exact: true }).click();
  await chooseDropdown(page.getByRole("combobox", { name: "Site", exact: true }), siteA);
  await page.getByLabel("Hostname").fill("cloud.example");
  await page.getByRole("combobox", { name: "Product", exact: true }).selectOption("fortimanager_cloud");
  await page.getByLabel("Version", { exact: true }).fill("7.4.9");
  await page.getByRole("button", { name: "Add asset" }).click();
  await expect(page.getByText("Asset created. Advisory evaluation is queued.")).toBeVisible();
  await page.getByLabel("Hostname").fill("other.example");
  await page.getByRole("combobox", { name: "Product", exact: true }).selectOption("other");
  await page.getByLabel("Product ID").fill("fortiswitchos");
  await page.getByLabel("Version", { exact: true }).fill("7.4.9");
  await page.getByRole("button", { name: "Add asset" }).click();
  await expect.poll(() => submitted.length).toBe(2);
  expect(submitted).toEqual(["fortimanager_cloud", "fortiswitchos"]);
});

test("records a version edit and marks old findings for recheck", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, can_assign_team: true } }));
  let submitted: unknown = null;
  await page.route("**/api/assets/asset-a", (route) => route.fulfill({ json: {
    platform: null, edition: null, model: null, observations: [], observations_truncated: false,
  } }));
  await page.route("**/api/assets/asset-a/identity", (route) => {
    submitted = route.request().postDataJSON();
    return route.fulfill({ status: 204 });
  });
  await page.goto("/?view=details");
  await page.getByRole("button", { name: "Show 1 unresolved or pending recheck assessment on this page" }).click();
  await expect(page.locator(".state.stale").getByText("Recheck pending")).toBeVisible();
  await goToWorkspaceView(page, "Assets");
  await page.getByRole("button", { name: /^Manage / }).click();
  await expect(page.getByLabel("Software version", { exact: true })).toHaveCSS("min-height", "44px");
  await page.getByLabel("Software version", { exact: true }).fill("7.4.10");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Changes saved. Advisory recheck queued.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Manage manager.example" })).toBeVisible();
  await expect(page.getByLabel("Software version", { exact: true })).toHaveValue("7.4.10");
  expect(submitted).toMatchObject({ software_version: { expected: "7.4.9", name: "7.4.10" } });
});

test("keeps asset columns fixed when opening management and loading details", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, can_assign_team: true } }));
  await page.route("**/api/assets/asset-a", (route) => route.fulfill({ json: {
    platform: "Synthetic platform", edition: "Synthetic edition", model: "Synthetic model",
    observations: [{ id: "synthetic-observation", source: "MANUAL",
      old_version: "7.4.8", new_version: "7.4.9", observed_at: "2026-11-25T12:00:00Z" }],
    observations_truncated: false,
  } }));
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  const table = page.locator(".asset-table > table");
  const columnGeometry = () => table.locator("thead th").evaluateAll((cells) =>
    cells.map((cell) => {
      const { x, width } = cell.getBoundingClientRect();
      return { x, width };
    }));
  const manage = table.getByRole("row", { name: /manager\.example/ }).getByRole("button", { name: /^Manage / });
  await expect(manage).toBeVisible();
  await expect(manage.locator("..").locator("..")).toHaveAttribute("data-label", "Actions");
  await expect(table.getByRole("button", { name: "View findings" }).first()).toHaveCSS("white-space", "nowrap");
  await expect(table.getByRole("columnheader", { name: "Software assessment" })).toBeVisible();
  await expect(table.getByRole("columnheader", { name: "Decisions" })).toBeVisible();
  const before = await columnGeometry();
  const expectStableColumns = async () => {
    const after = await columnGeometry();
    expect(after).toHaveLength(before.length);
    // Browser table layout may distribute fractional pixels differently.
    for (const [index, column] of after.entries()) {
      expect(Math.abs(column.x - before[index].x)).toBeLessThanOrEqual(1);
      expect(Math.abs(column.width - before[index].width)).toBeLessThanOrEqual(1);
    }
  };
  await expect(manage.locator("svg")).toBeVisible();
  await manage.locator("xpath=ancestor::tr").locator('[data-label="Site"]').click();
  await expect(manage).toHaveAttribute("aria-expanded", "true");
  await manage.press("Enter");
  await expect(manage).toHaveAttribute("aria-expanded", "false");
  await manage.press("Space");
  await expect(manage).toHaveAttribute("aria-expanded", "true");
  const detail = table.locator(".inventory-management-row");
  await expect(detail.locator("td")).toHaveAttribute("colspan", "8");
  await expectStableColumns();
  await expect(detail.getByText("Manual version observations")).toBeHidden();
  await detail.getByText("Device information and version history").click();
  await expect(detail.getByText("Manual version observations")).toBeVisible();
  await expectStableColumns();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await expect(detail.getByLabel("Software version", { exact: true })).toBeVisible();
  await manage.click();
  await expect(detail).toHaveCount(0);
  await expect(manage).toHaveAttribute("aria-expanded", "false");
});

test("aligns Site, Team and Customer selectors and separates asset lifecycle from edits", async ({ page }, testInfo) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, can_assign_team: true } }));
  await page.route("**/api/assets/asset-a", (route) => route.fulfill({ json: {
    platform: null, edition: null, model: null, observations: [], observations_truncated: false,
  } }));
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  const manage = page.getByRole("button", { name: "Manage manager.example" });
  const chevron = manage.locator("svg path");
  await expect(manage).toHaveAttribute("aria-expanded", "false");
  const closed = await chevron.getAttribute("d");
  expect(closed).toBeTruthy();
  await manage.press("Enter");
  await expect(manage).toHaveAttribute("aria-expanded", "true");
  await expect(chevron).not.toHaveAttribute("d", closed!);
  const panel = page.getByRole("region", { name: "Manage manager.example" });
  const picker = panel.getByRole("combobox", { name: "Site", exact: true });
  const hostname = panel.getByRole("textbox", { name: "Hostname" });
  const version = panel.getByRole("textbox", { name: "Software version" });
  const team = panel.getByRole("combobox", { name: "Responsible team", exact: true });
  const customer = panel.getByRole("combobox", { name: "Customer", exact: true });
  const lifecycle = panel.getByRole("group", { name: "Lifecycle" });
  await expect(picker).toHaveAttribute("data-value", siteA);
  await expect(panel.getByRole("button", { name: "Save changes" })).toBeDisabled();
  for (const theme of ["light", "dark"]) {
    if (await page.locator("html").getAttribute("data-theme") !== theme) {
      await page.getByRole("button", { name: `Switch to ${theme} mode`, exact: true }).click();
    }
    await expect(panel.getByRole("heading")).toHaveCSS("font-weight", "400");
    await expect(picker).toHaveCSS("min-height", "44px");
    await expect(picker).toHaveCSS("background-color", await hostname.evaluate((node) => getComputedStyle(node).backgroundColor));
    const [siteBox, hostBox, versionBox, teamBox, lifecycleBox] = await Promise.all(
      [picker, hostname, version, team, lifecycle].map((control) => control.boundingBox()),
    );
    expect(siteBox!.width).toBeLessThan(400);
    expect(siteBox!.width).toBeCloseTo(hostBox!.width, 0);
    expect(siteBox!.height).toBeCloseTo(hostBox!.height, 0);
    expect(siteBox!.y).toBeCloseTo(hostBox!.y, 0);
    expect(versionBox!.y).toBeCloseTo(teamBox!.y, 0);
    expect(lifecycleBox!.y).toBeGreaterThan(teamBox!.y + teamBox!.height);
    await expect(lifecycle.getByRole("button", { name: "Retire asset" })).toBeVisible();
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
      await page.mouse.move(10, 70);
      await page.screenshot({ path: testInfo.outputPath(`assets-open-1440-${theme}.png`), animations: "disabled" });
    }
  }
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    const arrow = async (control: Locator) => {
      const field = (await control.boundingBox())!, icon = (await control.locator("svg").boundingBox())!;
      return [field.width, field.height, field.x + field.width - icon.x - icon.width, icon.y - field.y];
    };
    const siteArrow = await arrow(picker);
    for (const control of [team, customer]) {
      (await arrow(control)).forEach((value, i) => expect(Math.abs(value - siteArrow[i])).toBeLessThan(0.6));
    }
    await picker.scrollIntoViewIfNeeded();
    await picker.press("Enter");
    await expect(page.getByRole("listbox", { name: "Site", exact: true })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Search sites", exact: true })).toBeFocused();
    await expect(page.getByRole("radio")).toHaveCount(0);
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
      await page.screenshot({ path: testInfo.outputPath(`assets-site-open-${width}.png`), animations: "disabled" });
    }
    await page.keyboard.press("Escape");
    await expect(picker).toBeFocused();
  }
  await manage.press("Space");
  await expect(manage).toHaveAttribute("aria-expanded", "false");
  await expect(chevron).toHaveAttribute("d", closed!);
  await expect(panel).toBeHidden();
});

test("asset Site search can select outside the initial list without changing workspace scope", async ({ page }) => {
  const office = "123e4567-e89b-12d3-a456-426614174002";
  const workspace = "323e4567-e89b-12d3-a456-426614174000";
  let written: unknown;
  await page.route(/\/api\/context\?workspace_id=/, route => route.fulfill({
    json: { ...context, tenant_id: workspace, can_assign_team: true },
  }));
  await page.route(/\/api\/assets\/asset-a\?workspace_id=/, route => route.fulfill({
    json: { platform: null, edition: null, model: null, observations: [] },
  }));
  await page.route(/\/api\/assets\?/, route => route.fulfill({ json: { items: [{
    id: "asset-a", site_id: siteA, hostname: "manager.example", vendor: "fortinet",
    product: "fortimanager", version: "7.4.9", last_verified_at: "2026-11-25T12:00:00Z",
  }] } }));
  await page.route("**/api/sites?workspace_id=*", route => route.fulfill({ json: { items: [{ id: siteB, name: "Other site" }] } }));
  await page.route("**/api/sites?search=Remote*", route => {
    expect(new URL(route.request().url()).searchParams.get("workspace_id")).toBe(workspace);
    return route.fulfill({ json: { items: [{ id: office, name: "Remote office" }] } });
  });
  await page.route("**/api/assets/asset-a/identity?workspace_id=*", route => {
    written = route.request().postDataJSON();
    return route.fulfill({ status: 204 });
  });
  await page.goto(`/?page=assets&workspace=${workspace}`);
  await page.getByRole("button", { name: "Manage manager.example" }).click();
  const picker = page.getByRole("region", { name: "Manage manager.example" }).getByRole("combobox", { name: "Site", exact: true });
  await expect(picker).toContainText("Current Site");
  await picker.click();
  const search = page.getByRole("combobox", { name: "Search sites", exact: true });
  await search.fill("Remote");
  await expect(page.getByRole("option", { name: "Remote office" })).toBeVisible();
  await search.press("Enter");
  await expect(picker).toContainText("Remote office");
  await expect(picker).toBeFocused();
  expect(written).toBeUndefined();
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Changes saved.", { exact: true })).toBeVisible();
  expect(written).toMatchObject({ site_id: office, expected_site_id: siteA });
});

test("shows manual asset version history", async ({ page }) => {
  await page.route("**/api/assets/asset-a", (route) => route.fulfill({ json: {
    platform: null, edition: null, model: null,
    observations: [{ id: "synthetic-observation", source: "MANUAL",
      old_version: "7.4.8", new_version: "7.4.9", observed_at: "2026-11-25T12:00:00Z" }],
    observations_truncated: false,
  } }));
  await page.goto("/?view=details");
  await goToWorkspaceView(page, "Assets");
  await page.getByRole("button", { name: /^Manage / }).click();
  const history = page.getByText("Device information and version history");
  await expect(history).toBeVisible();
  await expect(page.getByText("7.4.8 → 7.4.9", { exact: false })).toBeHidden();
  await history.press("Enter");
  await expect(page.getByText("7.4.8 → 7.4.9", { exact: false })).toBeVisible();
  await expect(page.getByText("Manual version observations")).toBeVisible();
  await expect(history.locator(".row-chevron:visible")).toHaveCount(1);
  const values = await page.locator(".inventory-management-history dd").evaluateAll(cells =>
    cells.map(cell => cell.getBoundingClientRect().x));
  expect(new Set(values).size).toBe(1);
});

test("moves to the next bounded findings page", async ({ page }) => {
  const firstPage = Array.from({ length: 25 }, (_, index) => ({
    ...findings[0], asset_id: `asset-${index}`, hostname: `host-${index}.example`,
  }));
  await page.route("**/api/findings?limit=25", (route) => route.fulfill({ json: { items: firstPage } }));
  await page.route("**/api/findings?limit=25&offset=25", (route) => route.fulfill({ json: { items: [findings[1]] } }));
  await page.goto("/?view=details");
  await expect(page.getByRole("article")).toHaveCount(25);
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByRole("button", { name: "Show 1 unresolved or pending recheck assessment on this page" })).toBeVisible();
  await page.getByRole("button", { name: "Show 1 unresolved or pending recheck assessment on this page" }).click();
  await expect(page.getByRole("article")).toHaveCount(1);
  await expect(page.locator(".pager").getByText("Page 2", { exact: true })).toBeVisible();
});

test("shows evidence and keeps unknown distinct from affected", async ({ page }) => {
  await page.goto("/?view=details");
  await expect(page.getByRole("heading", { name: "Finding details", exact: true })).toBeVisible();
  await expect(page.getByText("Coverage is limited — absence of a finding does not mean safe")).toBeVisible();
  await expect(page.getByRole("article")).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Show 1 unresolved or pending recheck assessment on this page" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "unknown.example" })).toBeHidden();
  await expect(page.getByText("Improper certificate validation in RADIUS protocol").first()).toBeVisible();
  await expect(page.locator(".advisory-description").first()).toContainText("CVE-2026-126232");
  await expect(page.getByLabel("Vendor CVSS severity HIGH")).toBeVisible();
  await expect(page.getByText("The matched RADIUS vulnerability may allow server impersonation.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Open the official Fortinet advisory" }).first())
    .toHaveAttribute("href", "https://fortiguard.fortinet.com/psirt/FG-IR-26-247");
  await page.screenshot({ path: "/tmp/fortiwatch-p1-desktop.png", fullPage: true });
  await page.getByText("Source diagnostics").first().click();
  await expect(page.getByText("Improper access control")).toBeVisible();
  await expect(page.getByText("/vulnerabilities/2/product_status/known_affected/0")).toBeVisible();
  await expect(page.getByRole("link", { name: "Open official CSAF export" }).first()).toHaveAttribute(
    "href", /^https:\/\/filestore\.fortinet\.com\//,
  );
  await page.getByRole("button", { name: "Show 1 unresolved or pending recheck assessment on this page" }).click();
  await expect(page.getByRole("heading", { name: "unknown.example" })).toBeVisible();
  const unknownCard = page.getByRole("article").filter({ has: page.getByRole("heading", { name: "unknown.example" }) });
  await expect(unknownCard.locator(".finding-main")).not.toContainText("build6002");
  await unknownCard.getByText("Source diagnostics").click();
  await expect(unknownCard.getByText("7.4.9 build6002", { exact: true })).toBeVisible();
  await chooseDropdown(page.getByRole("combobox", { name: "Match state", exact: true }), "unknown");
  await expect(page.getByRole("article")).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "unknown.example" })).toBeVisible();
  await expect(page.getByText("Matched source CVE: CVE-2026-126232")).toHaveCount(0);
  await expect(page.locator(".verdict")).toHaveText("The device version changed. The previous assessment needs to be checked again.");
});

test("shows exact advisory parser status on demand", async ({ page }) => {
  await page.route("**/api/advisories/fortinet/FG-IR-26-247/revisions/*", (route) => route.fulfill({
    json: { content_sha256: "a".repeat(64), parse_status: "INCOMPLETE",
      title: "Synthetic Fortinet advisory title", cves: ["CVE-2026-126232"],
      imported_at: "2026-11-25T12:00:00Z", issues: ["Synthetic partial rule"],
      issues_truncated: false,
      fortinet_remediations: { incomplete: false, items: [
        { vulnerability_index: 2, pointer: "/vulnerabilities/2/remediations/0",
          product_ids: ["FortiManager"], details: "FortiManager 7.4: Upgrade to 7.4.12 or above" },
        { vulnerability_index: 1, pointer: "/vulnerabilities/1/remediations/0",
          product_ids: ["FortiAnalyzer"], details: "Unrelated analyzer remedy" },
      ] },
      cisa_kev: { status: "SNAPSHOT_LOADED", cves: ["CVE-2024-55591", "CVE-2026-126232"],
        cves_readable: true,
        matches: [{ cve: "CVE-2024-55591", date_added: "2025-01-14",
          ransomware_use: "Known" },
        { cve: "CVE-2026-126232", date_added: "2026-11-25", ransomware_use: "Unknown" }],
        snapshot: { sha256: "c".repeat(64), catalog_version: "2026.11.25",
          source_url: "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
          released_at: "2026-11-25T19:48:12Z" } },
      first_epss: { status: "SCORES_AVAILABLE", scores: [
        { cve: "CVE-2024-55591", epss: "0.454500000", percentile: "0.990870000",
          score_date: "2026-11-26", sha256: "d".repeat(64),
          source_url: "https://api.first.org/data/v1/epss?cve=CVE-2024-55591" },
        { cve: "CVE-2026-126232", epss: "0.123000000", percentile: "0.900000000",
          score_date: "2026-11-26", sha256: "e".repeat(64),
          source_url: "https://api.first.org/data/v1/epss?cve=CVE-2026-126232" },
      ] } },
  }));
  await page.goto("/?view=details");
  await expect(page.getByRole("article").first().getByText("Vulnerability details and vendor guidance")).toBeVisible();
  await page.getByText("Vulnerability details and vendor guidance").first().click();
  await expect(page.locator(".revision-detail").first()
    .getByText("Synthetic Fortinet advisory title")).toHaveCount(0);
  await expect(page.getByText("7.4: Upgrade to 7.4.12 or above")).toBeVisible();
  await expect(page.getByText("Unrelated analyzer remedy")).toHaveCount(0);
  await expect(page.getByText("Synthetic partial rule")).toBeHidden();
  await page.getByText("Source diagnostics (1 issue)").first().click();
  await expect(page.getByText("Synthetic partial rule")).toBeVisible();
  await expect(page.getByText("INCOMPLETE").first()).toBeVisible();
  await expect(page.getByText(/CVE-2026-126232, listed 2026-11-25/).first()).toBeVisible();
  await expect(page.getByText(/CVE-2024-55591, listed 2025-01-14/)).toHaveCount(0);
  await expect(page.getByText(/30-day exploitation probability 0.123000000/).first()).toBeVisible();
  await expect(page.getByText(/30-day exploitation probability 0.454500000/)).toHaveCount(0);
});

test("keeps parser issues available without filling the finding card", async ({ page }) => {
  await page.route("**/api/advisories/fortinet/FG-IR-26-247/revisions/*", (route) => route.fulfill({
    json: { content_sha256: "a".repeat(64), parse_status: "INCOMPLETE",
      imported_at: "2026-11-25T12:00:00Z",
      issues: Array.from({ length: 22 }, (_, index) => `Old issue ${index + 1}`),
      imported_issue_count: 22, issues_truncated: false,
      current_parser: { revision: "fortinet-csaf-cloud-products-v2", status: "INCOMPLETE",
        issues: Array.from({ length: 8 }, (_, index) => `Parser issue ${index + 1}`),
        issue_count: 8, issues_truncated: false } },
  }));
  await page.goto("/?view=details");
  await page.getByText("Vulnerability details and vendor guidance").first().click();
  await expect(page.getByText("Parser issue 5", { exact: true })).toBeHidden();
  await page.getByText("Source diagnostics (8 issues)").first().click();
  await expect(page.getByText("Parser issue 5", { exact: true })).toBeVisible();
  await expect(page.getByText("At import: 22 parser issues. Current parser: 8.")).toBeVisible();
  await expect(page.getByText("Old issue 1", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Parser issue 8", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Show all 8 issues" }).first().click();
  await expect(page.getByText("Parser issue 8", { exact: true }).first()).toBeVisible();
});

test("filters and switches to scoped asset list by keyboard", async ({ page }) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  await page.goto("/?view=details");
  await page.getByLabel("Search").fill("manager.example");
  await expect(page.getByRole("article")).toHaveCount(1);
  const assetsTab = page.getByRole("link", { name: "Assets", exact: true });
  await assetsTab.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Assets" })).toBeVisible();
  await expect(page.getByRole("row", { name: /manager\.example/ })).toBeVisible();
  await expect(page.getByRole("row", { name: /manager\.example/ })).toContainText("Synthetic Site");
  await page.screenshot({ path: "/tmp/fortiwatch-assets-desktop.png", fullPage: true });
  await expect(page.getByRole("columnheader", { name: "Software Filter by vendor and product", exact: true })).toBeVisible();
});

test("searches the full inventory and filters and sorts server-side", async ({ page }) => {
  const inventory = Array.from({ length: 101 }, (_, index) => ({
    id: `asset-${index}`, site_id: siteA, hostname: `device-${String(index).padStart(3, "0")}.example`,
    vendor: index === 100 ? "cisco" : "fortinet", product: index === 100 ? "iosxe" : "fortios",
    version: "7.4.9", last_verified_at: "2026-11-25T12:00:00Z",
    assessment: { affected: 1, unknown: 0, pending_recheck: 0 },
  }));
  await page.route(/\/api\/assets\?/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    let items = inventory.filter((asset) =>
      asset.hostname.includes(params.get("search") ?? "") &&
      (!params.has("vendors") || params.getAll("vendors").includes(asset.vendor)) &&
      (!params.has("software") || params.getAll("software").includes(JSON.stringify([asset.vendor, asset.product]))));
    if (params.get("direction") === "desc") items = [...items].reverse();
    const offset = Number(params.get("offset") ?? 0);
    return route.fulfill({ json: { items: items.slice(offset, offset + Number(params.get("limit"))), total: items.length,
      options: [{ vendor: "cisco", product: "iosxe" }, { vendor: "fortinet", product: "fortios" }] } });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  await expect(page.getByLabel("Page number")).toHaveValue("1");
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page.getByLabel("Page number")).toHaveValue("2");
  const pager = page.getByLabel("Assets pagination");
  await expect(pager.getByRole("combobox", { name: "Per page" })).toHaveAttribute("data-value", "25");
  await chooseDropdown(pager.getByRole("combobox", { name: "Per page" }), "50");
  await expect(page.getByLabel("Page number")).toHaveValue("1");
  await expect(page.locator(".asset-table tbody tr")).toHaveCount(50);
  const search = page.getByRole("searchbox", { name: "Search devices" });
  await search.fill("device-100");
  await expect(page.getByText("1 asset")).toBeVisible();
  await expect(search).toBeFocused();
  await expect(page.getByRole("row", { name: /device-100/ })).toBeVisible();
  await page.getByRole("button", { name: "Clear: Search devices", exact: true }).click();
  await expect(search).toHaveValue("");
  await expect(page.getByLabel("Page number")).toHaveValue("1");
  const software = page.getByRole("button", { name: "Filter by vendor and product", exact: true });
  await expect(software).toHaveCSS("opacity", "0");
  await software.focus();
  await expect(software).toHaveCSS("opacity", "1");
  await software.press("Enter");
  const filters = page.getByRole("dialog", { name: "Filter by vendor and product" });
  await filters.getByRole("checkbox", { name: "Cisco", exact: true }).press("Space");
  await filters.getByRole("checkbox", { name: "Fortinet", exact: true }).press("Space");
  await expect(page.getByRole("row", { name: /device-100/ })).toHaveCount(0);
  const product = filters.getByRole("checkbox", { name: "Cisco / iosxe", exact: true });
  const order = await filters.getByRole("checkbox").evaluateAll(items => items.map(item => item.id));
  const buttons = filters.getByRole("button", { name: /^(Reset|Apply) filters$/ });
  await expect(buttons).toHaveCount(2);
  await expect(filters.getByRole("button", { name: "Reset filters" })).toHaveClass(/cds--btn--secondary/);
  await expect(filters.getByRole("button", { name: "Apply filters" })).toHaveClass(/cds--btn--primary/);
  await product.press("Space");
  await expect(product).toBeChecked();
  expect(await filters.getByRole("checkbox").evaluateAll(items => items.map(item => item.id))).toEqual(order);
  const filteredResponse = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.pathname === "/api/assets" && url.searchParams.getAll("vendors").join(",") === "cisco,fortinet"
      && url.searchParams.get("software") === JSON.stringify(["cisco", "iosxe"]) && response.ok();
  });
  await filters.getByRole("button", { name: "Apply filters", exact: true }).click();
  await filteredResponse;
  await page.mouse.move(0, 0);
  await expect(software).toHaveAttribute("data-filter-active", "true");
  await expect(software).toHaveCSS("opacity", "1");
  await expect(page.getByText("1 asset")).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByLabel("Page number")).toHaveValue("1");
  await page.getByRole("button", { name: "Device", exact: true }).click();
  await expect(page.getByRole("columnheader", { name: "Device" })).toHaveAttribute("aria-sort", "descending");
  await expect(page.getByRole("row", { name: /device-100/ })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole("combobox", { name: "Sort by", exact: true })).toHaveAttribute("data-value", "hostname:desc");
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test("renders readable product names and distinct assessment counts in both themes", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, can_assign_team: true } }));
  await page.emulateMedia({ colorScheme: "light" });
  await page.route("**/api/assets?limit=25", (route) => route.fulfill({ json: { items: [
    { id: "asset-a", site_id: siteA, hostname: "manager.example", vendor: "fortinet",
      product: "fortimanager", version: "7.4.9 build6002", last_verified_at: "2026-11-25T12:00:00Z",
      assessment: { affected: 2, unknown: 1, pending_recheck: 3, not_affected: 4, no_product_status: 5 },
      handling: { open: 1, complete: 1 } },
    { id: "asset-b", site_id: siteA, hostname: "switch.example", vendor: "cisco",
      product: "ios_xe", version: "17.9.4", last_verified_at: "2026-11-25T12:00:00Z" },
    { id: "asset-c", site_id: siteA, hostname: "other.example", vendor: "fortinet",
      product: "unmapped_product", version: "1.2.3", last_verified_at: "2026-11-25T12:00:00Z",
      assessment: { affected: 0, unknown: 0, pending_recheck: 0 } },
  ], total: 3, options: [
    { vendor: "cisco", product: "ios_xe" }, { vendor: "fortinet", product: "fortimanager" },
    { vendor: "fortinet", product: "unmapped_product" },
  ] } }));
  await page.route("**/api/assets/asset-a", (route) => route.fulfill({ json: {
    platform: null, edition: null, model: null, observations: [], observations_truncated: false,
  } }));
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  const manager = page.getByRole("row", { name: /manager.example/ });
  await expect(manager.locator('[data-label="Software"]')).toHaveText("Fortinet / FortiManager7.4.9");
  await expect(manager.locator('[data-label="Software"]')).not.toContainText("build6002");
  await manager.getByRole("button", { name: /^Manage / }).click();
  await expect(page.getByLabel("Software version", { exact: true })).toHaveValue("7.4.9 build6002");
  await manager.getByRole("button", { name: /^Manage / }).click();
  await expect(page.getByRole("row", { name: /switch.example/ })).toContainText("Cisco / IOS XE");
  await expect(page.getByRole("row", { name: /switch.example/ })).toContainText("Assessment unavailable");
  await expect(page.getByRole("row", { name: /other.example/ })).toContainText("Fortinet / unmapped_product");
  await expect(page.getByRole("row", { name: /other.example/ })).toContainText("No completed advisory checks");
  await manager.locator('[data-label="Software assessment"]').click();
  await expect(manager.getByRole("button", { name: /^Manage / })).toHaveAttribute("aria-expanded", "false");
  await expect(manager.getByRole("button", { name: "View findings" }).locator(".row-navigation")).toBeVisible();
  await expect(manager.locator(".asset-assessment-summary > span")).toHaveText([
    "2 affected", "1 unresolved", "3 recheck pending", "5 without product status", "4 vendor not affected",
  ]);
  await expect(manager.locator(".assessment-count-affected")).toHaveCSS("color", "rgb(180, 35, 24)");
  await expect(manager.locator(".assessment-count-uncertain").first()).toHaveCSS("color", "rgb(128, 84, 0)");
  await expect(manager.locator(".assessment-count-uncertain").first()).toHaveCSS("font-weight", "600");
  await expect(manager.locator('[data-label="Decisions"] .asset-impact-summary > span')).toHaveText([
    "1 need follow-up", "1 decisions complete",
  ]);
  const productDropdown = page.getByRole("button", { name: "Filter by vendor and product", exact: true });
  await productDropdown.click();
  await expect(page.getByRole("checkbox", { name: "Cisco / IOS XE", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Switch to dark mode" }).click();
  await expect(manager.locator(".assessment-count-affected")).toHaveCSS("color", "rgb(248, 140, 131)");
  await expect(manager.locator(".assessment-count-uncertain").first()).toHaveCSS("color", "rgb(230, 203, 72)");
});

test("labels canonical Cisco inventory products independently of assessment", async ({ page }) => {
  const identities = [
    { product: "ios", label: "IOS" },
    { product: "meraki_mx", label: "Meraki MX" },
    { product: "meraki_z", label: "Meraki Z" },
    { product: "meraki_mr", label: "Meraki MR" },
    { product: "meraki_ms", label: "Meraki MS" },
  ];
  const unmapped = { product: "meraki_unknown", label: "meraki_unknown (unmapped)" };
  const assets = [...identities, unmapped].map(({ product }, index) => ({
    id: `asset-${index}`, site_id: siteA, hostname: `cisco-${index}.example`, vendor: "cisco",
    product, version: "17.9.4", last_verified_at: "2026-11-25T12:00:00Z",
    assessment: { affected: index === 1 ? 1 : 0, unknown: index === 1 ? 0 : 1, pending_recheck: 0 },
  }));
  await page.route("**/api/assets?limit=25", (route) => route.fulfill({ json: {
    items: assets, total: assets.length, options: assets.map(({ vendor, product }) => ({ vendor, product })),
  } }));
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  for (const [index, identity] of [...identities, unmapped].entries()) {
    const row = page.getByRole("row", { name: new RegExp(`cisco-${index}\\.example`) });
    await expect(row.locator('[data-label="Software"]')).toHaveText(`Cisco / ${identity.label}17.9.4`);
    await expect(row.locator('[data-label="Software assessment"]')).toContainText(index === 1 ? "1 affected" : "1 unresolved");
  }
  await page.getByRole("button", { name: "Filter by vendor and product", exact: true }).click();
  const options = page.getByRole("dialog", { name: "Filter by vendor and product" });
  for (const { label } of identities) {
    await expect(options.getByRole("checkbox", { name: `Cisco / ${label}`, exact: true })).toBeVisible();
  }
});

test("shows an asset assessment and opens only its findings on a phone", async ({ page }) => {
  await page.route("**/api/assets?limit=25", (route) => route.fulfill({ json: { total: 123, items: [{
    id: "asset-a", site_id: siteA, hostname: "manager.example", vendor: "fortinet",
    product: "fortimanager", version: "7.4.9", last_verified_at: "2026-11-25T12:00:00Z",
    assessment: { affected: 1, unknown: 0, pending_recheck: 0, unassessed: 2 },
  }] } }));
  await page.route(/\/api\/findings\?limit=25&asset_id=asset-a$/, (route) => route.fulfill({
    json: { items: [findings[0]] },
  }));
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/?view=details");
  await goToWorkspaceView(page, "Assets");
  await expect(page.getByRole("heading", { name: "Assets", exact: true })).toBeVisible();
  await expect(page.getByLabel("Page number")).toHaveValue("1");
  await expect(page.getByRole("button", { name: "Next" })).toBeEnabled();
  await expect(page.getByRole("row", { name: /manager\.example.*1 affected/ })).toBeVisible();
  await expect(page.getByText("1 affected", { exact: true })).toBeVisible();
  await expect(page.getByText("2 not yet assessed", { exact: true })).toBeVisible();
  await page.getByRole("region", { name: "Assets", exact: true })
    .screenshot({ path: "/tmp/fortiwatch-asset-assessment-progress.png" });
  await page.getByRole("button", { name: "View findings" }).click();
  await expect(page.getByText("Showing advisories for")).toContainText("manager.example");
  await expect(page.getByRole("article")).toHaveCount(1);
  await expect(page.getByRole("article").getByText("Vulnerability details and vendor guidance")).toBeVisible();
  const width = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(width).toBeLessThanOrEqual(390);
});

test("shows an actionable error state without exposing raw API errors", async ({ page }) => {
  await page.route("**/api/findings?limit=25", (route) => route.fulfill({ status: 503, json: {
    error: { code: "DATABASE_UNAVAILABLE" },
  } }));
  await page.goto("/?view=details");
  await expect(page.getByRole("alert")).toContainText("Check the development API and database");
  await expect(page.getByText("DATABASE_UNAVAILABLE")).toHaveCount(0);
});

test("mobile findings fit the viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/?view=details");
  await expect(page.getByRole("article")).toHaveCount(1);
  const width = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(width).toBeLessThanOrEqual(390);
  await page.screenshot({ path: "/tmp/fortiwatch-p1-mobile.png", fullPage: true });
});

test("records an analyst decision with the current evidence identity", async ({ page }) => {
  let saved: Record<string, unknown> | null = null;
  await page.route("**/api/findings/asset-a/fortinet/FG-IR-26-247/workflow", async (route) => {
    if (route.request().method() === "POST") {
      saved = route.request().postDataJSON() as Record<string, unknown>;
      await route.fulfill({ json: { id: "event-1", state: "INVESTIGATING" } });
    } else {
      await route.fulfill({ json: { items: saved ? [{ id: "event-1", state: "INVESTIGATING",
        reason: saved.reason, ticket_reference: saved.ticket_reference,
        actor_label: "operator", revision_sha256: "a".repeat(64),
        asset_fingerprint: "b".repeat(64), expires_at: null,
        created_at: "2026-11-25T12:00:00Z" }] : [] } });
    }
  });
  await page.goto("/?view=details");
  await page.getByRole("button", { name: "Decisions and notes" }).first().click();
  await expect(page.getByText("No decisions recorded.")).toBeVisible();
  await page.getByRole("button", { name: "Save decision" }).click();
  await expect(page.getByRole("alert", { name: "" }).filter({ hasText: "Add a comment" })).toBeVisible();
  expect(saved).toBeNull();
  await page.getByRole("textbox", { name: /Comment \/ reason/ }).fill("Checking impact");
  await page.getByLabel("Ticket reference (optional)").fill("1234567");
  await page.getByRole("button", { name: "Save decision" }).click();
  await expect(page.getByText("Current decision: INVESTIGATING")).toBeVisible();
  await expect(page.locator(".workflow-history li .workflow-comment")).toHaveText("Checking impact");
  await expect(page.locator(".workflow-history li .workflow-ticket")).toHaveText("Ticket: 1234567");
  expect(saved?.expected_revision_sha256).toBe("a".repeat(64));
  expect(saved?.expected_asset_fingerprint).toBe("b".repeat(64));
  await page.reload();
  await page.getByRole("button", { name: "Decisions and notes" }).first().click();
  await expect(page.locator(".workflow-history li .workflow-ticket")).toHaveText("Ticket: 1234567");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Switch to dark mode" }).click();
  await page.screenshot({ path: "/tmp/fortiwatch-decision-mobile.png", fullPage: true });
});

test("accepts risk through a Stockholm calendar date without a time picker", async ({ page }) => {
  await page.clock.setFixedTime(new Date("2026-11-28T12:00:00Z"));
  const submitted: string[] = [];
  await page.route("**/api/findings/asset-a/fortinet/FG-IR-26-247/workflow", async (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as { expires_at: string };
      submitted.push(body.expires_at);
      await route.fulfill({ json: { id: "event-1", state: "ACCEPTED_RISK" } });
    } else {
      await route.fulfill({ json: { items: [] } });
    }
  });
  await page.goto("/?view=details");
  await page.getByRole("button", { name: "Decisions and notes" }).first().click();
  await expect(page.getByText("No decisions recorded.")).toBeVisible();
  await page.getByRole("combobox", { name: "Decision", exact: true }).selectOption("ACCEPTED_RISK");
  const expiry = page.getByLabel("Expiry date (required)", { exact: true });
  await expect(expiry).toHaveAttribute("type", "date");
  await expect(expiry).toHaveAccessibleDescription("Valid through the selected date (Stockholm).");
  await expect(expiry).toHaveAttribute("min", "2026-11-28");
  await page.getByRole("textbox", { name: /Comment \/ reason/ }).fill("Temporary risk acceptance");
  await expiry.fill("2026-11-27");
  await page.getByRole("button", { name: "Save decision" }).click();
  await expect(page.getByText("Choose today or a future expiry date.")).toBeVisible();
  await expect(expiry).toHaveAccessibleDescription("Valid through the selected date (Stockholm). Choose today or a future expiry date.");
  expect(submitted).toHaveLength(0);
  for (const [date, expected] of [
    ["2026-11-28", "2026-11-28T23:00:00.000Z"],
    ["2027-03-28", "2027-03-28T22:00:00.000Z"],
    ["2027-10-31", "2027-10-31T23:00:00.000Z"],
  ]) {
    await page.getByRole("textbox", { name: /Comment \/ reason/ }).fill("Temporary risk acceptance");
    await expiry.fill(date);
    await page.getByRole("button", { name: "Save decision" }).click();
    await expect.poll(() => submitted.at(-1)).toBe(expected);
    await expect(expiry).toHaveValue("");
  }
  expect(submitted).toHaveLength(3);
});

test("updates advisory and asset decision status after saving", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  let resolved = false;
  await page.route("**/api/findings/overview?*", (route) => route.fulfill({ json: {
    items: [{ vendor: "fortinet", advisory_id: "FG-IR-26-247",
      title: "Synthetic advisory", affected_assets: 1, affected_products: ["FortiManager"],
      not_affected_assets: 0, unresolved_assets: 0, pending_recheck: 0,
      no_product_status_assets: 0, open_decisions: resolved ? 0 : 1,
      completed_decisions: resolved ? 1 : 0 }],
    total_groups: 1, affected_advisories: 1, affected_assets: 1,
    open_affected_findings: resolved ? 0 : 1, open_advisories: resolved ? 0 : 1,
    not_affected_assessments: 0, unresolved_assessments: 0,
    no_product_status_assessments: 0,
  } }));
  await page.route(/\/api\/findings\?.*advisory_id=/, (route) => route.fulfill({ json: {
    items: [{ ...findings[0], workflow_state: resolved ? "RESOLVED" : "NEW" }],
  } }));
  await page.route("**/api/assets?limit=25", (route) => route.fulfill({ json: { items: [
    { id: "asset-a", site_id: siteA, hostname: "manager.example", vendor: "fortinet",
      product: "fortimanager", version: "7.4.9", last_verified_at: "2026-11-25T12:00:00Z",
      assessment: { affected: 1, unknown: 0, pending_recheck: 0 },
      handling: { open: resolved ? 0 : 1, complete: resolved ? 1 : 0 } },
  ] } }));
  await page.route("**/api/findings/asset-a/fortinet/FG-IR-26-247/workflow", (route) => {
    if (route.request().method() === "POST") {
      resolved = true;
      return route.fulfill({ json: { id: "event-1", state: "RESOLVED" } });
    }
    return route.fulfill({ json: { items: resolved ? [{ id: "event-1", state: "RESOLVED",
      reason: "Handled in maintenance", actor_label: "operator",
      revision_sha256: "a".repeat(64), asset_fingerprint: "b".repeat(64),
      expires_at: null, created_at: "2026-11-28T10:00:00Z" }] : [] } });
  });
  await page.goto("/");
  await expect(page.getByLabel("Finding overview counts")).toContainText("1 advisory with open findings");
  await page.getByRole("button", { name: /View advisory/ }).click();
  const device = page.getByRole("row", { name: /manager.example/ });
  await expect(device).toContainText("No decision");
  await device.getByRole("button", { name: "manager.example", exact: true }).click();
  await page.getByRole("button", { name: "Decisions and notes" }).click();
  await page.getByRole("combobox", { name: "Decision", exact: true }).selectOption("RESOLVED");
  await page.getByRole("textbox", { name: /Comment \/ reason/ }).fill("Handled in maintenance");
  await page.getByRole("button", { name: "Save decision" }).click();
  await expect(page.getByLabel("Finding overview counts")).toContainText("0 advisories with open findings");
  await expect(device).toContainText("Resolved");
  const resolvedBadge = device.locator(".workflow-resolved");
  await expect(resolvedBadge).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
  await expect(resolvedBadge).toHaveCSS("color", "rgb(20, 83, 45)");
  await expect(device).toContainText("Affected");
  await page.getByRole("button", { name: "Switch to dark mode" }).click();
  await expect(resolvedBadge).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
  await expect(resolvedBadge).toHaveCSS("color", "rgb(101, 201, 135)");
  await expect(page.getByRole("row", { name: /Synthetic advisory/ })).toContainText("1 decisions complete");
  await goToWorkspaceView(page, "Assets");
  const decisionCell = page.getByRole("row", { name: /manager.example/ }).locator('[data-label="Decisions"]');
  await expect(decisionCell.locator(".asset-impact-summary > span")).toHaveText([
    "0 need follow-up", "1 decisions complete",
  ]);
});

test("shows decisions oldest first with Stockholm time and actor", async ({ page }) => {
  await page.route("**/api/findings/asset-a/fortinet/FG-IR-26-247/workflow", (route) => route.fulfill({
    json: { items: [
      { id: "newer", state: "NOT_APPLICABLE", reason: "Second decision", actor_id: "actor-id",
        actor_label: "operator", revision_sha256: "a".repeat(64), asset_fingerprint: "b".repeat(64),
        ticket_reference: "INC-1234567", expires_at: null, created_at: "2026-11-26T10:04:14Z" },
      { id: "older", state: "PLANNED", reason: "First decision", actor_id: "actor-id",
        actor_label: "operator", revision_sha256: "a".repeat(64), asset_fingerprint: "b".repeat(64),
        expires_at: null, created_at: "2026-11-26T10:03:46Z" },
    ] },
  }));
  await page.goto("/?view=details");
  await page.getByRole("button", { name: "Decisions and notes" }).first().click();
  await expect(page.getByText("Current decision: NOT APPLICABLE")).toBeVisible();
  const decisions = page.locator(".workflow ol li");
  await expect(decisions).toHaveCount(2);
  await expect(decisions.nth(0).locator(".workflow-history-meta")).toContainText("PLANNED");
  await expect(decisions.nth(0).locator("time")).toHaveText("2026-11-26 11:03:46");
  await expect(decisions.nth(0).locator(".workflow-comment")).toHaveText("First decision");
  await expect(decisions.nth(1).locator(".workflow-history-meta")).toContainText("NOT APPLICABLE");
  await expect(decisions.nth(1).locator("time")).toHaveText("2026-11-26 11:04:14");
  await expect(decisions.nth(1).locator(".workflow-comment")).toHaveText("Second decision");
  await expect(decisions.nth(1).locator(".workflow-ticket")).toHaveText("Ticket: INC-1234567");
});

test("export uses only the server match state filter", async ({ page }) => {
  await page.route(/\/api\/findings\?limit=25&match_state=/, (route) => route.fulfill({
    json: { items: findings.filter((item) => item.match_state === "UNKNOWN") },
  }));
  await page.route(/\/api\/(findings|assets)\?limit=25&site_id=/, (route) => route.fulfill({
    json: { items: route.request().url().includes("/findings?") ? findings : [] },
  }));
  await page.goto("/?view=details");
  await page.getByLabel("Search").fill("manager.example");
  const matchState = page.getByRole("combobox", { name: "Match state", exact: true });
  await chooseDropdown(matchState, "unknown");
  await expect(matchState).toHaveAttribute("data-value", "unknown");
  await expect(page.getByRole("link", { name: "Export CSV" })).toHaveAttribute(
    "href", "/api/findings/export.csv?match_state=UNKNOWN",
  );
  await expect(page.getByText("Page search is not applied.", { exact: false })).toBeVisible();
  await chooseDropdown(page.getByRole("combobox", { name: "Site for findings and asset impact", exact: true }), siteA);
  await expect(page.getByRole("link", { name: "Export CSV" })).toHaveAttribute(
    "href", `/api/findings/export.csv?match_state=UNKNOWN&site_id=${siteA}`,
  );
});

test("vendor and product filters are sent to the server", async ({ page }) => {
  const requests: string[] = [];
  await page.route(/\/api\/findings\?limit=25&vendor=/, (route) => {
    requests.push(route.request().url());
    return route.fulfill({ json: { items: [findings[0]] } });
  });
  await page.goto("/?view=details");
  const vendor = page.getByLabel("Vendor (exact)");
  const product = page.getByLabel("Product (exact)");
  await vendor.pressSequentially("fortinet");
  await expect(vendor).toBeFocused();
  await product.pressSequentially("fortimanager");
  await expect(product).toBeFocused();
  expect(requests).toHaveLength(0);
  await page.getByRole("form", { name: "Exact vendor and product filters" }).getByRole("button", { name: "Apply" }).click();
  await expect(page.getByRole("article")).toHaveCount(1);
  await expect(page.getByRole("link", { name: "Export CSV" })).toHaveAttribute(
    "href", "/api/findings/export.csv?vendor=fortinet&product=fortimanager",
  );
  await expect.poll(() => requests.length).toBe(1);
  expect(requests[0]).toContain("vendor=fortinet&product=fortimanager");
});

test("previews and commits a synthetic CSV through the asset view", async ({ page }) => {
  await page.route("**/api/assets/import/preview", (route) => route.fulfill({ json: {
    sha256: "a".repeat(64), row_count: 1, valid_count: 1, problems: [],
    warnings: [{ row: 2, code: "SOFTWARE_FAMILY_IN_PLATFORM" }],
  } }));
  let receivedHash = "";
  await page.route("**/api/assets/import/commit", (route) => {
    receivedHash = route.request().headers()["x-preview-sha256"];
    return route.fulfill({ json: { imported_count: 1, asset_ids: ["synthetic-asset"] } });
  });
  await page.goto("/?view=details");
  await goToWorkspaceView(page, "Assets");
  await page.getByText("Import assets from CMDB CSV").click();
  await expect(page.getByRole("link", { name: "Download CSV template" })).toHaveAttribute(
    "href", "/asset-import-template.csv");
  await expect(page.getByText("CSV format and supported products")).toBeVisible();
  await expect(page.getByText("Columns:", { exact: false })).toBeHidden();
  await page.getByLabel("CSV file").setInputFiles({
    name: "synthetic.csv", mimeType: "text/csv",
    buffer: Buffer.from("site_name,hostname,vendor,product,version,platform,edition,model\nSynthetic Site,new.example,fortinet,fortimanager,7.4.9,,,\n"),
  });
  await page.getByRole("button", { name: "Preview CSV" }).click();
  await expect(page.getByText("1 row; 1 valid.")).toBeVisible();
  await expect(page.getByText(/Row 2: Move the software family/)).toBeVisible();
  await page.locator(".import-preview").screenshot({ path: "/tmp/fortiwatch-import-warning.png" });
  await page.getByRole("button", { name: "Commit import" }).click();
  await expect(page.getByText("1 assets imported.", { exact: false })).toBeVisible();
  expect(receivedHash).toBe("a".repeat(64));
});

test("previews misplaced software fields only after enabling correction", async ({ page }) => {
  let finishFirstPreview: (() => void) | undefined;
  const delayedPreview = new Promise<void>((resolve) => { finishFirstPreview = resolve; });
  let previewCount = 0;
  const previewPath = "**/api/assets/import/reconcile/preview?correct_columns=true";
  await page.route(previewPath, async (route) => {
    previewCount += 1;
    if (previewCount === 1) await delayedPreview;
    await route.fulfill({
      json: { sha256: "a".repeat(64), state_sha256: "b".repeat(64), row_count: 1,
        create_count: 0, update_count: 0, unchanged_count: 0, corrected_count: 1, problems: [],
        changes: [{ action: "CORRECT_SOFTWARE", hostname: "fw.example", site_id: siteA,
          old_software: "Product: FortiGate 70G · Platform: fortios",
          new_software: "Product: fortios · Model: FortiGate 70G" }] },
    });
  });
  await page.route("**/api/assets/import/reconcile/commit?correct_columns=true", (route) => {
    expect(route.request().headers()["x-preview-state-sha256"]).toBe("b".repeat(64));
    return route.fulfill({ json: { imported_count: 0, updated_count: 0, unchanged_count: 0, corrected_count: 1 } });
  });
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  await page.getByText("Import assets from CMDB CSV").click();
  await page.getByLabel("Import mode").selectOption("reconcile");
  await expect(page.getByRole("checkbox", { name: /Allow correction/ })).not.toBeChecked();
  await page.getByRole("checkbox", { name: /Allow correction/ }).check();
  await page.getByLabel("CSV file").setInputFiles({
    name: "synthetic.csv", mimeType: "text/csv", buffer: Buffer.from("synthetic"),
  });
  await page.getByRole("button", { name: "Preview CSV" }).click();
  await expect.poll(() => previewCount).toBe(1);
  await page.getByRole("checkbox", { name: /Allow correction/ }).uncheck();
  const staleResponse = page.waitForResponse(previewPath);
  finishFirstPreview?.();
  await staleResponse;
  await expect(page.getByRole("button", { name: "Commit import" })).toHaveCount(0);
  await page.getByRole("checkbox", { name: /Allow correction/ }).check();
  await page.getByRole("button", { name: "Preview CSV" }).click();
  await expect(page.getByText("Product: FortiGate 70G, Platform: fortios")).toBeVisible();
  await expect(page.getByText("Product: fortios, Model: FortiGate 70G")).toBeVisible();
  await page.getByRole("button", { name: "Commit import" }).click();
  await expect(page.getByRole("status").filter({ hasText: "1 software fields corrected" })).toBeVisible();
});

test("previews an explicit CMDB reconciliation before applying version changes", async ({ page }) => {
  await page.route("**/api/assets/import/reconcile/preview", (route) => route.fulfill({ json: {
    sha256: "b".repeat(64), state_sha256: "c".repeat(64), row_count: 2,
    create_count: 1, update_count: 1, unchanged_count: 0, problems: [],
    changes: [{ action: "UPDATE_VERSION", site_id: siteA, hostname: "manager.example",
      old_version: "7.4.9", new_version: "7.4.10" }], changes_truncated: false,
  } }));
  let receivedState = "";
  await page.route("**/api/assets/import/reconcile/commit", (route) => {
    receivedState = route.request().headers()["x-preview-state-sha256"];
    return route.fulfill({ json: { imported_count: 1, updated_count: 1, unchanged_count: 0 } });
  });
  await page.goto("/?view=details");
  await goToWorkspaceView(page, "Assets");
  await page.getByText("Import assets from CMDB CSV").click();
  await page.getByLabel("Import mode").selectOption("reconcile");
  await page.getByLabel("CSV file").setInputFiles({
    name: "cmdb.csv", mimeType: "text/csv",
    buffer: Buffer.from("site_id,hostname,vendor,product,version,platform,edition,model\n123e4567-e89b-12d3-a456-426614174000,new.example,fortinet,fortimanager,7.4.9,,,\n"),
  });
  await page.getByRole("button", { name: "Preview CSV" }).click();
  await expect(page.getByText("2 rows: 1 new, 1 version update, 0 unchanged.")).toBeVisible();
  await expect(page.getByRole("row", { name: /manager\.example.*7\.4\.9.*7\.4\.10/ })).toBeVisible();
  await page.getByRole("button", { name: "Commit import" }).click();
  await expect(page.getByText("1 asset created, 1 version updated, 0 unchanged.",
    { exact: false })).toBeVisible();
  expect(receivedState).toBe("c".repeat(64));
});

test("shows scoped audit identifiers without raw inventory fields", async ({ page }) => {
  await page.goto("/?view=details");
  await page.getByRole("link", { name: "Audit history" }).click();
  await expect(page.getByRole("heading", { name: "Audit history" })).toBeVisible();
  const event = page.getByRole("row", { name: /Asset created/ });
  await expect(event).toBeVisible();
  await expect(event.getByText("synthetic-actor")).toBeHidden();
  await event.getByRole("button", { name: "Asset created" }).press("Enter");
  await expect(page.getByLabel("Identifiers").getByText("synthetic-actor")).toBeVisible();
});

test("keeps notification and audit columns stable when expanding diagnostics", async ({ page }) => {
  await page.route("**/api/notifications?limit=25", (route) => route.fulfill({ json: { items: [
    { id: "synthetic-event", asset_id: "asset-a", vendor_advisory_id: "FG-IR-26-247",
      event_type: "NEW_AFFECTED", status: "FAILED", attempts: 3,
      last_error_type: "SYNTHETIC_" + "LONG_ERROR_TYPE_".repeat(12), created_at: "2026-11-25T12:00:00Z" },
  ] } }));
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  for (const [view, selector, disclosure, detail] of [
    ["System status", ".notification-table", "Unavailable", "SYNTHETIC_"],
    ["Audit", ".audit-table", "Asset created", "synthetic-actor"],
  ]) {
    await goToWorkspaceView(page, view === "Audit" ? "Audit history" : view);
    const table = page.locator(selector);
    await expect(table).toBeVisible();
    const geometry = () => table.locator("thead th").evaluateAll((cells) =>
      cells.map((cell) => {
        const { x, width } = cell.getBoundingClientRect();
        return { x, width };
      }));
    const before = await geometry();
    await table.getByText(disclosure, { exact: true }).click();
    await expect(table.getByText(detail, { exact: false })).toBeVisible();
    const after = await geometry();
    expect(after).toHaveLength(before.length);
    for (const [index, column] of after.entries()) {
      expect(Math.abs(column.x - before[index].x)).toBeLessThanOrEqual(1);
      expect(Math.abs(column.width - before[index].width)).toBeLessThanOrEqual(1);
    }
    for (const width of [740, 390]) {
      await page.setViewportSize({ width, height: 844 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
      expect(await table.evaluate((element) => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
      await expect(table.getByText(detail, { exact: false })).toBeVisible();
    }
    await page.setViewportSize({ width: 1440, height: 900 });
  }
});

test("shows customer notification delivery status", async ({ page }) => {
  await page.route("**/api/notifications?limit=25", (route) => route.fulfill({ json: { items: [
    { id: "synthetic-guidance-event", asset_id: "asset-a", vendor_advisory_id: "FG-IR-26-247",
      event_type: "VENDOR_GUIDANCE_CHANGED", status: "PENDING", attempts: 0,
      last_error_type: null, created_at: "2026-11-28T12:00:00Z" },
  ], has_more: true } }));
  await page.goto("/?view=details");
  await goToWorkspaceView(page, "System status");
  await expect(page.getByRole("heading", { name: "System status", level: 1 })).toBeVisible();
  await expect(page.getByLabel("Notification pagination").getByRole("button", { name: "Previous" })).toBeDisabled();
  const pager = page.getByLabel("Notification pagination");
  const [position, previous, next] = await Promise.all([
    pager.getByText("Page 1", { exact: true }).boundingBox(),
    pager.getByRole("button", { name: "Previous", exact: true }).boundingBox(),
    pager.getByRole("button", { name: "Next", exact: true }).boundingBox(),
  ]);
  expect(position!.x).toBeLessThan(previous!.x);
  expect(previous!.x).toBeLessThan(next!.x);

  await expect(page.getByText("Pending")).toBeVisible();
  await expect(page.getByText("Vendor guidance changed")).toBeVisible();
  await page.screenshot({ path: "/tmp/fortiwatch-guidance-notification.png", fullPage: true });
});

test("displays vendor dates and keeps date sorts selectable across advisory scopes", async ({ page }) => {
  const advisory = {
    vendor: "fortinet", advisory_id: "FG-IR-26-247", title: "Revised advisory",
    affected_assets: 1, unresolved_assets: 0, pending_recheck: 0,
    no_product_status_assets: 0, not_affected_assets: 0,
    affected_products: ["FortiManager", "FortiAnalyzer"], advisory_severity: "HIGH",
    published_date: "2026-11-10", updated_date: "2026-11-24",
    imported_at: "2026-11-30T10:00:00Z", cves: ["CVE-2026-126232"],
  };
  const initialRelease = { ...advisory, advisory_id: "FG-IR-26-248", title: "Initial release",
    published_date: "2026-11-20", updated_date: "2026-11-20" };
  const unknownRelease = { ...advisory, advisory_id: "FG-IR-26-249", title: "Unknown release",
    published_date: null, updated_date: "2026-11-08" };

  await page.route("**/api/findings/overview?*", (route) => {
    const url = new URL(route.request().url());
    const sort = url.searchParams.get("sort") ?? "severity";
    const direction = url.searchParams.get("direction") ?? "desc";
    const order = sort === "published" && direction === "desc" || sort === "updated" && direction === "asc"
      ? [initialRelease, advisory] : [advisory, initialRelease];
    return route.fulfill({ json: {
      items: [...order, unknownRelease], total_groups: 3, has_more: false,
      affected_advisories: 3, affected_assets: 1, open_affected_findings: 3,
      not_affected_assessments: 0, unresolved_assessments: 0, no_product_status_assessments: 0,
    } });
  });

  await page.goto("/");
  const sort = page.getByRole("combobox", { name: "Sort by", exact: true });
  const rows = page.locator(".advisory-date-table > table > tbody > tr");
  const dateCell = (id: string) => rows.filter({ hasText: id }).locator(".advisory-dates");
  for (const scope of ["affected", "assessed", "imported"]) {
    await chooseDropdown(page.getByRole("combobox", { name: "Scope", exact: true }), scope);
    await expect(sort).toHaveAttribute("data-value", "published:desc");
    await expect(rows.first()).toContainText(initialRelease.advisory_id);
    await expect(page.getByRole("columnheader", { name: "Dates", exact: true })).toHaveAttribute("aria-sort", "descending");
    await expect(dateCell(advisory.advisory_id)).toHaveText(/Published 2026-11-10\s*Updated 2026-11-24/);
    await expect(dateCell(initialRelease.advisory_id)).toHaveText("Published 2026-11-20");
    await expect(dateCell(unknownRelease.advisory_id)).toHaveText("Published Unknown");
    await expect(dateCell(unknownRelease.advisory_id)).not.toContainText("2026-11-30");
    for (const [value, first] of [
      ["updated:desc", advisory.advisory_id],
      ["published:desc", initialRelease.advisory_id],
      ["published:asc", advisory.advisory_id],
      ["updated:asc", initialRelease.advisory_id],
    ]) {
      await chooseDropdown(sort, value);
      await expect(rows.first()).toContainText(first);
    }
    const dates = page.getByRole("columnheader", { name: "Dates", exact: true });
    const header = dates.getByRole("button", { name: "Dates", exact: true });
    await expect(dates).toHaveAttribute("aria-sort", "ascending");
    await expect(dates).toHaveAccessibleDescription("Sorted by last updated");
    await header.focus();
    await header.press("Enter");
    await expect(sort).toHaveAttribute("data-value", "published:desc");
    await expect(dates).toHaveAttribute("aria-sort", "descending");
    await expect(rows.first()).toContainText(initialRelease.advisory_id);
    await expect(header).toBeFocused();
    await header.press("Space");
    await expect(sort).toHaveAttribute("data-value", "published:asc");
    await expect(dates).toHaveAttribute("aria-sort", "ascending");
    await expect(rows.first()).toContainText(advisory.advisory_id);
    await chooseDropdown(sort, "published:desc");
    await expect(dates).toHaveAttribute("aria-sort", "descending");
    await expect(rows.first()).toContainText(initialRelease.advisory_id);
    if (scope === "affected") {
      await chooseDropdown(sort, "affected:desc");
      await expect(rows.first()).toContainText(advisory.advisory_id);
      await chooseDropdown(sort, { label: "Published, newest first" });
      await expect(rows.first()).toContainText(initialRelease.advisory_id);
    }
  }
});

for (const { width, theme } of [
  { width: 1440, theme: "light" }, { width: 1440, theme: "dark" },
  { width: 390, theme: "light" }, { width: 390, theme: "dark" },
] as const) {
  test(`selects exact products on ${width}px in ${theme} mode`, async ({ page }) => {
    const requests: URLSearchParams[] = [];
    const drillDowns: URLSearchParams[] = [];
    const group = { vendor: "fortinet", advisory_id: "FG-IR-26-247", title: "Synthetic multi-product advisory",
      affected_products: ["FortiOS", "FortiManager"], affected_assets: 1, open_decisions: 1,
      completed_decisions: 0, unresolved_assets: 0, pending_recheck: 0, no_product_status_assets: 0,
      not_affected_assets: 0, advisory_severity: "HIGH", published_date: "2026-11-10" };
    await page.route("**/api/findings/overview?*", (route) => {
      const params = new URL(route.request().url()).searchParams;
      if (params.get("limit") !== "1") requests.push(params);
      return route.fulfill({ json: {
        items: [group], total_groups: 51, affected_advisories: 51, affected_assets: 50,
        open_affected_findings: 51, unresolved_assessments: 0, no_product_status_assessments: 0,
        not_affected_assessments: 0, product_options: [
          { vendor: "fortinet", product: "fortios" }, { vendor: "cisco", product: "ios_xe" },
          { vendor: "fortinet", product: "fortimanager" },
        ],
      } });
    });
    await page.route(/\/api\/findings\?.*advisory_id=/, (route) => {
      drillDowns.push(new URL(route.request().url()).searchParams);
      return route.fulfill({ json: { items: [findings[0]] } });
    });
    await page.setViewportSize({ width, height: 950 });
    await page.emulateMedia({ colorScheme: theme });
    await page.goto("/");
    await expect(page.getByText("Synthetic multi-product advisory")).toBeVisible();
    await applyColumn(page, "Filter by severity", "High");
    await expect.poll(() => requests.at(-1)?.get("severity")).toBe("HIGH");
    await page.getByLabel("Findings pagination").getByRole("button", { name: "Next" }).click();
    await expect.poll(() => requests.at(-1)?.get("offset")).toBe("25");

    const filters = await openColumn(page, "Filter by product");
    const fortios = filters.panel.getByRole("checkbox", { name: "Fortinet / FortiOS", exact: true });
    const cisco = filters.panel.getByRole("checkbox", { name: "Cisco / IOS XE", exact: true });
    await fortios.focus();
    await fortios.press("Space");
    await cisco.press("Space");
    await filters.panel.getByRole("checkbox", { name: "Fortinet / FortiManager", exact: true }).press("Space");
    await expect.poll(async () => {
      const bounds = await filters.panel.boundingBox();
      return !!bounds && bounds.x >= 0 && bounds.x + bounds.width <= width + 0.5;
    }).toBe(true);
    if (width < 641) await expect(fortios).toBeVisible();
    const identities = ['["cisco","ios_xe"]', '["fortinet","fortimanager"]', '["fortinet","fortios"]'];
    expect(requests.at(-1)?.getAll("software")).toEqual([]);
    await filters.panel.getByRole("button", { name: "Apply filters", exact: true }).click();
    await expect.poll(() => requests.at(-1)?.getAll("software")).toEqual(identities);
    expect(requests.at(-1)?.get("severity")).toBe("HIGH");
    await expect.poll(() => requests.at(-1)?.get("offset")).toBe("0");
    await expect(filters.button).toHaveAttribute("data-filter-active", "true");
    await page.getByRole("button", { name: /View advisory/ }).click();
    await expect.poll(() => drillDowns.at(-1)?.getAll("software")).toEqual(identities);
    const reopened = await openColumn(page, "Filter by product");
    await expect(cisco).toBeChecked();
    await cisco.press("Escape");
    await expect(reopened.button).toBeFocused();
    const reset = page.getByRole("button", { name: "Clear filters", exact: true });
    await reset.click();
    await expect.poll(() => requests.at(-1)?.getAll("software")).toEqual([]);
    const sort = page.getByRole("combobox", { name: "Sort by", exact: true });
    await chooseDropdown(sort, "published:asc");
    await expect.poll(() => {
      const latest = requests.at(-1);
      return [latest?.get("sort"), latest?.get("direction")];
    }).toEqual(["published", "asc"]);
  });
}

test("distinguishes notification loading, transport errors and analyst access", async ({ page }) => {
  let reply = 503;
  let finish = () => {};
  const waiting = new Promise<void>((resolve) => { finish = resolve; });
  await page.route("**/api/notifications?limit=25", async (route) => {
    await waiting;
    await route.fulfill({ status: reply });
  });
  await page.goto("/");
  const notifications = page.getByRole("link", { name: "System status", exact: true });
  await notifications.click();
  await expect(page.getByRole("status").filter({ hasText: "Loading notification delivery" })).toBeVisible();
  await expect(page.getByText("No notification deliveries recorded in this workspace.")).toHaveCount(0);
  finish();
  await expect(page.getByRole("alert")).toContainText("Retrying when idle");
  await goToWorkspaceView(page, "Findings");
  reply = 403;
  await notifications.click();
  await expect(page.getByRole("alert")).toHaveText("Notification status requires analyst access.");
});

test("guards a pending site write against duplicate submission", async ({ page }) => {
  let writes = 0;
  let finish = () => {};
  const waiting = new Promise<void>((resolve) => { finish = resolve; });
  await page.route("**/api/sites", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    writes += 1;
    await waiting;
    await route.fulfill({ status: 201, json: { id: siteB } });
  });
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, can_create_site: true } }));
  await page.goto("/");
  await goToWorkspaceView(page, "Sites");
  await page.getByText("New site", { exact: true }).click();
  await page.getByLabel("Site name").fill("Synthetic pending site");
  await page.getByRole("button", { name: "Add site", exact: true }).click();
  await expect(page.getByRole("button", { name: "Adding site…", exact: true })).toBeDisabled();
  await page.getByLabel("Site name").press("Enter");
  finish();
  await expect(page.getByText("Site created.", { exact: true })).toBeVisible();
  expect(writes).toBe(1);
});

test("uses a themed keyboard-operable select-only dropdown without a native picker", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  const scope = page.getByRole("combobox", { name: "Scope", exact: true });
  await scope.focus();
  await scope.press("Enter");
  const list = page.getByRole("listbox", { name: "Scope" });
  await expect(list).toBeVisible();
  await expect(list).toHaveCSS("background-color", "rgb(37, 37, 40)");
  await expect(list.getByRole("option", { name: "Affected advisories", exact: true })).toHaveAttribute("aria-selected", "true");
  await scope.press("End");
  await scope.press("Escape");
  await expect(list).toHaveCount(0);
  await expect(scope).toHaveAttribute("data-value", "affected");
  await expect(scope).toBeFocused();
  await scope.press("Enter");
  await scope.press("End");
  await scope.press("Enter");
  await expect(scope).toHaveAttribute("data-value", "imported");
  await expect(list).toHaveCount(0);
  await page.setViewportSize({ width: 390, height: 844 });
  await scope.click();
  const bounds = (await list.boundingBox())!;
  expect(bounds.x).toBeGreaterThanOrEqual(0);
  expect(bounds.x + bounds.width).toBeLessThanOrEqual(390);
  await expect(list.getByRole("option", { name: "All imported advisories" })).toHaveAttribute("aria-selected", "true");
  await scope.press("Escape");
});

test("keeps inventory actions compact and preserves drafts when switching editors", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  const add = page.getByRole("button", { name: "New asset", exact: true });
  const upload = page.getByRole("button", { name: "Import assets from CMDB CSV", exact: true });
  await expect(page.getByLabel("Hostname", { exact: true })).toBeHidden();
  await add.click();
  await page.getByLabel("Hostname", { exact: true }).fill("draft.example");
  await upload.click();
  await expect(page.getByLabel("Hostname", { exact: true })).toBeHidden();
  await expect(page.getByLabel("CSV file")).toBeVisible();
  await add.click();
  await expect(page.getByLabel("Hostname", { exact: true })).toHaveValue("draft.example");
  await expect(page.getByLabel("CSV file")).toBeHidden();
  await add.click();
  await page.setViewportSize({ width: 740, height: 900 });
  await expect(page.getByRole("button", { name: /^Manage / }).first()).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Sort by", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(740);
});

test("aligns operational headings and bounds desktop inventory search", async ({ page }) => {
  await page.route("**/api/msp/overview?*", (route) => route.fulfill({ json: {
    has_more: false, items: [{ workspace_id: "synthetic-workspace", workspace: "Synthetic workspace",
      site_id: siteA, site: "Synthetic Site", assets: 1, affected_assets: 1, open_findings: 1, uncertain_assets: 0 }],
  } }));
  await page.setViewportSize({ width: 1512, height: 900 });
  await page.goto("/");
  await goToWorkspaceView(page, "Sites");
  const sites = page.getByRole("heading", { name: "Sites", exact: true });
  await expect(sites).toBeVisible();
  const siteTop = (await sites.boundingBox())!.y;
  const siteTable = page.locator(".site-overview-table");
  await expect(siteTable.getByRole("columnheader", { name: "Uncertain assets" })).toHaveCSS("text-align", "right");
  await expect(siteTable.locator("tbody td").last()).toHaveCSS("text-align", "right");
  await goToWorkspaceView(page, "Assets");
  const assets = page.getByRole("heading", { name: "Assets", exact: true });
  await expect(assets).toBeVisible();
  expect(Math.abs((await assets.boundingBox())!.y - siteTop)).toBeLessThanOrEqual(1);
  const search = page.locator(".asset-controls > .queue-search").filter({ has: page.getByRole("searchbox", { name: "Search devices", exact: true }) });
  const bounds = (await search.boundingBox())!;
  expect(bounds.width).toBeLessThanOrEqual(385);
  await page.getByRole("button", { name: "Import assets from CMDB CSV", exact: true }).click();
  await expect(page.locator("details.import-format")).not.toHaveAttribute("open", "");
});

test("filters all notification history before cursor pagination", async ({ page }) => {
  const events = [
    { id: "event-a", asset_id: "asset-a", asset_hostname: "manager.example", vendor_advisory_id: "FG-IR-26-247",
      event_type: "NEW_AFFECTED", status: "PENDING", attempts: 0, last_error_type: null, created_at: "2026-11-25T12:00:00Z" },
    { id: "event-b", asset_id: "asset-b", asset_hostname: "older.example", vendor_advisory_id: "FG-IR-26-247",
      event_type: "NEW_AFFECTED", status: "FAILED", attempts: 3, last_error_type: "SyntheticError", created_at: "2026-11-24T12:00:00Z" },
  ];
  await page.route("**/api/notifications?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    return params.has("before_id") || params.has("search") || params.has("statuses")
      ? route.fulfill({ json: { items: [events[1]], has_more: false } })
      : route.fulfill({ json: { items: [events[0]], has_more: true } });
  });
  await page.goto("/");
  await goToWorkspaceView(page, "System status");
  await expect(page.getByText("manager.example", { exact: true })).toBeVisible();
  const next = page.getByLabel("Notification pagination").getByRole("button", { name: "Next" });
  await expect(page.getByLabel("Notification pagination").getByRole("combobox", { name: "Per page" })).toHaveAttribute("data-value", "25");
  await next.click();
  await expect(page.getByText("older.example", { exact: true })).toBeVisible();
  await expect(next).toBeDisabled();
  const search = page.getByRole("searchbox", { name: "Search notification history" });
  const request = page.waitForRequest((req) => new URL(req.url()).searchParams.get("search") === "older.example");
  await search.fill("older.example");
  const params = new URL((await request).url()).searchParams;
  expect(params.has("before_id")).toBe(false);
  await expect(page.getByText("older.example", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Filter by delivery status" }).click();
  await page.getByRole("checkbox", { name: "Failed" }).press("Space");
  await page.getByRole("button", { name: "Apply filters", exact: true }).click();
  await expect(page.getByText("manager.example", { exact: true })).toHaveCount(0);
  const pager = page.getByLabel("Notification pagination");
  const sized = page.waitForRequest(req => {
    const url = new URL(req.url());
    return url.pathname === "/api/notifications" && url.searchParams.get("limit") === "100";
  });
  await chooseDropdown(pager.getByRole("combobox", { name: "Per page" }), "100");
  const resized = new URL((await sized).url()).searchParams;
  expect(resized.get("search")).toBe("older.example");
  expect(resized.getAll("statuses")).toEqual(["FAILED"]);
  expect(resized.has("before_id")).toBe(false);
  await expect(pager).toContainText("Page 1");
});

test("deduplicates only identical advisory revisions in expanded devices", async ({ page }) => {
  const sameHash = findings[0].latest_revision_sha256;
  const olderHash = "f".repeat(64);
  await page.route("**/api/findings/overview?*", (route) => route.fulfill({ json: {
    items: [{ vendor: "fortinet", advisory_id: "FG-IR-26-247", title: findings[0].advisory_title,
      revision_sha256: sameHash, descriptions: findings[0].source_descriptions, cves: findings[0].matched_cves,
      source_url: "https://fortiguard.fortinet.com/psirt/FG-IR-26-247", source_export_url: findings[0].source_url,
      affected_products: ["FortiManager"], advisory_severity: "HIGH", affected_assets: 2, open_decisions: 2,
      unresolved_assets: 0, pending_recheck: 0, no_product_status_assets: 0, not_affected_assets: 0 }],
    total_groups: 1, affected_advisories: 1, affected_assets: 2, open_affected_findings: 2,
    unresolved_assessments: 0, no_product_status_assessments: 0, not_affected_assessments: 0,
  } }));
  await page.route(/\/api\/findings\?.*advisory_id=/, (route) => route.fulfill({ json: { items: [
    findings[0], { ...findings[0], asset_id: "asset-older", hostname: "older.example", latest_revision_sha256: olderHash,
      evaluation_stale: true, recheck_reason: "ADVISORY" },
  ] } }));
  await page.route("**/api/advisories/fortinet/FG-IR-26-247/revisions/*", (route) => route.fulfill({ json: {
    content_sha256: route.request().url().endsWith(olderHash) ? olderHash : sameHash,
    parse_status: "INCOMPLETE", imported_at: "2026-11-25T12:00:00Z", issues: ["Synthetic parser issue"],
    fortinet_remediations: { incomplete: false, items: [{ vulnerability_index: 2,
      pointer: "/vulnerabilities/2/remediations/0", product_ids: ["FortiManager"], details: "Synthetic vendor guidance" }] },
  } }));
  await page.goto("/");
  await page.getByRole("button", { name: /View advisory/ }).click();
  await page.getByRole("button", { name: "manager.example", exact: true }).click();
  const article = page.getByRole("article");
  await expect(article.locator(".finding-assessment")).toContainText("The vendor rule includes this installed product and version.");
  await expect(article.locator(".finding-assessment")).toContainText("Configuration exposure was not verified.");
  const remedy = page.getByRole("region", { name: "Vendor remediation" });
  await remedy.locator("summary").click();
  await expect(remedy.getByText("Synthetic vendor guidance", { exact: true })).toBeVisible();
  await expect(article.getByText("Synthetic vendor guidance", { exact: true })).toHaveCount(0);
  await expect(article.locator(".device-source-evidence")).toHaveCount(0);
  await article.getByText("Source diagnostics", { exact: true }).click();
  await expect(article.getByText("See source links above", { exact: true })).toBeVisible();
  await expect(article.getByText("Parse status:", { exact: true })).toHaveCount(0);
  const source = page.getByText("Source diagnostics (1 issue)", { exact: true });
  await source.click();
  await expect(page.locator(".catalog-source-details").getByText("Synthetic parser issue", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "older.example", exact: true }).click();
  await expect(article.locator(".finding-assessment")).toContainText("Recheck pending");
  await expect(article.locator(".finding-assessment")).toContainText("The vendor advisory changed.");
  await expect(article.locator(".finding-assessment")).toContainText("Not reassessed");
  await expect(article.getByText("Source diagnostics (1 parser issue)", { exact: true })).toBeVisible();
  await article.getByText("Source diagnostics (1 parser issue)", { exact: true }).click();
  await expect(article.getByText("Previous match reason", { exact: true })).toBeVisible();
  await expect(article.getByText("Synthetic parser issue", { exact: true })).toBeVisible();
  await expect(article.locator(".device-source-evidence")).toBeVisible();
  await expect(article.getByRole("link", { name: "Open official CSAF export" })).toHaveAttribute("href", findings[0].source_url);
  await page.setViewportSize({ width: 740, height: 900 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(740);
});

test("shows missing product evidence once in source coverage", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: {
    ...context,
    fortinet_scope_review: { total: 1, items: [
      { advisory_id: "FG-IR-26-299", reason: "NO_PRODUCT_EVIDENCE" },
    ] },
  } }));
  await page.goto("/");
  await goToWorkspaceView(page, "System status");
  await page.getByText("Coverage details", { exact: true }).click();
  const review = page.locator(".source-status-row").filter({ hasText: "Fortinet source review" });
  await expect(review).toContainText("1 advisory");
  await expect(review.getByRole("link", { name: "FG-IR-26-299" })).toBeHidden();
  await expect(page.getByText("Cisco advisory coverage", { exact: true })).toBeVisible();
  await expect(review.locator("summary .row-chevron:visible")).toHaveCount(1);
  await review.locator("summary").press("Enter");
  await expect(review.locator("summary .row-chevron:visible")).toHaveCount(1);
  await expect(review.getByText("No usable product status", { exact: false })).toBeVisible();
});

test("labels result counts and hides paging arrows only for a known single page", async ({ page }) => {
  await page.goto("/");
  const pager = page.getByLabel("Findings pagination");
  await expect(pager).toContainText("1 advisory");
  await expect(pager.getByRole("button", { name: "Next" })).toHaveCount(0);
  await expect(pager.getByRole("button", { name: "Previous" })).toHaveCount(0);
  await expect(pager.getByRole("combobox", { name: "Per page" })).toBeVisible();
  await page.getByText("Assessment breakdown", { exact: true }).click();
  const breakdown = page.locator(".assessment-breakdown-list");
  await expect(breakdown.locator("dd")).toHaveText(["2", "1", "1"]);
  await expect(page.getByText(/Decision completion tracks analyst work/)).toBeHidden();
  await page.getByText("About these counts", { exact: true }).click();
  await expect(page.getByText(/Decision completion tracks analyst work/)).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test("shows current-feed status in one navigation step, above notification delivery", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const now = new Date("2026-12-05T09:00:00Z");
  await page.clock.setFixedTime(now);
  await page.route("**/api/context", (route) => route.fulfill({ json: {
    ...context,
    source_health_by_vendor: {
      fortinet: { last_complete_sync: "2026-12-05T07:00:00Z", latest_run: {
        status: "FAILED", discovered: 0, attempted: 0, imported: 0,
        failure_count: 2, completed_at: "2026-12-05T07:30:00Z",
      } },
      cisco: { last_complete_sync: "2026-12-03T08:00:00Z", latest_run: {
        status: "PENDING", discovered: 2899, attempted: 1, imported: 1, failure_count: 0,
        pending_count: 5, completed_at: "2026-12-05T08:15:00Z",
      } },
    },
  } }));
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  await expect(page.getByRole("heading", { name: "Assets", exact: true })).toBeVisible();
  const nav = page.getByRole("navigation", { name: "Workspace" });
  const status = nav.getByRole("link", { name: "System status", exact: true });
  await status.click();
  await expect(status).toHaveAttribute("aria-current", "page");
  await expect(nav.getByRole("button", { name: "Notifications", exact: true })).toHaveCount(0);
  const title = page.getByRole("heading", { name: "Source status", exact: true });
  const delivery = page.getByRole("heading", { name: "Notification delivery", exact: true });
  await expect(title).toBeVisible();
  await expect(delivery).toBeVisible();
  const fortinet = page.getByRole("region", { name: "Fortinet current feed" });
  const cisco = page.getByRole("region", { name: "Cisco incremental feed" });
  await expect(fortinet).toContainText("2026-12-05 08:00");
  await expect(fortinet).toContainText("2026-12-05 08:30");
  await expect(fortinet).toContainText("Failed");
  await expect(cisco).toContainText("5 pending");
  await expect(cisco).toContainText("over 24 hours ago");
  await expect(cisco).toBeInViewport();
  expect((await delivery.boundingBox())!.y).toBeGreaterThan((await cisco.boundingBox())!.y);
  await expect(page.getByText("Coverage details", { exact: true })).toBeVisible();
  await page.screenshot({ path: "/tmp/fortiwatch-system-status-desktop.png" });
  await page.getByRole("button", { name: "Switch to dark mode", exact: true }).click();
  await page.screenshot({ path: "/tmp/fortiwatch-system-status-desktop-dark.png" });
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await expect(cisco).toBeVisible();
  await expect(delivery).toBeVisible();
  await page.screenshot({ path: "/tmp/fortiwatch-system-status-mobile.png" });
});

test("shows missing timestamps without inferring safe coverage from a feed status", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "View system status", exact: true }).click();
  for (const name of ["Fortinet current feed", "Cisco incremental feed"]) {
    const feed = page.getByRole("region", { name });
    await expect(feed).toContainText("No complete sync");
    await expect(feed).toContainText("Not recorded");
  }
  await expect(page.getByRole("heading", { name: "Notification delivery", level: 2 })).toBeVisible();
});

test("Sites opens the affected devices or open findings directly with workspace and site intact", async ({ page }) => {
  const workspaceB = "323e4567-e89b-12d3-a456-426614174000";
  const scoped = (url: URL) => url.searchParams.get("workspace_id") === workspaceB &&
    url.searchParams.get("site_id") === siteB;
  const siteRows = { has_more: false, items: [
    { workspace_id: workspaceB, workspace: "Synthetic Customer B", site_id: siteB,
      site: "Remote Site", assets: 8, affected_assets: 3, open_findings: 4, uncertain_assets: 2 },
    { workspace_id: workspaceB, workspace: "Synthetic Customer B", site_id: siteA,
      site: "Empty Site", assets: 0, affected_assets: 0, open_findings: 0, uncertain_assets: 0 },
  ] };
  await page.route("**/api/msp/overview?*", route => route.fulfill({ json: siteRows }));
  await page.route(`**/api/context?workspace_id=${workspaceB}`, route =>
    route.fulfill({ json: { ...context, name: "Synthetic Customer B" } }));
  await page.route("**/api/sites?selected_site_id=*&workspace_id=*", route => route.fulfill({
    json: { items: [{ id: siteB, name: "Remote Site" }, { id: siteA, name: "Empty Site" }] },
  }));
  const overviewRequests: URL[] = [];
  const group = {
    vendor: "fortinet", advisory_id: "FG-IR-26-247", title: "Synthetic open advisory",
    cves: [], affected_products: ["FortiManager"], affected_assets: 2,
    open_decisions: 1, completed_decisions: 1, unresolved_assets: 0,
    pending_recheck: 0, no_product_status_assets: 0, not_affected_assets: 0,
  };
  await page.route("**/api/findings/overview?*", route => {
    const url = new URL(route.request().url());
    overviewRequests.push(url);
    const groupByAsset = url.searchParams.get("group_by") === "asset";
    const empty = url.searchParams.get("site_id") === siteA;
    return route.fulfill({ json: {
      items: groupByAsset || empty ? [] : [group],
      assets: groupByAsset && !empty ? [{
        asset_id: "remote-example", hostname: "remote.example", site_name: "Remote Site",
        vendor: "fortinet", product: "fortimanager", version: "7.4.9",
        affected_findings: 1, uncertain_assessments: 0, not_affected_assessments: 0,
        open_decisions: 1, completed_decisions: 0, severity_counts: { HIGH: 1 },
      }] : [],
      total_groups: empty ? 0 : 1, affected_advisories: empty ? 0 : 1, affected_assets: empty ? 0 : 3,
      open_affected_findings: empty ? 0 : 4, unresolved_assessments: 0,
      no_product_status_assessments: 0, not_affected_assessments: 0,
    } });
  });
  const resize = (width: number) => page.setViewportSize({ width, height: 900 });
  const goSites = () => goToWorkspaceView(page, "Sites");
  await resize(1440);
  await page.goto("/");
  await goSites();
  const affected = page.getByRole("link", { name: "View 3 affected assets for Remote Site in Synthetic Customer B" });
  const open = page.getByRole("link", { name: "View open findings for Remote Site in Synthetic Customer B" });
  await expect(affected).toBeVisible();
  await expect(open).toBeVisible();
  await page.screenshot({ path: "/tmp/fortiwatch-sites-drilldown-desktop.png" });
  overviewRequests.length = 0;
  await affected.click();
  await expect(page.getByRole("button", { name: "By asset", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("searchbox", { name: "Search devices" })).toBeVisible();
  await expect(page.getByText("remote.example", { exact: true })).toBeVisible();
  const affectedRequest = overviewRequests[0];
  expect(scoped(affectedRequest)).toBe(true);
  expect(affectedRequest.searchParams.get("group_by")).toBe("asset");
  expect(affectedRequest.searchParams.get("include_unresolved")).toBe("false");
  expect(affectedRequest.searchParams.has("decision")).toBe(false);
  await expect(page.getByRole("combobox", { name: "Site for findings and asset impact" })).toHaveAttribute("data-value", siteB);
  await page.screenshot({ path: "/tmp/fortiwatch-sites-affected-desktop.png" });

  await goSites();
  overviewRequests.length = 0;
  await open.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: "By advisory", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("button", { name: /Needs action/ })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByText("Open affected findings", { exact: true })).toBeVisible();
  await page.screenshot({ path: "/tmp/fortiwatch-sites-open-desktop.png" });
  const openRequest = overviewRequests[0];
  expect(scoped(openRequest)).toBe(true);
  expect(openRequest.searchParams.get("decision")).toBe("OPEN");
  expect(openRequest.searchParams.get("include_unresolved")).toBe("false");
  const expanded = page.waitForRequest(request => {
    const url = new URL(request.url());
    return url.pathname === "/api/findings" && scoped(url) && url.searchParams.get("decision") === "OPEN";
  });
  await page.getByRole("button", { name: /View advisory/ }).click();
  await expanded;
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect.poll(() => overviewRequests.at(-1)?.searchParams.has("decision")).toBe(false);

  await resize(390);
  await goSites();
  const zero = page.getByRole("link", { name: "View open findings for Empty Site in Synthetic Customer B" });
  await expect(zero).toBeVisible();
  expect((await zero.boundingBox())!.width).toBeGreaterThanOrEqual(44);
  await page.screenshot({ path: "/tmp/fortiwatch-sites-drilldown-mobile.png" });
  await zero.click();
  await expect(page.getByText("No open affected findings in this scope. This is not a safety clearance.")).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Site for findings and asset impact" })).toHaveAttribute("data-value", siteA);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test("explains affected and unknown findings without opening technical evidence", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const uncertain = { ...findings[1], evaluation_stale: false, recheck_reason: null, workflow_state: "NEW" };
  const stale = { ...findings[0], asset_id: "stale-c", hostname: "recheck.example",
    exposure_state: "CONFIRMED", evaluation_stale: true, recheck_reason: "ADVISORY" };
  await page.route("**/api/findings?limit=25", route => route.fulfill({
    json: { items: [findings[0], uncertain, stale] },
  }));
  await page.goto("/?view=details");
  await page.getByRole("button", { name: /Show 2 unresolved or pending recheck assessments/ }).click();
  const affected = page.getByRole("article").filter({ has: page.getByRole("heading", { name: "manager.example", exact: true }) });
  const unknown = page.getByRole("article").filter({ has: page.getByRole("heading", { name: "unknown.example", exact: true }) });
  const recheck = page.getByRole("article").filter({ has: page.getByRole("heading", { name: "recheck.example", exact: true }) });
  const applicability = (card: Locator) => card.locator(".finding-assessment > div").filter({ hasText: "Software applicability" });
  const exposure = (card: Locator) => card.locator(".finding-assessment > div").filter({ hasText: "Configuration exposure" });
  await expect(applicability(affected)).toContainText("Affected");
  await expect(applicability(affected)).toContainText("The vendor rule includes this installed product and version.");
  await expect(exposure(affected)).toContainText("Unknown");
  await expect(exposure(affected)).toContainText("Configuration exposure was not verified.");
  await expect(applicability(unknown)).toContainText("Unknown");
  await expect(applicability(unknown)).toContainText("Beacon could not interpret the recorded version or build.");
  await expect(exposure(unknown)).toContainText("Unknown");
  await expect(applicability(recheck)).toContainText("Recheck pending");
  await expect(applicability(recheck)).toContainText("The vendor advisory changed.");
  await expect(exposure(recheck)).toContainText("Not reassessed");
  await expect(exposure(recheck)).not.toContainText("Confirmed");
  for (const card of [affected, unknown, recheck]) {
    const details = card.locator("details").filter({ has: page.getByText("Source diagnostics", { exact: true }) });
    await expect(details).not.toHaveAttribute("open", "");
    await expect(details.getByText("Rule pointers", { exact: true })).toBeHidden();
  }
  await affected.scrollIntoViewIfNeeded();
  await page.screenshot({ path: "/tmp/fortiwatch-finding-assessment-desktop.png" });
  await page.getByRole("button", { name: "Switch to dark mode", exact: true }).click();
  await affected.scrollIntoViewIfNeeded();
  await page.screenshot({ path: "/tmp/fortiwatch-finding-assessment-desktop-dark.png" });
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await expect(exposure(affected)).toBeVisible();
  await affected.scrollIntoViewIfNeeded();
  await page.screenshot({ path: "/tmp/fortiwatch-finding-assessment-mobile.png" });
});

test("Back and Forward restore site, inventory search, and the same asset's findings", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const requests: URL[] = [];
  await page.route(/\/api\/assets\?/, route => {
    requests.push(new URL(route.request().url()));
    return route.fulfill({ json: { total: 1, items: [{
      id: "asset-a", site_id: siteA, hostname: "manager.example", vendor: "fortinet",
      product: "fortimanager", version: "7.4.9", last_verified_at: "2026-11-25T12:00:00Z",
    }] } });
  });
  await page.route(/\/api\/findings\?.*asset_id=asset-a(?:&|$)/, route => {
    requests.push(new URL(route.request().url()));
    return route.fulfill({ json: { items: [findings[0]] } });
  });
  const site = page.getByRole("button", { name: "Filter by site", exact: true });
  const inventorySearch = page.getByRole("searchbox", { name: "Search devices" });
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  await site.click();
  await page.getByRole("checkbox", { name: "Synthetic Site" }).press("Space");
  await page.getByRole("dialog").getByRole("button", { name: "Apply filters", exact: true }).click();
  await expect.poll(() => requests.at(-1)?.searchParams.getAll("site_ids")).toEqual([siteA]);
  await inventorySearch.fill("manager.example");
  await expect.poll(() => requests.at(-1)?.searchParams.get("search")).toBe("manager.example");
  await page.getByRole("button", { name: "Software", exact: true }).click();
  await expect.poll(() => requests.at(-1)?.searchParams.get("sort")).toBe("software");
  await page.getByRole("button", { name: "View findings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Finding details", exact: true })).toBeVisible();
  await expect(page.locator(".asset-scope")).toContainText("manager.example");
  let url = new URL(page.url());
  expect(url.searchParams.get("page")).toBe("findings");
  expect(url.searchParams.get("asset")).toBe("asset-a");
  expect(url.searchParams.has("site")).toBe(false);
  expect(page.url()).not.toContain("manager.example");
  await page.screenshot({ path: "/tmp/fortiwatch-back-to-assets-desktop.png" });

  await page.goBack();
  await expect(page.getByRole("heading", { name: "Assets", exact: true })).toBeVisible();
  await expect(site).toHaveAttribute("data-filter-active", "true");
  await expect(inventorySearch).toHaveValue("manager.example");
  await expect.poll(() => requests.at(-1)?.searchParams.get("sort")).toBe("software");
  await expect.poll(() => requests.at(-1)?.searchParams.get("search")).toBe("manager.example");

  await page.goForward();
  await expect(page.locator(".asset-scope")).toContainText("manager.example");
  await expect.poll(() => requests.at(-1)?.searchParams.get("asset_id")).toBe("asset-a");
  await page.getByRole("button", { name: "Back to assets", exact: true }).click();
  await expect(inventorySearch).toHaveValue("manager.example");
  await expect(site).toHaveAttribute("data-filter-active", "true");

  await goToWorkspaceView(page, "Audit history");
  await expect(page.getByRole("heading", { name: "Audit history" })).toBeVisible();
  url = new URL(page.url());
  expect(url.searchParams.get("page")).toBe("audit");
  await page.goBack();
  await expect(inventorySearch).toHaveValue("manager.example");
  await page.goForward();
  await expect(page.getByRole("heading", { name: "Audit history" })).toBeVisible();
});

test("Back restores a site-scoped open queue and search after visiting System status", async ({ page }) => {
  const workspace = "323e4567-e89b-12d3-a456-426614174000";
  await page.route(/\/api\/context\?workspace_id=/, route => route.fulfill({ json: context }));
  await page.route(/\/api\/sites\?selected_site_id=/, route => route.fulfill({
    json: { items: [{ id: siteA, name: "Synthetic Site" }] },
  }));
  await page.route(/\/api\/notifications\?/, route => route.fulfill({ json: { items: [] } }));
  const queueReads: URL[] = [];
  await page.route("**/api/findings/overview?*", route => {
    queueReads.push(new URL(route.request().url()));
    return route.fulfill({ json: { items: [], total_groups: 0, affected_advisories: 0, affected_assets: 0,
      open_affected_findings: 0, unresolved_assessments: 0, no_product_status_assessments: 0,
      not_affected_assessments: 0 } });
  });
  await page.goto("/?" + new URLSearchParams({ workspace, site: siteA, queue: "open-findings" }));
  const search = page.getByRole("searchbox", { name: "Search advisories" });
  await search.fill("RADIUS");
  await expect.poll(() => queueReads.at(-1)?.searchParams.get("search")).toBe("RADIUS");
  const sort = page.getByRole("combobox", { name: "Sort by", exact: true });
  await chooseDropdown(sort, "updated:asc");
  await chooseDropdown(page.getByRole("combobox", { name: "Per page", exact: true }), "50");
  const status = page.getByRole("navigation", { name: "Workspace" }).getByRole("link", { name: "System status", exact: true });
  await status.click();
  await expect(page.getByRole("heading", { name: "System status", exact: true })).toBeVisible();
  await page.goBack();
  await expect(search).toHaveValue("RADIUS");
  await expect(page.getByRole("combobox", { name: "Site for findings and asset impact" })).toHaveAttribute("data-value", siteA);
  await expect.poll(() => {
    const params = queueReads.at(-1)?.searchParams;
    return [params?.get("workspace_id"), params?.get("site_id"), params?.get("decision"), params?.get("search")];
  }).toEqual([workspace, siteA, "OPEN", "RADIUS"]);
  await expect(sort).toHaveAttribute("data-value", "updated:asc");
  await expect(page.getByRole("combobox", { name: "Per page", exact: true })).toHaveAttribute("data-value", "50");
  expect(new URL(page.url()).searchParams.get("queue")).toBe("open-findings");
  expect(page.url()).not.toContain("RADIUS");
  await page.goForward();
  await expect(status).toHaveAttribute("aria-current", "page");
  await page.reload();
  await expect(page.getByRole("heading", { name: "System status", exact: true })).toBeVisible();
});

test("a direct device findings URL has a Back to assets fallback", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route(/\/api\/findings\?.*asset_id=asset-a(?:&|$)/, route => route.fulfill({
    json: { items: [findings[0]] },
  }));
  await page.route(/\/api\/sites\?selected_site_id=/, route => route.fulfill({
    json: { items: [{ id: siteA, name: "Synthetic Site" }] },
  }));
  await page.route(/\/api\/assets\?/, route => route.fulfill({ json: { total: 0, items: [] } }));
  await page.goto("/?" + new URLSearchParams({ page: "findings", site: siteA, view: "details", asset: "asset-a" }));
  await expect(page.locator(".asset-scope")).toContainText("manager.example");
  await page.getByRole("button", { name: "Back to assets", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Assets", exact: true })).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Site for findings and asset impact" })).toHaveAttribute("data-value", siteA);
  expect(new URL(page.url()).searchParams.get("page")).toBe("assets");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

test("keeps laptop operational tables comparable across themes", async ({ page }) => {
  await page.setViewportSize({ width: 1056, height: 900 });
  for (const theme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: theme });
    await page.goto("/");
    const nav = page.getByRole("navigation", { name: "Workspace" });
    for (const [view, selector] of [["Findings", ".advisory-date-table"], ["Assets", ".asset-table"], ["Audit", ".audit-table"]]) {
      await nav.getByRole("link", { name: view === "Audit" ? "Audit history" : view, exact: true }).click();
      const table = page.locator(selector).locator("table");
      await expect(table).toBeVisible();
      const cell = table.locator("tbody tr > :is(th,td)").first();
      await expect(cell).toHaveCSS("display", "table-cell");
      await expect(cell).toHaveCSS("font-size", "14px");
      await expect(cell).toHaveCSS("line-height", "20px");
      expect(await table.evaluate((e) => e.parentElement!.scrollWidth)).toBeLessThanOrEqual(
        await table.evaluate((e) => e.parentElement!.clientWidth + 1));
      if ((process.env.BEACON_UX_SCREENSHOTS ?? process.env.FORTIWATCH_UX_SCREENSHOTS))
        await page.screenshot({path: `/tmp/fortiwatch-ux2-${view}-${theme}.png`});
    }
  }
  await navToFindings();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator(".advisory-date-table tbody tr").first()).toHaveCSS("display", "grid");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);

  async function navToFindings() {
    await goToWorkspaceView(page, "Findings");
  }
});

test("bypasses the workspace menu and focuses deliberate route changes", async ({ page }) => {
  await page.goto("/");
  const nav = page.getByRole("navigation", { name: "Workspace" });
  await expect(nav).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("main")).toBeFocused();
  await expect(page.getByLabel("Finding overview counts")).toBeVisible();
  const audit = nav.getByRole("link", { name: "Audit history", exact: true });
  await expect(audit).toHaveAttribute("href", /[?&]page=audit(?:&|$)/);
  await audit.press("Enter");
  await expect(audit).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("heading", { name: "Audit history" })).toBeFocused();
  await page.goBack();
  await expect(page.getByRole("heading", { name: "Findings", exact: true })).toBeFocused();
  const search = page.getByRole("searchbox", { name: "Search advisories" });
  await search.fill("RADIUS");
  await expect(search).toBeFocused();
});

test("shows current site and secondary filters beside the findings list", async ({ page }) => {
  await page.route("**/api/sites?selected_site_id=*", (route) => route.fulfill({ json: { items: [{ id: siteA, name: "Synthetic Site" }] } }));
  await page.goto(`/?site=${siteA}`);
  const summary = page.locator(".queue-context");
  await expect(summary).toContainText("Site: Synthetic Site");
  await applyColumn(page, "Filter by severity", "High");
  await expect(page.getByRole("button", { name: "Filter by severity", exact: true })).toHaveAttribute("data-filter-active", "true");
  await expect(summary).toContainText("Filters: High");
});


test("shares search sizing and keyboard clear in overview and page-local finding details", async ({ page }) => {
  for (const [url, label] of [["/", "Search advisories"], ["/?view=details", "Search findings on this page"]]) {
    await page.goto(url);
    const search = page.getByRole("searchbox", { name: label, exact: true });
    await expect(search).toHaveCSS("min-height", "44px");
    await search.fill("RADIUS");
    const clear = page.getByRole("button", { name: `Clear: ${label}`, exact: true });
    await clear.press("Enter");
    await expect(search).toBeFocused();
    await expect(search).toHaveValue("");
    await expect(clear).toHaveCount(0);
  }
});

test("makes workspace-wide audit scope explicit without losing the Findings site selection", async ({ page }) => {
  await page.route("**/api/sites?selected_site_id=*", route => route.fulfill({
    json: { items: [{ id: siteA, name: "Synthetic Site" }] },
  }));
  await page.route(/\/api\/assets\?.*site_id=/, route => route.fulfill({ json: { items: [], total: 0 } }));
  const auditReads: URL[] = [];
  await page.route("**/api/audit?*", route => {
    auditReads.push(new URL(route.request().url()));
    return route.fulfill({ json: { items: [], has_more: false } });
  });
  await page.goto(`/?site=${siteA}`);
  const site = page.getByRole("combobox", { name: "Site for findings and asset impact" });
  await expect(site).toHaveAttribute("data-value", siteA);
  await goToWorkspaceView(page, "Audit history");
  await expect(page.getByText("Audit events for this workspace, across all sites.")).toBeVisible();
  await expect(site).toHaveCount(0);
  await expect.poll(() => auditReads.length).toBeGreaterThan(0);
  for (const audit of auditReads) {
    expect(audit.searchParams.has("site")).toBe(false);
    expect(audit.searchParams.has("site_id")).toBe(false);
  }
  await goToWorkspaceView(page, "Assets");
  await expect(site).toHaveAttribute("data-value", siteA);
  await page.goBack();
  await expect(site).toHaveCount(0);
  await page.goBack();
  await expect(site).toHaveAttribute("data-value", siteA);
});

test("distinguishes empty Audit history, no filter matches, and request failure", async ({ page }) => {
  await page.route("**/api/audit?*", route => {
    const params = new URL(route.request().url()).searchParams;
    return params.getAll("actions").includes("LOGOUT_SUCCEEDED") ? route.fulfill({ status: 503 }) :
      route.fulfill({ json: { items: [], has_more: false } });
  });
  await page.goto("/?page=audit");
  await expect(page.getByRole("status").filter({ hasText: "No audit events match these filters." })).toBeVisible();
  await page.getByRole("button", { name: "Filter by date range" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Reset filters", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "No audit events recorded in this workspace." })).toBeVisible();
  const filter = page.getByRole("button", { name: "Filter by audit event" });
  await filter.click();
  await page.getByRole("checkbox", { name: "Signed in", exact: true }).press("Space");
  await page.getByRole("button", { name: "Apply filters", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "No audit events match these filters." })).toBeVisible();
  await filter.click();
  await page.getByRole("checkbox", { name: "Signed out", exact: true }).press("Space");
  await page.getByRole("button", { name: "Apply filters", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("Audit history could not be loaded.");
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
});

test("filters audit history by Stockholm date and event before pagination", async ({ page }) => {
  await page.route("**/api/audit?*", (route) => route.fulfill({ json: {
    items: [{ id: "event-older", actor_id: "synthetic-actor", action: "ASSET_CREATED",
      object_id: "asset-a", created_at: "2026-11-25T12:00:00Z" }], has_more: false,
  } }));
  await page.goto("/");
  await goToWorkspaceView(page, "Audit history");
  await page.getByRole("button", { name: "Filter by audit event" }).click();
  await page.getByRole("checkbox", { name: "Asset created" }).press("Space");
  await page.getByRole("button", { name: "Apply filters", exact: true }).click();
  const request = page.waitForRequest((req) => new URL(req.url()).searchParams.get("date_from") === "2026-11-25");
  const date = page.getByRole("button", { name: "Filter by date range" });
  const panel = page.getByRole("dialog");
  await date.click();
  await page.getByLabel("From date (Stockholm)").fill("2026-11-25");
  await panel.getByRole("button", { name: "Apply filters", exact: true }).click();
  expect(new URL((await request).url()).searchParams.get("actions")).toBe("ASSET_CREATED");
  await expect(page.getByRole("cell", { name: "Asset created", exact: true })).toBeVisible();
  await date.click();
  await page.getByLabel("To date (Stockholm)").fill("2026-11-24");
  await panel.getByRole("button", { name: "Apply filters", exact: true }).click();
  const audit = page.getByRole("region", { name: "Audit history" });
  await expect(audit.getByRole("alert")).toHaveText("The start date must be on or before the end date.");
  await date.click();
  await panel.getByRole("button", { name: "Reset filters", exact: true }).click();
  await expect(date).toBeFocused();
  await expect(audit.getByRole("alert")).toHaveCount(0);
});

test("shows the device name once above its advisory cards and preserves installed version per finding", async ({ page }) => {
  await page.route(/\/api\/findings\?.*asset_id=asset-a/, route => route.fulfill({ json: { items: [
    findings[0], { ...findings[0], vendor_advisory_id: "FG-IR-26-248" },
  ] } }));
  await page.goto("/?view=details&asset=asset-a");
  await expect(page.locator(".asset-scope").getByText("manager.example", { exact: true })).toBeVisible();
  const cards = page.getByRole("article");
  await expect(cards).toHaveCount(2);
  await expect(cards.getByRole("heading", { name: "manager.example" })).toHaveCount(0);
  await expect(cards.getByRole("heading", { name: "FG-IR-26-248" })).toBeVisible();
  await expect(cards.first()).toContainText("7.4.9");
  await expect(page.getByRole("group", { name: "Finding details pagination" })).toContainText("Page 1");
});

test("scopes CSV to the selected device and keeps viewers from creating sites", async ({ page }) => {
  await page.route("**/api/findings?limit=25&asset_id=*", (route) => route.fulfill({ json: { items: [findings[0]] } }));
  await page.goto("/?view=details&asset=asset-a");
  await expect(page.getByRole("link", { name: "Export CSV" })).toHaveAttribute(
    "href", "/api/findings/export.csv?asset_id=asset-a",
  );
  await expect(page.getByText(/Scope: manager.example/)).toBeVisible();
  await goToWorkspaceView(page, "Sites");
  await expect(page.getByRole("button", { name: "New site", exact: true })).toHaveCount(0);
});

test("shows source versions beneath products and follow-up sites", async ({ page }, testInfo) => {
  await page.route(/\/api\/findings\/overview\?/, (route) => route.fulfill({ json: {
    items: [{
      vendor: "fortinet", advisory_id: "FG-IR-00-001", title: "Synthetic version presentation",
      affected_version_groups: [
        { product: "FortiOS", versions: ["7.4.6", "7.4.7"] },
        { product: "FortiProxy", versions: ["7.4.3–7.4.6"] },
        { product: "FortiManager", versions: ["7.4.9"] },
      ],
      site_impact: [
        { site_id: siteA, site_name: "Synthetic Customer", affected_assets: 2, uncertain_assets: 0, open_devices: 2 },
        { site_id: siteB, site_name: "Uncertain Only", affected_assets: 0, uncertain_assets: 1, open_devices: 0 },
      ],
      affected_assets: 2, open_decisions: 2, unresolved_assets: 1, pending_recheck: 0,
      no_product_status_assets: 0, not_affected_assets: 0,
    }],
    total_groups: 1, affected_advisories: 1, affected_assets: 2, open_affected_findings: 2,
    not_affected_assessments: 0, unresolved_assessments: 1, no_product_status_assessments: 0,
  } }));
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  const row = page.getByRole("row", { name: /Synthetic version presentation/ });
  const products = row.locator('[data-label="Affected products"]');
  await expect(products.getByText("7.4.6, 7.4.7", { exact: true })).toBeVisible();
  await expect(products.getByText("7.4.9", { exact: false })).not.toBeVisible();
  await expect(row.getByText("1 Site", { exact: true })).toBeVisible();
  await expect(row.getByText("Synthetic Customer", { exact: true })).toHaveCount(0);
  await expect(row.getByText("2 devices", { exact: true })).toBeVisible();
  await expect(row.getByText("1 uncertain", { exact: true })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("findings-desktop.png") });
  await expect(products.getByText("+1 more", { exact: true })).toBeVisible();
  await expect(products.locator("details")).toHaveCount(0);
  const disclosure = row.getByRole("button", { name: /advisory/ });
  await expect(disclosure).toHaveAttribute("aria-expanded", "false");
  await row.getByText("2 devices", { exact: true }).click();
  await expect(disclosure).toHaveAttribute("aria-expanded", "true");
  const detail = page.getByLabel("Details for FG-IR-00-001");
  await expect(detail).toBeVisible();
  await detail.getByText("Affected products and versions", { exact: true }).click();
  await expect(detail.getByText("7.4.9", { exact: false })).toBeVisible();
  const versions = detail.getByRole("table", { name: "Source-listed affected products and versions" });
  await expect(versions.getByRole("rowheader", { name: "FortiManager" })).toBeVisible();
  const versionSearch = detail.getByRole("searchbox", { name: "Search affected products or versions" });
  await versionSearch.fill("7.4.9");
  await expect(versions.getByRole("rowheader", { name: "FortiOS" })).toHaveCount(0);
  await expect(versions.getByRole("rowheader", { name: "FortiManager" })).toBeVisible();
  await versionSearch.fill("not a source version");
  await expect(detail.getByText("No source-listed products or versions match this search.")).toBeVisible();
  await disclosure.focus();
  await disclosure.press("Enter");
  await expect(disclosure).toHaveAttribute("aria-expanded", "false");
});

test("assigns an asset team and keeps it out of the findings overview", async ({ page }) => {
  let team: string | null = null;
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, can_assign_team: true } }));
  await page.route("**/api/assets/asset-a", (route) => route.fulfill({ json: {
    platform: null, edition: null, model: null, responsible_team: team, observations: [],
  } }));
  await page.route("**/api/assets/asset-a/identity", (route) => {
    expect(route.request().method()).toBe("PATCH");
    const payload = route.request().postDataJSON();
    expect(payload.team.expected).toBeNull();
    team = payload.team.name;
    return route.fulfill({ status: 204 });
  });
  await page.route(/\/api\/findings\?.*advisory_id=/, (route) => route.fulfill({ json: {
    items: [{ ...findings[0], responsible_team: team }],
  } }));
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  await page.getByRole("button", { name: /^Manage / }).click();
  await expect(page.getByRole("cell", { name: "Unassigned", exact: true })).toBeVisible();
  await page.getByRole("combobox", { name: "Responsible team", exact: true }).click();
  await page.getByRole("option", { name: "Enter new team name…" }).click();
  await page.getByRole("textbox", { name: "New team name" }).fill("Network Operations");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByText("Changes saved.", { exact: true })).toBeVisible();
  await goToWorkspaceView(page, "Findings");
  await expect(page.locator(".overview-table")).toBeVisible();
  await expect(page.locator(".overview-table")).not.toContainText("Network Operations");
  await page.getByRole("button", { name: /View advisory/ }).click();
  await page.getByRole("button", { name: "manager.example", exact: true }).click();
  await expect(page.getByText("Responsible team: Network Operations")).toBeVisible();
});

test("counts open sites once and scopes expanded devices to a selected site", async ({ page }) => {
  await page.route(/\/api\/findings\/overview\?/, (route) => route.fulfill({ json: {
    items: [{
      vendor: "fortinet", advisory_id: "FG-IR-26-247", title: "Synthetic MSP advisory",
      site_impact: [
        { site_id: siteA, site_name: "Synthetic North", affected_assets: 2, uncertain_assets: 0, open_devices: 2 },
        { site_id: siteB, site_name: "Synthetic South", affected_assets: 1, uncertain_assets: 1, open_devices: 1 },
        { site_id: "other-site", site_name: "Uncertain Only", affected_assets: 0, uncertain_assets: 1, open_devices: 0 },
      ],
      affected_assets: 3, open_decisions: 3, unresolved_assets: 2, pending_recheck: 0,
      no_product_status_assets: 0, not_affected_assets: 0,
    }],
    total_groups: 1, affected_advisories: 1, affected_assets: 3, open_affected_findings: 3,
    not_affected_assessments: 0, unresolved_assessments: 2, no_product_status_assessments: 0,
  } }));
  await page.goto("/");
  const row = page.getByRole("row", { name: /Synthetic MSP advisory/ });
  await expect(row.getByText("2 Sites", { exact: true })).toBeVisible();
  await expect(row.getByText("3 devices", { exact: true })).toBeVisible();
  await expect(row.getByText("2 uncertain", { exact: true })).toBeVisible();
  await row.getByRole("button", { name: /View advisory/ }).click();
  const request = page.waitForRequest(req => {
    const url = new URL(req.url());
    return url.pathname === "/api/findings" && url.searchParams.getAll("site_ids").length === 2;
  });
  const button = page.getByRole("button", { name: "Filter by device site", exact: true });
  await button.click();
  const panel = page.getByRole("dialog");
  await panel.getByRole("checkbox", { name: "Synthetic North", exact: true }).press("Space");
  await panel.getByRole("checkbox", { name: "Synthetic South", exact: true }).press("Space");
  await panel.getByRole("button", { name: "Apply filters", exact: true }).click();
  const params = new URL((await request).url()).searchParams;
  expect(params.getAll("site_ids")).toEqual([siteA, siteB].sort());
  expect(params.has("decision")).toBe(false);
  await expect(button).toHaveAttribute("data-filter-active", "true");
});

test("searches the full site directory and keeps the selected site in the table filter", async ({ page }, testInfo) => {
  const found = "99999999-9999-4999-8999-999999999999";
  await page.route("**/api/sites?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    if (params.get("search") === "distant" || params.get("selected_site_id") === found) {
      return route.fulfill({ json: { items: [{ id: found, name: "Distant Customer" }] } });
    }
    if (params.has("search")) return route.fulfill({ json: { items: [] } });
    return route.fallback();
  });
  await page.goto("/");
  const selected = await openColumn(page, "Filter by site and decision status");
  const search = selected.panel.getByRole("searchbox", { name: "Search site", exact: true });
  await expect(search).not.toBeFocused();
  await search.fill("distant");
  await selected.panel.getByRole("checkbox", { name: "Distant Customer" }).press("Space");
  await page.screenshot({path: testInfo.outputPath("site-search-desktop.png")});
  const request = page.waitForRequest(req => new URL(req.url()).searchParams.getAll("site_ids").includes(found));
  await selected.panel.getByRole("button", { name: "Apply filters", exact: true }).click();
  await request;
  await expect(selected.button).toHaveAttribute("data-filter-active", "true");
  await expect(page).not.toHaveURL(new RegExp(`site=${found}`));
  await selected.button.click();
  await expect(selected.panel.getByRole("checkbox", { name: "Distant Customer" })).toBeChecked();
  await page.keyboard.press("Escape");
  await expect(selected.button).toBeFocused();
});

test("previews distinct Cisco software even when one has several hardware platforms", async ({ page }) => {
  await page.route("**/api/findings/overview?*", (route) => route.fulfill({ json: {
    items: [{ vendor: "cisco", advisory_id: "cisco-sa-synthetic", title: "Synthetic multiplatform advisory",
      affected_products: ["ASA", "FTD"],
      affected_version_groups: [
        { product: "ASA", platform: "Firepower 1000", versions: ["9.20.3.4"] },
        { product: "ASA", platform: "Firepower 2100", versions: ["9.20.3.6"] },
        { product: "FTD", platform: "Firepower 2100", versions: ["7.4.2"] },
      ],
      affected_assets: 1, open_decisions: 1, unresolved_assets: 0,
      pending_recheck: 0, not_affected_assets: 0, no_product_status_assets: 0 }],
    total_groups: 1, affected_advisories: 1, affected_assets: 1, open_affected_findings: 1,
    unresolved_assessments: 0, no_product_status_assessments: 0, not_affected_assessments: 0,
  } }));
  await page.goto("/");
  const row = page.getByRole("row", { name: /Synthetic multiplatform advisory/ });
  await expect(row.getByText("7.4.2", { exact: true })).toBeVisible();
  await expect(row.getByText("9.20.3.6", { exact: false })).not.toBeVisible();
  const open = row.getByRole("button", { name: /View advisory/ });
  await expect(open).toHaveAttribute("aria-expanded", "false");
  await expect(row.locator("details")).toHaveCount(0);
  await open.click();
  const detail = page.getByRole("region", { name: "Details for cisco-sa-synthetic" });
  await detail.getByText("Affected products and versions", { exact: true }).click();
  await expect(detail.getByText("9.20.3.6", { exact: false })).toBeVisible();
});

test("operational cards show scoped counts and open their exact queues", async ({ page }) => {
  const calls: URLSearchParams[] = [];
  await page.route(/\/api\/findings\/overview\?/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    calls.push(params);
    const scoped = params.get("site_id") === siteA;
    return route.fulfill({ json: {
      items: [{ vendor: "fortinet", advisory_id: "FG-IR-26-247", title: "Synthetic KEV advisory",
        open_kev_cves: ["CVE-2026-126232"], affected_assets: 1, open_decisions: 1,
        not_affected_assets: 0, no_product_status_assets: 0, unresolved_assets: 1, pending_recheck: 0 }],
      total_groups: 1, affected_advisories: 1, affected_assets: 1, open_affected_findings: 1,
      open_advisories: scoped ? 4 : 7, open_assets: scoped ? 8 : 13, open_sites: scoped ? 1 : 3,
      uncertain_advisories: 2, catalog_advisories: 2900, kev_open_advisories: scoped ? 0 : 1,
      not_affected_assessments: 0, unresolved_assessments: 1, no_product_status_assessments: 0,
    } });
  });
  await page.goto("/");
  const action = page.getByRole("button", { name: /Needs action/ });
  const investigation = page.getByRole("button", { name: /Needs verification/ });
  const catalog = page.getByRole("button", { name: /Advisory catalog/ });
  await expect(action).toContainText("7 advisories with open findings");
  await expect(action).toContainText("3 Sites · 13 devices");
  await expect(action).toContainText("1 advisory with open KEV matches");
  await expect(page.getByText("KEV", { exact: true })).toBeVisible();
  await action.click();
  await expect.poll(() => calls.at(-1)?.get("sort")).toBe("priority");
  expect(calls.at(-1)?.get("decision")).toBe("OPEN");
  await page.goto(`/?site=${siteA}`);
  await expect(action).toContainText("1 Site · 8 devices");
  await expect(action).toContainText("0 advisories with open KEV matches");
  await investigation.click();
  await expect.poll(() => calls.at(-1)?.get("uncertain_only")).toBe("true");
  const request = page.waitForRequest((req) => {
    const url = new URL(req.url());
    return url.pathname === "/api/findings" && url.searchParams.get("uncertain_only") === "true";
  });
  await page.getByRole("button", { name: /View advisory/ }).click();
  expect(new URL((await request).url()).searchParams.get("site_id")).toBe(siteA);
  const handled = page.getByRole("button", { name: /Handled/ });
  await handled.click();
  await expect.poll(() => calls.at(-1)?.get("decision")).toBe("COMPLETE");
  await expect(handled).toHaveAttribute("aria-pressed", "true");
  await catalog.click();
  await expect.poll(() => calls.at(-1)?.get("include_unassessed")).toBe("true");
  await expect(catalog).toContainText("2,900 imported advisories");
});

test("shows all branch advice once in the imported catalog without devices", async ({ page }) => {
  const fixLines = [
    "FortiOS 7.6: Upgrade to 7.6.4 or above",
    "FortiOS 7.4: Upgrade to 7.4.9 or above",
    "FortiOS 7.2: Upgrade to 7.2.12 or above",
    "FortiOS 7.0: Upgrade to 7.0.18 or above",
    "FortiOS 6.4: Not Applicable",
  ];
  const remedy = { product_ids: ["FortiOS"], details: fixLines.join("\n") };
  await page.route("**/api/findings/overview?*", (route) => route.fulfill({ json: {
    items: [{ vendor: "fortinet", advisory_id: "FG-IR-00-247", revision_sha256: "a".repeat(64),
      title: "Synthetic branch guidance advisory", affected_products: ["FortiOS"], has_assessments: false,
      affected_assets: 0, unresolved_assets: 0, pending_recheck: 0, no_product_status_assets: 0,
      not_affected_assets: 0 }],
    total_groups: 1, affected_advisories: 0, affected_assets: 0, open_affected_findings: 0,
    unresolved_assessments: 0, no_product_status_assessments: 0, not_affected_assessments: 0,
  } }));
  await page.route("**/api/advisories/fortinet/FG-IR-00-247/revisions/*", (route) => route.fulfill({ json: {
    content_sha256: "a".repeat(64), parse_status: "PARSED",
    imported_at: "2026-11-25T12:00:00Z", issues: [],
    fortinet_remediations: { incomplete: false, items: [
      { ...remedy, cve: "CVE-2026-900001", vulnerability_index: 0, pointer: "/vulnerabilities/0/remediations/0" },
      { ...remedy, cve: "CVE-2026-900002", vulnerability_index: 1, pointer: "/vulnerabilities/1/remediations/0" },
    ] },
  } }));
  await page.goto("/");
  await page.getByRole("button", { name: /Advisory catalog/ }).click();
  await page.getByRole("button", { name: /View advisory/ }).click();
  const advice = page.getByRole("region", { name: "Vendor remediation" });
  await expect(advice.getByRole("listitem")).toHaveCount(1);
  await expect(advice.locator(".remediation-text")).toBeHidden();
  await advice.locator("summary").press("Enter");
  await expect(advice.getByText("CVE-2026-900001, CVE-2026-900002")).toBeVisible();
  const displayLines = fixLines.map(line => line.replace(/^FortiOS /, ""));
  await expect(advice.locator(".remediation-text")).toHaveText(displayLines.join("\n"));
  expect(await advice.locator(".remediation-text").evaluate((element) => element.textContent))
    .toBe(displayLines.join("\n"));
  await expect(advice.locator("summary")).toHaveText("FortiOS");
  const section = advice.locator("..");
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    const title = await advice.getByRole("heading").boundingBox();
    const readingEdge = await section.evaluate(element => {
      const style = getComputedStyle(element);
      return element.getBoundingClientRect().left + parseFloat(style.paddingLeft) + parseFloat(style.borderLeftWidth);
    });
    expect(Math.abs(title!.x - readingEdge)).toBeLessThan(0.6);
  }
  await expect(page.getByText("No recorded assessments in this scope.")).toBeVisible();
  await expect(page.getByRole("region", { name: /CMDB devices/ })).toHaveCount(0);
});

test("confirms permanent deletion only for a retired asset", async ({ page }) => {
  const retiredAt = "2026-12-05T19:00:00.123456Z";
  const asset = {
    id: "asset-a", site_id: siteA, hostname: "mistaken.example", vendor: "fortinet",
    product: "fortimanager", version: "7.4.9", last_verified_at: "2026-12-05T18:00:00Z",
  };
  let retired = false;
  let removed = false;
  let removalCalls = 0;
  let releaseRemoval!: () => void;
  const responseGate = new Promise<void>((resolve) => { releaseRemoval = resolve; });
  await page.route("**/api/context", (route) => route.fulfill({ json: {
    ...context, can_assign_team: true, can_remove_inventory: true,
  } }));
  await page.route(/\/api\/assets\?/, (route) => {
    const retiredView = new URL(route.request().url()).searchParams.get("retired") === "true";
    const items = !removed && retiredView === retired ? [{ ...asset, retired_at: retired ? retiredAt : null }] : [];
    return route.fulfill({ json: { items, total: items.length } });
  });
  await page.route("**/api/assets/asset-a", (route) => route.fulfill({
    json: { responsible_team: null, platform: null, edition: null, model: null, observations: [] },
  }));
  await page.route("**/api/assets/asset-a/retirement", (route) => {
    expect(route.request().postDataJSON()).toEqual({ action: "retire" });
    retired = true;
    return route.fulfill({ status: 204 });
  });
  await page.route("**/api/assets/asset-a/permanent-removal", async (route) => {
    expect(route.request().postDataJSON()).toEqual({
      confirmed_name: "mistaken.example", expected_retired_at: retiredAt,
    });
    removalCalls++;
    await responseGate;
    removed = true;
    return route.fulfill({ status: 204 });
  });
  await page.goto("/");
  await goToWorkspaceView(page, "Assets");
  await page.getByRole("button", { name: "Manage mistaken.example" }).click();
  await expect(page.getByRole("button", { name: "Delete permanently" })).toHaveCount(0);
  await page.getByRole("button", { name: "Retire asset", exact: true }).click();
  await expect(page.getByText("Asset retired. Its history is preserved.")).toBeVisible();
  await page.getByRole("button", { name: "Filter by lifecycle", exact: true }).click();
  await page.getByRole("radio", { name: "Retired assets" }).press("Space");
  await page.getByRole("button", { name: "Apply filters", exact: true }).click();
  await page.getByRole("button", { name: "Manage mistaken.example" }).click();
  const opener = page.getByRole("button", { name: "Delete permanently" });
  await opener.click();
  const dialog = page.getByRole("dialog", { name: "Delete mistaken.example permanently?" });
  await expect(dialog).toHaveAccessibleDescription("This cannot be undone. Records with linked data cannot be deleted.");
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).not.toBeVisible();
  await expect(opener).toBeFocused();
  await opener.press("Enter");
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  const confirm = dialog.getByRole("button", { name: "Delete asset", exact: true });
  await expect(confirm).toBeDisabled();
  await dialog.getByRole("textbox").fill("wrong.example");
  await expect(confirm).toBeDisabled();
  await dialog.getByRole("textbox").fill("mistaken.example");
  await confirm.click();
  await expect.poll(() => removalCalls).toBe(1);
  await expect(dialog.getByRole("button", { name: "Deleting…", exact: true })).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeVisible();
  await dialog.locator("form").evaluate((form: HTMLFormElement) => form.requestSubmit());
  releaseRemoval();
  await expect(page.getByText("Asset deleted.", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Manage mistaken.example" })).toHaveCount(0);
  expect(removalCalls).toBe(1);
});

test("shows Audit times to the second and distinguishes the repeated Stockholm hour", async ({ page }) => {
  const timestamps = ["2026-10-25T00:50:04Z", "2026-10-25T01:50:58Z", "2026-12-05T19:50:04Z"];
  await page.route("**/api/audit?*", (route) => route.fulfill({ json: {
    items: timestamps.map((stamp, index) => ({
      id: String(index), actor_id: "synthetic-actor", action: "ASSET_CREATED",
      object_id: "asset-a", created_at: stamp,
    })),
  } }));
  await page.goto("/");
  await goToWorkspaceView(page, "Audit history");
  const times = page.locator(".audit-table time");
  await expect(times).toHaveText([
    "2026-10-25 02:50:04 (UTC+02:00)",
    "2026-10-25 02:50:58 (UTC+01:00)",
    "2026-12-05 20:50:04",
  ]);
  for (const [index, stamp] of timestamps.entries()) {
    await expect(times.nth(index)).toHaveAttribute("datetime", stamp);
  }
});

test("keeps the full advisory title beside its ID without repeating generic advice", async ({ page }, testInfo) => {
  const title = "Synthetic Cisco Secure Firewall Advisory with a deliberately long product and feature name";
  await page.route(/\/api\/findings\?/, (route) => route.fulfill({ json: {
    items: [{ ...findings[0], vendor: "cisco", vendor_advisory_id: "cisco-sa-synthetic-title",
      product: "asa", version: "9.20.3.4", advisory_title: title }],
  } }));
  await page.goto("/?view=details");
  const card = page.getByRole("article").first();
  const identity = card.locator(".finding-advisory");
  const heading = identity.getByText(title, { exact: true });
  await expect(identity.getByText("cisco-sa-synthetic-title")).toBeVisible();
  await expect(heading).toHaveCSS("font-weight", "400");
  await expect(card.getByText(title, { exact: true })).toHaveCount(1);
  await expect(card.getByText("Review vendor guidance and plan an update.")).toHaveCount(0);
  await expect(card.getByText("Vulnerability details and vendor guidance")).toBeVisible();

  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    if (width === 390) await page.getByRole("button", { name: "Switch to dark mode" }).click();
    const [titleBox, assessmentBox] = await Promise.all([
      heading.boundingBox(), card.locator(".finding-assessment").boundingBox(),
    ]);
    expect(titleBox!.y + titleBox!.height).toBeLessThan(assessmentBox!.y);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    await card.screenshot({path: testInfo.outputPath(`finding-title-${width}.png`)});
  }
});

test("uses fixed Carbon type roles for shared page headings and finding details", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  const nav = page.getByRole("navigation", { name: "Workspace" });
  async function checkType(element: ReturnType<typeof page.getByRole>, size: string, line: string, weight: string) {
    await expect(element).toHaveCSS("font-size", size);
    await expect(element).toHaveCSS("line-height", line);
    await expect(element).toHaveCSS("font-weight", weight);
  }
  for (const theme of ["light", "dark"]) {
    if (theme === "dark") await page.getByRole("button", { name: "Switch to dark mode", exact: true }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await goToWorkspaceView(page, "Findings");
    await checkType(page.getByRole("heading", { name: "Findings", exact: true }), "28px", "36px", "400");
    await checkType(page.locator(".findings-summary-card > strong").first(), "14px", "20px", "600");
    await checkType(page.locator(".findings-summary-note").first(), "12px", "16px", "400");
    for (const [view, heading] of [["Assets", "Assets"], ["Audit", "Audit history"], ["System status", "System status"]]) {
      await nav.getByRole("link", { name: view === "Audit" ? "Audit history" : view, exact: true }).click();
      await checkType(page.getByRole("heading", { name: heading, exact: true }), "28px", "36px", "400");
    }
    await checkType(page.locator(".system-status-page h2").first(), "20px", "28px", "400");
  }
  await page.goto("/?view=details");
  const card = page.getByRole("article").first();
  await checkType(card.locator(".finding-main h3"), "14px", "20px", "600");
  await checkType(card.locator(".finding-assessment"), "14px", "20px", "400");
  await checkType(card.getByText("Source diagnostics", { exact: true }), "14px", "20px", "600");
  await expect(card.locator(".diagnostic-disclosure.parser-detail")).toHaveCount(1);
  await expect(card.locator(".diagnostic-disclosure.parser-detail")).not.toHaveAttribute("open", "");
  await expect(card.getByText("Revision SHA-256", { exact: true })).toBeHidden();
});

test("uses a chosen team as the Findings start view and scopes inventory, detail and export", async ({ page }) => {
  const east = "Network & Security East";
  const west = "Network & Security West";
  const workspace = "323e4567-e89b-12d3-a456-426614174000";
  await page.route("**/auth/session", route => route.fulfill({
    json: { authenticated: true, auth_mode: "local", username: "synthetic-analyst" },
  }));
  await page.route("**/api/context", route => route.fulfill({
    json: { ...context, tenant_id: workspace, can_assign_team: true },
  }));
  await page.route("**/api/teams", route => route.fulfill({ json: { items: [east, west], truncated: false } }));
  await page.route(/\/api\/assets\?/, route => {
    const team = new URL(route.request().url()).searchParams.get("team_scope");
    return route.fulfill({ json: { total: 1, items: [{
      id: "asset-a", site_id: siteA, hostname: team === east ? "east.example" : "other.example",
      customer_name: team === east ? "Synthetic North" : "Synthetic South",
      vendor: "fortinet", product: "fortimanager", version: "7.4.9", last_verified_at: "2026-11-25T12:00:00Z",
    }] } });
  });
  await page.route(/\/api\/findings\?/, route => route.fulfill({ json: { items: [{
    ...findings[0], customer_name: "Synthetic North", hostname: "east.example",
  }] } }));
  await page.goto("/");
  const teamSelect = page.getByRole("combobox", { name: "Team workspace view" });
  await chooseDropdown(teamSelect, `team:${east}`);
  await expect(page.getByText("Work queue:", { exact: false })).toContainText(east);
  const preferred = page.waitForRequest(request => {
    const url = new URL(request.url());
    return url.pathname === "/api/findings/overview" && url.searchParams.get("team_scope") === east &&
      url.searchParams.get("decision") === "OPEN" && url.searchParams.get("sort") === "priority";
  });
  await page.goto("/");
  await preferred;
  await expect(teamSelect).toContainText(east);
  await goToWorkspaceView(page, "Assets");
  await expect(page.getByRole("rowheader", { name: /east\.example/ })).toContainText("Customer: Synthetic North");
  await expect(page.getByRole("rowheader", { name: /other\.example/ })).toHaveCount(0);
  await expect(page.getByRole("row", { name: /east\.example/ })).toContainText("Synthetic Site");
  const drilldown = page.waitForRequest(request => {
    const url = new URL(request.url());
    return url.pathname === "/api/findings" && url.searchParams.get("asset_id") === "asset-a" &&
      url.searchParams.get("team_scope") === east;
  });
  await page.getByRole("button", { name: "View findings" }).click();
  await drilldown;
  const href = await page.getByRole("link", { name: "Export CSV" }).getAttribute("href");
  expect(new URL(href!, "http://localhost").searchParams.get("team_scope")).toBe(east);
  await expect(teamSelect).toHaveCount(0);
  await page.getByRole("button", { name: "Back to assets", exact: true }).click();
  await expect(teamSelect).toContainText(east);
  await chooseDropdown(teamSelect, "unassigned");
  await expect(teamSelect).toContainText("Unassigned");
});

test("uses a Stockholm calendar week and lets the operator view all Audit dates", async ({ page }, testInfo) => {
  await page.clock.setFixedTime(new Date("2026-03-29T22:30:00Z"));
  const requests: URL[] = [];
  await page.route("**/api/audit?*", route => {
    requests.push(new URL(route.request().url()));
    return route.fulfill({ json: { items: [], has_more: false } });
  });
  await page.goto("/?page=audit");
  await expect.poll(() => requests.some(url => url.searchParams.get("date_from") === "2026-03-24" &&
    url.searchParams.get("date_to") === "2026-03-30")).toBe(true);
  await page.getByRole("button", { name: "Filter by audit event" }).click();
  await page.getByRole("checkbox", { name: "Signed in", exact: true }).press("Space");
  await page.getByRole("button", { name: "Apply filters", exact: true }).click();
  if (await page.locator("html").getAttribute("data-theme") !== "dark") {
    await page.getByRole("button", { name: "Switch to dark mode", exact: true }).click();
  }
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    const opener = page.getByRole("button", { name: width === 1440 ? "Filter by date range" : "Filters", exact: true });
    await opener.click();
    const dates = page.getByRole("dialog");
    await expect(dates.getByLabel("From date (Stockholm)")).toHaveValue("2026-03-24");
    await expect(dates.getByLabel("To date (Stockholm)")).toHaveValue("2026-03-30");
    await expect.poll(async () => {
      const box = await dates.boundingBox();
      return !!box && box.x >= 0 && box.x + box.width <= width + 0.5;
    }).toBe(true);
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
      await page.screenshot({ path: testInfo.outputPath(`audit-dates-${width}-dark.png`), animations: "disabled" });
    }
    await page.keyboard.press("Escape");
    await expect(opener).toBeFocused();
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByRole("button", { name: "Filter by date range" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Reset filters", exact: true }).click();
  await expect.poll(() => requests.some(url => !url.searchParams.has("date_from") &&
    !url.searchParams.has("date_to") && url.searchParams.get("actions") === "LOGIN_SUCCEEDED")).toBe(true);
});

test("keeps Site local and separates bounded desktop search from right controls", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  for (const [view, scope, field, right] of [
    ["Findings", "Findings controls", "Search advisories", "Sort by"],
  ]) {
    if (view !== "Findings") await goToWorkspaceView(page, "System status");
    const toolbar = page.getByRole("group", { name: scope });
    await expect(toolbar).toBeVisible();
    const search = toolbar.getByRole("searchbox", { name: field, exact: true });
    const control = toolbar.getByRole("combobox", { name: right, exact: true });
    const [bar, left, end] = await Promise.all([toolbar.boundingBox(), search.boundingBox(), control.boundingBox()]);
    expect(left!.width).toBeLessThan(385);
    expect(bar!.x + bar!.width - end!.x - end!.width).toBeLessThanOrEqual(1);
    expect(end!.x).toBeGreaterThan(left!.x + left!.width);
  }
  await expect(page.locator(".topbar").getByRole("combobox")).toHaveCount(0);
});

test("technician workspace starts with priority and expands the exact decision before source detail", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: {
    ...context, technician_workqueue: true, can_assign_team: true,
  } }));
  await page.route(/\/api\/findings\/overview\?/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    expect(params.get("group_by")).toBe("remediation");
    expect(params.get("decision")).toBe("OPEN");
    expect(params.get("sort")).toBe("priority");
    return route.fulfill({ json: {
      items: [], total_groups: 1, affected_advisories: 1, affected_assets: 1, open_affected_findings: 1,
      not_affected_assessments: 0, unresolved_assessments: 0, no_product_status_assessments: 0,
      actions: [{ asset_id: "asset-a", hostname: "manager.example", product: "fortimanager",
        vendor: "fortinet", site_name: "Synthetic Site", version: "7.4.9", minimum: "7.4.12",
        severity: "HIGH", kev: true, advisory_count: 1, planned_count: 0,
        advisories: [{ vendor: "fortinet", id: "FG-IR-26-247", title: "Synthetic certificate advisory" }],
      }],
    } });
  });
  await page.route(/\/api\/findings\?.*advisory_id=FG-IR-26-247/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    expect(params.get("asset_id")).toBe("asset-a");
    expect(params.get("decision")).toBe("OPEN");
    return route.fulfill({ json: { items: [findings[0]] } });
  });
  await page.goto("/");
  const table = page.getByRole("table", { name: "Open findings by action" });
  await expect(table.getByText("KEV", { exact: true })).toBeVisible();
  await expect(table.getByText("1 remaining")).toBeVisible();
  await table.getByRole("button", { name: /Synthetic certificate advisory/ }).click();
  const detail = page.getByRole("region", { name: "Action for manager.example" });
  await expect(detail.getByText("Software applicability")).toBeVisible();
  await expect(detail.getByText("Configuration exposure", { exact: true })).toBeVisible();
  await expect(detail.getByRole("button", { name: "Record decision" })).toBeVisible();
  await expect(detail.locator("details")).not.toHaveAttribute("open");
});

test("action view keeps verified upgrades and ungrouped guidance visible", async ({ page }) => {
  const calls: URLSearchParams[] = [];
  await page.route(/\/api\/findings\/overview\?/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    calls.push(params);
    const isAction = params.get("group_by") === "remediation";
    const device = { asset_id: "synthetic-asset", hostname: "manager.example", site_name: "Synthetic DC",
      vendor: "fortinet", product: "fortimanager", version: "7.4.9", severity: "HIGH", kev: false };
    const member = (id: string) => ({ vendor: "fortinet", id, title: null });
    return route.fulfill({ json: {
      items: [], total_groups: isAction ? 2 : 0,
      affected_advisories: 3, affected_assets: 1, open_affected_findings: 3, open_advisories: 3,
      not_affected_assessments: 0, unresolved_assessments: 0, no_product_status_assessments: 0,
      actions: isAction ? [
        { ...device, minimum: "7.4.12", advisory_count: 2,
          advisories: [member("FG-IR-26-9941"), member("FG-IR-26-9942")] },
        { ...device, minimum: null, advisory_count: 1, advisories: [member("FG-IR-26-9943")] },
      ] : [],
    } });
  });
  await page.goto("/");
  await page.getByRole("button", { name: "By action", exact: true }).click();
  const table = page.getByRole("table", { name: "Open findings by action" });
  await expect(table.getByText("Upgrade to 7.4.12 or above")).toBeVisible();
  await expect(table.getByText("Review vendor guidance")).toBeVisible();
  expect(calls.at(-1)?.get("decision")).toBe("OPEN");
  await table.getByText("2 advisories", { exact: true }).click();
  await expect(table.getByText("FG-IR-26-9941", { exact: true })).toBeVisible();
  await expect(table.getByText("FG-IR-26-9942", { exact: true })).toBeVisible();
  await table.getByRole("button", { name: /manager.example/ }).first().click();
  await expect.poll(() => calls.at(-1)?.get("asset_id")).toBe("synthetic-asset");
  await page.getByRole("button", { name: "Back to actions", exact: true }).click();
  await expect(table.getByText("Review vendor guidance")).toBeVisible();
  await page.getByRole("button", { name: /Needs verification/ }).click();
  await expect.poll(() => calls.at(-1)?.get("uncertain_only")).toBe("true");
  await expect(table).toHaveCount(0);
});

test("Assets show and edit an external ID without changing the route identity", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, can_assign_team: true } }));
  let externalId = "S00042";
  const submissions: unknown[] = [];
  await page.route(/\/api\/assets(?:\?|$)/, (route) => route.fulfill({ json: { total: 1, items: [{
    id: "asset-a", hostname: "manager.example", site_id: siteA, external_id: externalId,
    vendor: "fortinet", product: "fortimanager", version: "7.4.9",
  }] } }));
  await page.route("**/api/assets/asset-a/identity", (route) => {
    const body = route.request().postDataJSON();
    submissions.push(body.external_id);
    externalId = body.external_id.name;
    return route.fulfill({ status: 204 });
  });
  await page.goto("/");
  await page.getByRole("link", { name: "Assets", exact: true }).click();
  await expect(page.getByRole("columnheader", { name: "ID", exact: true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "S00042", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Manage manager.example", exact: true }).click();
  const panel = page.getByRole("region", { name: "Manage manager.example" });
  await expect(panel.getByLabel("ID", { exact: true })).toHaveValue("S00042");
  await panel.getByLabel("ID", { exact: true }).fill("cmdb/edge-a");
  await panel.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect.poll(() => submissions).toEqual([{ expected: "S00042", name: "cmdb/edge-a" }]);
  await expect(page.getByRole("cell", { name: "cmdb/edge-a", exact: true })).toBeVisible();
  const requested = page.waitForRequest((req) => new URL(req.url()).searchParams.get("search") === "cmdb/edge-a");
  await page.getByRole("searchbox", { name: "Search devices" }).fill("cmdb/edge-a");
  await requested;
});

test("technician review exposes missing inputs and separates verified fixes from decisions", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, technician_workqueue: true } }));
  await page.route(/\/api\/findings\/technician-items\?/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const verify = params.get("queue") === "verification";
    const row = { asset_id: "asset-a", hostname: "manager.example", site_name: "Synthetic Site",
      advisory_id: "FG-IR-26-247", vendor: "fortinet", product: "fortimanager",
      version: "7.4.9", team: null, customer: "Demo customer", date: "2026-12-01T10:00:00Z" };
    const items = verify ? [{ ...row, outcome: "OPEN", evidence: "Installed version needs review",
      next_step: "Confirm the installed version or build" }] : [
      { ...row, outcome: "VERIFIED_FIXED", evidence: "Updated inventory is vendor not affected" },
      { ...row, asset_id: "asset-b", hostname: "other.example", outcome: "RESOLVED", evidence: "Recorded manually" },
    ];
    return route.fulfill({ json: { items, total: items.length, source_gap_advisories: verify ? 2 : 0,
      customers: ["Demo customer"], customers_truncated: false } });
  });
  await page.goto("/");
  await page.getByRole("button", { name: /Needs verification/ }).click();
  const verification = page.getByRole("table", { name: "Needs verification" });
  await expect(verification.getByText("Confirm the installed version or build")).toBeVisible();
  for (const element of await verification.locator("thead th, tbody tr:first-child td").all()) {
    await expect(element).toHaveCSS("text-align", "start");
  }
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    const assetCell = verification.locator('td[data-label="Device"]').first();
    const [main, metadata] = await Promise.all([
      assetCell.locator(".workqueue-stack").boundingBox(), assetCell.locator(".severity-source").boundingBox(),
    ]);
    expect(Math.abs(main!.x - metadata!.x)).toBeLessThan(0.6);
  }
  await page.setViewportSize({ width: 1440, height: 900 });

  await expect(page.getByText(/2 advisories have shared vendor evidence gaps/)).toBeVisible();
  const request = page.waitForRequest((req) => new URL(req.url()).searchParams.get("customer") === "Demo customer");
  await applyColumn(page, "Filter by site and customer", "Demo customer");
  await request;
  await page.getByRole("button", { name: /Handled/ }).click();
  const handled = page.getByRole("table", { name: "Handled findings" });
  await expect(handled.getByText("Verified fixed", { exact: true })).toBeVisible();
  await expect(handled.getByText("Resolution recorded", { exact: true })).toBeVisible();
  await expect(handled.locator('td[data-label="Evidence or reason"]').first()).toHaveCSS("text-align", "start");

});

test("recent action notices are grouped, scoped and loaded only when opened", async ({ page }) => {
  await page.route("**/api/context", (route) => route.fulfill({ json: {
    ...context, technician_workqueue: true, can_assign_team: true,
  } }));
  let seen = false;
  await page.route(/\/api\/findings\/action-notices/, (route) => {
    seen = true;
    return route.fulfill({ json: { truncated: false, items: [{
      created_at: "2026-12-01T10:00:00Z", vendor: "fortinet", advisory_id: "FG-IR-26-247",
      type: "NEW_AFFECTED", team: "Network", customer: "Demo customer", asset_count: 2,
      site_count: 1, kev: true, assets: [{ hostname: "manager.example", site: "Synthetic Site" },
        { hostname: "another.example", site: "Synthetic Site" }],
    }] } });
  });
  await page.goto("/");
  const disclosure = page.getByText("Recent action notices", { exact: true });
  await expect(disclosure).toBeVisible();
  expect(seen).toBe(false);
  await disclosure.click();
  const table = page.getByRole("table", { name: "Recent action notices" });
  await expect(table.getByRole("rowheader", { name: /^New priority impact/ })).toBeVisible();
  await expect(table.getByText("2 devices · 1 Site")).toBeVisible();
  const toggle = table.locator("summary.row-identity");
  await expect(toggle.locator(".row-chevron:visible")).toHaveCount(1);
  await table.locator('[data-label="Scope"]').click();
  await expect(table.getByText("another.example · Synthetic Site")).toBeVisible();
  await toggle.press("Enter");
  await expect(table.getByText("another.example · Synthetic Site")).toBeHidden();
});

async function mockApprovedDeviceSurface(page: Page) {
  await page.route("**/api/teams", route => route.fulfill({ json: { items: [], truncated: false } }));
  await page.route("**/api/context", (route) => route.fulfill({ json: {
    ...context, approved_workqueue: true, technician_workqueue: true, can_assign_team: true,
  } }));
  await page.route("**/api/findings/asset-a/fortinet/FG-IR-26-247/workflow", (route) =>
    route.fulfill({ json: { items: [] } }));
  await page.route("**/api/advisories/fortinet/FG-IR-26-247/revisions/*", (route) =>
    route.fulfill({ json: {
      content_sha256: "a".repeat(64), parse_status: "PARSED", imported_at: "2026-11-25T12:00:00Z", issues: [],
      fortinet_remediations: { items: [
        { vulnerability_index: 2, cve: "CVE-2026-126232", pointer: "/vulnerabilities/2/remediations/0",
          product_ids: ["FortiManager"], details: "FortiManager 7.4: Upgrade to 7.4.12 or above" },
        { vulnerability_index: 9, pointer: "/vulnerabilities/9/remediations/0",
          product_ids: ["Different product"], details: "Unrelated vendor instruction" },
      ], incomplete: false },
    } }));
  const id = "a".repeat(64);
  await page.route(/\/api\/findings\/overview\?/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    if (params.get("include_unassessed")) return route.fulfill({ json: {
      items: [], total_groups: 0, not_affected_assessments: 0, unresolved_assessments: 0,
      no_product_status_assessments: 0,
    } });
    expect(params.get("grouped_actions")).toBe("true");
    const detail = params.get("work_id") === id;
    return route.fulfill({ json: { customers: ["Demo"], total_groups: 1, work_actions: [{
      id, headline: "Synthetic firewall upgrade", product: "fortios", identity: null, minimum: "7.4.12",
      severity: "HIGH", kev: true, vendor: "fortinet", team: "East", customer: "Demo",
      device_count: 12, site_count: 3, advisory_count: 2, finding_count: 1, remaining: 7,
      verified_fixed: 5, planned: 0, awaiting: 0, next_step: "Plan upgrade to 7.4.12 or above",
      open_devices: detail ? [{ asset_id: "asset-a", hostname: "manager.example", site_id: siteA,
        site_name: "Synthetic Site", version: "7.4.9", state: "PLANNED" }] : [],
      device_members: params.get("work_device") ? [{ asset_id: "asset-a", hostname: "manager.example",
        site_id: siteA, site_name: "Synthetic Site", version: "7.4.9", vendor: "fortinet",
        advisory_id: "FG-IR-26-247", title: "Synthetic advisory", state: "PLANNED" }] : [],
      device_member_count: params.get("work_device") ? 1 : 0, fixed_devices: [],
    }] } });
  });
}

async function expectNeutralDeviceSurface(row: Locator, panel?: Locator) {
  const snapshot = (element: Element) => {
    const themeSurface = document.createElement("span");
    themeSurface.style.backgroundColor = "var(--surface)";
    document.body.append(themeSurface);
    const background = getComputedStyle(themeSurface).backgroundColor;
    themeSurface.remove();
    const rowStyle = getComputedStyle(element);
    return {
      expected: background, actual: rowStyle.backgroundColor, leftBorder: parseFloat(rowStyle.borderLeftWidth),
      cells: [...element.children].map((cell) => {
        const style = getComputedStyle(cell);
        return { background: style.backgroundColor, shadow: style.boxShadow };
      }),
    };
  };
  const top = await row.evaluate(snapshot);
  expect(top.actual).toBe(top.expected);
  expect(top.leftBorder).toBeLessThanOrEqual(1);
  top.cells.forEach(cell => expect(cell).toEqual({ background: "rgba(0, 0, 0, 0)", shadow: "none" }));
  if (panel) {
    const bottom = await panel.evaluate(snapshot);
    expect(bottom.actual).toBe(top.expected);
    expect(bottom.leftBorder).toBe(top.leftBorder);
    bottom.cells.forEach(cell => expect(cell).toEqual({ background: "rgba(0, 0, 0, 0)", shadow: "none" }));
  }
}

test.describe("affected devices on touch screens", () => {
  test.use({ hasTouch: true, isMobile: true, colorScheme: "dark" });

  for (const width of [390, 320]) {
    test(`keeps closed and open device surfaces neutral after tapping at ${width} px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await mockApprovedDeviceSurface(page);
      await page.goto("/");
      expect(await page.evaluate(() => matchMedia("(hover: none) and (pointer: coarse)").matches)).toBe(true);
      await page.getByRole("table", { name: "Findings work queue" }).getByRole("button", { name: /FortiOS upgrade/ }).tap();
      const table = page.getByRole("table", { name: "Affected devices" });
      const device = table.getByRole("button", { name: "manager.example", exact: true });
      const row = table.locator(".device-detail-row");
      const panel = table.locator(".device-detail-panel");
      await expect(device).toHaveAttribute("aria-expanded", "false");
      const closed = (await row.boundingBox())!;
      await expectNeutralDeviceSurface(row);
      if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
        await row.screenshot({ path: `/tmp/fortiwatch-device-surface-touch-closed-${width}.png` });
      }
      await device.tap();
      await expect(device).toHaveAttribute("aria-expanded", "true");
      await expect(panel.getByText("Configuration exposure", { exact: true })).toBeVisible();
      await expectNeutralDeviceSurface(row, panel);
      const top = (await row.boundingBox())!;
      const bottom = (await panel.boundingBox())!;
      expect(bottom.x).toBe(top.x);
      expect(bottom.width).toBe(top.width);
      expect(Math.abs(bottom.y - (top.y + top.height))).toBeLessThanOrEqual(1);
      expect(top.x).toBe(closed.x);
      await expect(device.getByText("manager.example", { exact: true })).toHaveCSS("text-decoration-line", "none");
      await panel.getByText("Vendor guidance and match evidence", { exact: true }).tap();
      await expect(panel.getByText("7.4: Upgrade to 7.4.12 or above", { exact: true })).toBeVisible();
      await expectNeutralDeviceSurface(row, panel);
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
      if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
        await page.evaluate(() => scrollTo(0, 0));
        await page.screenshot({ path: `/tmp/fortiwatch-device-surface-touch-open-${width}.png`, fullPage: true });
      }
      await device.tap();
      await expect(device).toHaveAttribute("aria-expanded", "false");
      await expect(panel).toHaveCount(0);
      await expectNeutralDeviceSurface(row);
    });
  }
});

test("approved work queue matches the PDF structure and opens an exact action", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 960 });
  await page.emulateMedia({ colorScheme: "dark" });
  await mockApprovedDeviceSurface(page);
  await page.goto("/");
  const table = page.getByRole("table", { name: "Findings work queue" });
  await expect(table.getByRole("columnheader")).toHaveText(["Priority", "Finding", "Affected", "Next step", "Progress"]);
  await expect(page.getByRole("group", { name: "Group findings by" })).toHaveCount(0);
  await expect(table.getByText("12 devices", { exact: true })).toBeVisible();
  await expect(table.getByText("3 Sites", { exact: true })).toBeVisible();
  await expect(table.getByText("5 verified fixed", { exact: true })).toBeVisible();
  if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
    await page.screenshot({ path: "/tmp/fortiwatch-approved-queue-fixture.png" });
  }
  const actionButton = table.getByRole("button", { name: /FortiOS upgrade/ });
  await expect(actionButton.locator(".row-navigation")).toBeVisible();
  await table.locator('[data-label="Next step"]').click();
  await expect(page.getByRole("heading", { name: "Finding details", exact: true })).toBeVisible();
  const devices = page.getByRole("table", { name: "Affected devices" });
  await expect(devices).toBeVisible();
  await expect(table).toHaveCount(0);
  const device = devices.getByRole("button", { name: "manager.example", exact: true });
  const back = page.getByRole("button", { name: "Back to Findings", exact: true });
  const title = page.getByRole("heading", { name: "Finding details", exact: true });
  const site = devices.getByRole("cell", { name: "Synthetic Site" });
  await expect(title).toBeFocused();
  await expect(devices.getByRole("columnheader")).toHaveText(["Device", "Site", "Installed version", "Progress", "Next step"]);
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    const top = (await title.boundingBox())!.y;
    const backBox = (await back.boundingBox())!;
    expect(top - backBox.y - backBox.height).toBeGreaterThanOrEqual(8);
    expect(backBox.height).toBeGreaterThanOrEqual(44);
    const deviceBox = (await device.boundingBox())!;
    const siteBox = (await site.boundingBox())!;
    if (width <= 390) expect(deviceBox.y).toBeLessThan(siteBox.y);
    else expect(deviceBox.x).toBeLessThan(siteBox.x);
    for (const panelName of ["What is affected", "Next step"]) {
      const panel = page.getByRole("region", { name: panelName, exact: true });
      const heading = panel.getByRole("heading");
      const inset = (await heading.boundingBox())!.x + parseFloat(await heading.evaluate((el) => getComputedStyle(el).paddingLeft));
      const body = await panel.locator("p").all();
      for (const paragraph of body) {
        expect(Math.abs((await paragraph.boundingBox())!.x - inset)).toBeLessThan(1);
      }
    }
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
      await page.screenshot({ path: `/tmp/fortiwatch-details-fixture-${width}.png`, fullPage: true });
    }
  }
  await page.setViewportSize({ width: 1440, height: 960 });
  const card = devices.locator(".device-detail-row");
  const panel = devices.locator(".device-detail-panel");
  await page.mouse.move(8, 8);
  await expectNeutralDeviceSurface(card);
  const closedBackground = await card.evaluate(element => getComputedStyle(element).backgroundColor);
  await card.hover();
  await expect.poll(() => card.evaluate(element => getComputedStyle(element).backgroundColor)).not.toBe(closedBackground);
  const arrow = device.locator(".row-chevron path");
  await expect(arrow).toBeVisible();
  const collapsed = await arrow.getAttribute("d");
  await expect(device).toHaveAttribute("aria-expanded", "false");
  await devices.getByRole("cell", { name: "Synthetic Site" }).click();
  await expect(device).toHaveAttribute("aria-expanded", "true");
  await expect(arrow).not.toHaveAttribute("d", collapsed!);
  await expectNeutralDeviceSurface(card, panel);
  await expect(devices.getByText("Configuration exposure", { exact: true })).toBeVisible();
  await device.press("Space");
  await expect(device).toBeFocused();
  expect(await device.evaluate(element => element.matches(":focus-visible"))).toBe(true);
  await expect(device).toHaveCSS("outline-style", "solid");
  await expect(device).toHaveAttribute("aria-expanded", "false");
  await expect(arrow).toHaveAttribute("d", collapsed!);
  await expect(devices.getByText("Configuration exposure", { exact: true })).toBeHidden();
  await device.locator(".row-chevron").click();
  await expect(device).toHaveAttribute("aria-expanded", "true");
  const expandedDetail = devices.getByRole("region", { name: "Device finding details" });
  const assessment = expandedDetail.getByRole("definition").first();
  const decision = expandedDetail.getByRole("button", { name: "Record decision", exact: true });
  const guidance = expandedDetail.getByText("Vendor guidance and match evidence", { exact: true });
  const sourceDescription = expandedDetail.getByRole("region", { name: "Matched vulnerability description" });
  await expect(sourceDescription).toHaveCount(0);
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    const edge = (await expandedDetail.boundingBox())!.x;
    expect(Math.abs((await decision.boundingBox())!.x - edge)).toBeLessThan(1);
    expect((await decision.boundingBox())!.height).toBeGreaterThanOrEqual(40);
    expect((await decision.boundingBox())!.y - ((await assessment.boundingBox())!.y +
      (await assessment.boundingBox())!.height)).toBeGreaterThanOrEqual(16);
    const workflowTag = devices.locator('[data-label="Progress"] .workflow-state');
    const inkWidth = await workflowTag.evaluate((element) => {
      const range = document.createRange();
      range.selectNodeContents(element);
      return range.getBoundingClientRect().width;
    });
    expect((await workflowTag.boundingBox())!.width - inkWidth).toBeLessThanOrEqual(16);
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
      await expandedDetail.screenshot({ path: `/tmp/fortiwatch-device-expanded-${width}.png` });
    }
  }
  await guidance.press("Enter");
  await expect(sourceDescription).toBeVisible();
  await expect(expandedDetail.getByText("Software applicability", { exact: true })).toHaveCount(1);
  await expect(expandedDetail.getByText("Configuration exposure", { exact: true })).toHaveCount(1);
  await expect(expandedDetail.getByText("7.4: Upgrade to 7.4.12 or above", { exact: true })).toBeVisible();
  await expect(expandedDetail.getByText("Unrelated vendor instruction")).toHaveCount(0);
  const diagnostics = expandedDetail.getByText("Source diagnostics", { exact: true });
  await diagnostics.press("Enter");
  await expect(expandedDetail.getByText("Rule pointers", { exact: true })).toBeVisible();
  await expect(expandedDetail.getByText("Revision SHA-256", { exact: true })).toBeVisible();
  await decision.click();
  const form = expandedDetail.locator(".operational-form");
  await expect(form.getByRole("button", { name: "Save decision" })).toBeVisible();
  await expect(device).toHaveAttribute("aria-expanded", "true");
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    const edge = (await expandedDetail.boundingBox())!.x;
    for (const component of [guidance, sourceDescription, diagnostics, form]) {
      expect(Math.abs((await component.boundingBox())!.x - edge)).toBeLessThan(1);
    }
    const reason = form.getByRole("textbox", { name: "Comment / reason (required)" });
    expect((await reason.boundingBox())!.width).toBeGreaterThan(200);
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
      await expandedDetail.screenshot({ path: `/tmp/fortiwatch-device-evidence-and-decision-${width}.png` });
    }
  }
  await page.setViewportSize({ width: 1440, height: 960 });
  await page.getByRole("button", { name: "Back to Findings", exact: true }).click();
  await expect(table).toBeVisible();
  await actionButton.press("Enter");
  await expect(devices).toBeVisible();
  await page.getByRole("button", { name: "Back to Findings", exact: true }).click();
  await page.getByRole("link", { name: "Advisory catalog", exact: true }).click();
  await expect(page).toHaveURL(/view=catalog/);
  await expect(page.getByRole("heading", { name: "Advisory catalog", exact: true })).toBeVisible();
  await page.goBack();
  await expect(table).toBeVisible();
});

test("advisory catalog keeps severity, scope counts and long product names readable", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.route("**/api/findings/overview?*", (route) => route.fulfill({ json: {
    items: [{
      vendor: "cisco", advisory_id: "cisco-sa-catalog-geometry",
      title: "Synthetic advisory with a long title for a platform and several software releases",
      has_assessments: false, advisory_severity: "CRITICAL",
      affected_version_groups: [{
        product: "Firepower Threat Defense with a deliberately long product name",
        platform: "Secure Firewall Platform with a long source label",
        versions: ["7.4.12", "7.4.13", "7.6.1", "7.6.2"],
      }],
      published_date: "2026-11-10", updated_date: "2026-11-16",
      affected_assets: 0, unresolved_assets: 0, pending_recheck: 0,
      no_product_status_assets: 0, not_affected_assets: 0,
    }],
    total_groups: 1, affected_advisories: 0, affected_assets: 0, open_affected_findings: 0,
    unresolved_assessments: 2, no_product_status_assessments: 1, not_affected_assessments: 1,
  } }));
  await page.goto("/?view=catalog");
  await expect(page.getByRole("heading", { name: "Advisory catalog" })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  const catalog = page.locator(".is-advisory-catalog");
  const table = catalog.locator(".advisory-date-table > table");
  const breakdown = catalog.locator(".overview-breakdown");
  const severity = table.locator('td[data-label="Severity"]');
  await expect(severity.getByLabel("Vendor CVSS severity CRITICAL")).toHaveText("Critical");
  await expect(breakdown).not.toHaveAttribute("open");
  expect((await breakdown.boundingBox())!.y).toBeLessThan((await table.boundingBox())!.y);
  await breakdown.locator("summary").first().click();
  await expect(breakdown.getByRole("term").first()).toHaveText("Unknown or pending recheck");
  await expect(breakdown.getByRole("definition").first()).toHaveText("2");
  await breakdown.locator("summary").first().click();
  for (const width of [1440, 1312, 1056, 1024, 992, 880, 792, 761, 760, 672, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    expect(await severity.evaluate((cell) => {
      const badge = cell.querySelector(".severity-pill")!;
      const end = badge.getBoundingClientRect().right;
      const labelEnd = badge.querySelector("span")!.getBoundingClientRect().right;
      return badge.scrollWidth <= badge.clientWidth + 1
        && labelEnd <= end + 1 && end <= cell.getBoundingClientRect().right + 1;
    }), `Severity fits at ${width}px`).toBe(true);
    await expect(table.getByText("+1 more versions")).toBeVisible();
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1" && [1440, 390, 320].includes(width)) {
      await page.screenshot({ path: `/tmp/fortiwatch-catalog-fixture-${width}.png`, fullPage: true });
    }
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await table.getByRole("button", { name: /Synthetic advisory with a long title/ }).press("Enter");
  await table.getByText("Affected products and versions", { exact: true }).click();
  const versionTable = table.getByRole("table", { name: "Source-listed affected products and versions" });
  await expect(versionTable.getByText("Secure Firewall Platform with a long source label")).toBeVisible();
  await expect(versionTable.getByText("7.4.12, 7.4.13, 7.6.1, 7.6.2")).toBeVisible();
});

test("asset assignment searches workspace choices and requires explicit entry of new names", async ({ page }, testInfo) => {
  const customers = Array.from({ length: 540 }, (_, i) => `Synthetic Customer ${String(i + 1).padStart(3, "0")}`);
  const searched: string[] = [];
  let customer: string | null = customers.at(500)!;
  let team: string | null = "East Operations";
  const assignments: unknown[] = [];
  await page.route("**/api/context", (route) => route.fulfill({ json: { ...context, can_assign_team: true } }));
  await page.route(/\/api\/assets(?:\?|$)/, (route) => route.fulfill({ json: { total: 1, items: [{
    id: "asset-a", hostname: "manager.example", site_id: siteA, external_id: "cmdb/edge-a",
    vendor: "fortinet", product: "fortimanager", version: "7.4.9", customer_name: customer, responsible_team: team,
  }] } }));
  await page.route("**/api/assets/assignment-options?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    const term = params.get("search") ?? "";
    if (term) searched.push(term);
    const matches = (params.get("field") === "customer" ? customers : ["East Operations", "West Operations"])
      .filter((name) => name.toLowerCase().includes(term.toLowerCase()));
    return route.fulfill({ json: { items: matches.slice(0, 100), truncated: matches.length > 100 } });
  });
  await page.route("**/api/assets/asset-a/identity", (route) => {
    const body = route.request().postDataJSON();
    assignments.push({ customer: body.customer, team: body.team, external_id: body.external_id });
    if (body.customer) customer = body.customer.name;
    if (body.team) team = body.team.name;
    return route.fulfill({ status: 204 });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/?page=assets");
  if (await page.locator("html").getAttribute("data-theme") !== "dark") {
    await page.getByRole("button", { name: "Switch to dark mode", exact: true }).click();
  }
  await page.getByRole("button", { name: "Manage manager.example", exact: true }).click();
  const panel = page.getByRole("region", { name: "Manage manager.example" });
  const customerPicker = panel.getByRole("combobox", { name: "Customer", exact: true });
  const teamPicker = panel.getByRole("combobox", { name: "Responsible team", exact: true });
  const save = panel.getByRole("button", { name: "Save changes", exact: true });
  await expect(customerPicker).toContainText("Synthetic Customer 501");
  await expect(teamPicker).toContainText("East Operations");
  await expect(panel.getByLabel("ID", { exact: true })).toHaveValue("cmdb/edge-a");
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    await customerPicker.scrollIntoViewIfNeeded();
    const [frame, button] = await Promise.all([panel.boundingBox(), customerPicker.boundingBox()]);
    expect(button!.width).toBeGreaterThan(200);
    expect(button!.x + button!.width).toBeLessThan(frame!.x + frame!.width);
    await customerPicker.click();
    const search = page.getByRole("combobox", { name: "Search customers" });
    await expect(search).toBeFocused();
    const visibleMenu = await page.getByRole("listbox", { name: "Customer", exact: true }).boundingBox();
    expect(visibleMenu!.x).toBeGreaterThanOrEqual(0);
    expect(visibleMenu!.x + visibleMenu!.width).toBeLessThanOrEqual(width);
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
      await page.screenshot({ path: testInfo.outputPath(`asset-assignment-${width}-dark.png`), animations: "disabled" });
    }
    await search.press("Escape");
    await expect(customerPicker).toBeFocused();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
  }
  await customerPicker.click();
  const search = page.getByRole("combobox", { name: "Search customers" });
  await search.fill("Synthetic typo");
  await expect(page.getByText("No matching customers.")).toBeVisible();
  await search.press("Enter");
  await expect(save).toBeDisabled();
  await search.fill("540");
  await expect(page.getByRole("option", { name: "Synthetic Customer 540", exact: true })).toBeVisible();
  await search.press("Enter");
  await expect(customerPicker).toContainText("Synthetic Customer 540");
  expect(searched).toContain("540");
  await teamPicker.click();
  await page.getByRole("option", { name: "Enter new team name…" }).click();
  const draft = panel.getByRole("textbox", { name: "New team name", exact: true });
  await expect(draft).toBeFocused();
  await expect(save).toBeDisabled();
  await draft.fill("New team from CMDB");
  await save.click();
  await expect.poll(() => assignments).toEqual([{
    customer: { expected: "Synthetic Customer 501", name: "Synthetic Customer 540" },
    team: { expected: "East Operations", name: "New team from CMDB" },
    external_id: undefined,
  }]);
  await expect(panel.getByRole("status")).toHaveText("Changes saved.");
  await expect(panel.getByRole("textbox", { name: "New team name", exact: true })).toHaveCount(0);
  await expect(teamPicker).toContainText("New team from CMDB");
  await expect(save).toBeDisabled();
  await customerPicker.click();
  await page.getByRole("option", { name: "Not recorded", exact: true }).click();
  await save.click();
  await expect.poll(() => assignments.at(-1)).toMatchObject({
    customer: { expected: "Synthetic Customer 540", name: null },
  });
});

for (const width of [1440, 390, 320]) {
  test(`shared headings, inventory actions and form footers line up at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.emulateMedia({ colorScheme: "dark" });
    await page.route("**/api/context", (route) => route.fulfill({ json: {
      ...context, tenant_id: "synthetic-tenant", can_manage_sites: true, can_create_site: true, can_remove_inventory: true,
    } }));
    await page.route("**/api/msp/overview?*", route => route.fulfill({ json: { items: [] } }));
    await page.goto("/");
    const box = async (target: Locator) => {
      await expect(target).toBeVisible();
      return (await target.boundingBox())!;
    };
    const close = (actual: number, expected: number) => expect(Math.abs(actual - expected)).toBeLessThan(0.6);
    const heading = (name: string) => page.getByRole("heading", { name, exact: true, level: 1 });
    const mainHeading = await box(heading("Findings"));
    for (const name of ["Sites", "Assets", "System status", "Audit history"]) {
      await goToWorkspaceView(page, name);
      await page.evaluate(() => window.scrollTo(0, 0));
      const b = await box(heading(name));
      close(b.x, mainHeading.x);
      close(b.y, mainHeading.y);
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    }
    await goToWorkspaceView(page, "Sites");
    await page.getByRole("button", { name: "New site", exact: true }).click();
    const site = page.getByRole("region", { name: "Create site" });
    close((await box(site.getByRole("button", { name: "Add site", exact: true }))).x,
      (await box(site.getByLabel("Site name"))).x);
    await goToWorkspaceView(page, "Assets");
    const list = page.locator(".asset-table");
    const row = list.locator("tbody tr").first();
    const release = row.locator('[data-label="Software"] .software-release');
    const stack = row.locator('[data-label="Software"] .workqueue-stack');
    close((await box(release)).x, (await box(stack)).x);
    if (width <= 390) {
      expect((await box(release)).x).toBeGreaterThan((await box(row.locator('[data-label="Software"]'))).x);
    }

    const manage = row.getByRole("button", { name: /^Manage / });
    const view = row.getByRole("button", { name: "View findings", exact: true });
    const offset = async (target: Locator, icon: string) => {
      const [button, marker] = await Promise.all([box(target), box(target.locator(icon))]);
      return [marker.x - button.x, marker.y + marker.height / 2 - button.y - button.height / 2];
    };
    const start = await offset(manage, ".row-chevron");
    const end = await offset(view, ".row-navigation");
    start.forEach((value, i) => close(value, end[i]));
    await page.getByRole("button", { name: "New asset", exact: true }).click();
    const asset = page.getByRole("region", { name: "Create asset" });
    const add = await box(asset.getByRole("button", { name: "Add asset", exact: true }));
    const first = await box(asset.getByRole("combobox", { name: "Site", exact: true }));
    const version = await box(asset.getByLabel("Version", { exact: true }));
    close(add.x, first.x);
    expect(add.y).toBeGreaterThan(version.y + version.height);
    await page.getByRole("button", { name: "Import assets from CMDB CSV", exact: true }).click();
    const csv = page.getByRole("region", { name: "CSV import" });
    close((await box(csv.getByRole("button", { name: "Preview CSV", exact: true }))).x,
      (await box(csv.getByLabel("CSV file"))).x);
    const csvDisclosure = csv.locator("summary").filter({ hasText: "CSV format and supported products" });
    await expect(csvDisclosure.locator(".row-chevron:visible")).toHaveCount(1);
    await csvDisclosure.click();
    await expect(csv.getByText(/Site names must match an existing site/)).toBeVisible();
  });
}

for (const layout of [
  { name: "phone layout", width: 390, height: 640, isMobile: true },
  { name: "desktop layout on touch", width: 980, height: 520, isMobile: false },
]) {
  test.describe(layout.name, () => {
    test.use({ hasTouch: true, isMobile: layout.isMobile, colorScheme: "dark",
      viewport: { width: layout.width, height: layout.height } });

    test("touch assignment menus open without moving the page or focusing search", async ({ page }) => {
      await page.route("**/api/context", route => route.fulfill({ json: { ...context, can_assign_team: true } }));
      await page.route("**/api/assets/asset-a", route => route.fulfill({
        json: { platform: null, model: null, edition: null, observations: [] },
      }));
      await page.route("**/api/assets/assignment-options?*", route => route.fulfill({
        json: { items: ["Synthetic option"], truncated: false },
      }));
      await page.goto("/?page=assets");
      await page.getByRole("button", { name: "Manage manager.example" }).tap();
      const panel = page.getByRole("region", { name: "Manage manager.example" });

      for (const [label, searchLabel] of [
        ["Customer", "Search customers"], ["Site", "Search sites"], ["Responsible team", "Search teams"],
      ]) {
        const trigger = panel.getByRole("combobox", { name: label, exact: true });
        await trigger.evaluate(element => {
          window.scrollBy(0, element.getBoundingClientRect().top - window.innerHeight + 112);
        });
        const y = await page.evaluate(() => window.scrollY);
        await trigger.tap();
        const search = page.getByRole("combobox", { name: searchLabel, exact: true });
        await expect(search).toBeVisible();
        await expect(search).not.toBeFocused();
        await expect.poll(() => page.evaluate(() => window.scrollY)).toBe(y);
        await page.getByRole("listbox", { name: label, exact: true })
          .getByRole("option", { selected: true }).tap();
        await expect(trigger).toBeFocused();
        await expect(trigger).toHaveAttribute("aria-expanded", "false");
        await expect.poll(() => page.evaluate(() => window.scrollY)).toBe(y);
      }

      const customer = panel.getByRole("combobox", { name: "Customer", exact: true });
      await customer.evaluate(element => {
        window.scrollBy(0, element.getBoundingClientRect().top - window.innerHeight + 112);
      });
      await customer.tap();
      const search = page.getByRole("combobox", { name: "Search customers", exact: true });
      await search.tap();
      await expect(search).toBeFocused();
      // Emulate the soft keyboard covering the lower part of the layout
      // viewport without changing its dimensions (physical OSK isn't in headless).
      await page.evaluate(() => {
        const viewport = window.visualViewport!;
        Object.defineProperty(viewport, "offsetTop", { configurable: true, value: 32 });
        Object.defineProperty(viewport, "height", { configurable: true, value: 245 });
        viewport.dispatchEvent(new Event("resize"));
      });
      const menu = page.locator(".dropdown-menu");
      await expect.poll(async () => {
        const box = await menu.boundingBox();
        return !!box && box.y >= 39 && box.y + box.height <= 270;
      }).toBe(true);
      await search.fill("Synthetic");
      await expect(page.getByRole("option", { name: "Synthetic option", exact: true })).toBeVisible();
      await search.press("Escape");
      await expect(customer).toBeFocused();
      await expect(customer).toHaveAttribute("aria-expanded", "false");
    });
  });
}
