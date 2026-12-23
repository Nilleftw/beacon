import { expect, test } from "@playwright/test";

const asset = { id: "123e4567-e89b-12d3-a456-426614174011", hostname: "manager.example",
  site_id: "123e4567-e89b-12d3-a456-426614174001", vendor: "fortinet", product: "fortimanager",
  version: "7.4.9", responsible_team: "East", customer_name: "Synthetic customer",
  last_verified_at: "2026-12-01T10:00:00Z" };
const advisoryId = "FG-IR-26-247";
const workId = "d".repeat(64);

test("Assets opens a device-scoped queue with the same exact action layout and scoped review tabs", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ colorScheme: "dark" });
  await page.route("**/auth/session", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/context", (route) => route.fulfill({ json: {
    name: "Synthetic workspace", approved_workqueue: true, technician_workqueue: true,
  } }));
  await page.route("**/api/teams", (route) => route.fulfill({ json: { items: ["East", "West"], truncated: false } }));
  await page.route(/\/api\/sites(?:\?|$)/, (route) => route.fulfill({ json: {
    items: [{ id: asset.site_id, name: "Synthetic site" }],
  } }));
  await page.route("**/api/assets?*", (route) => route.fulfill({ json: { items: [asset], total: 1 } }));
  await page.route("**/api/assets/" + asset.id, (route) => route.fulfill({ json: asset }));
  let expectDeviceScope = true;
  await page.route("**/api/findings/overview?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    expect(params.get("asset_id")).toBe(expectDeviceScope ? asset.id : null);
    expect(params.get("team_scope")).toBe("East");
    expect(params.get("site_id")).toBe(asset.site_id);
    const detail = params.get("work_id") === workId;
    return route.fulfill({ json: { customers: [asset.customer_name], total_groups: 1, work_actions: [{
      id: workId, headline: "Synthetic advisory", product: asset.product, identity: advisoryId,
      severity: "HIGH", kev: false, vendor: asset.vendor, team: asset.responsible_team,
      device_count: 1, site_count: 1, advisory_count: 1, remaining: 1, verified_fixed: 0,
      planned: 0, awaiting: 0, next_step: "Review vendor guidance",
      open_devices: detail ? [{ asset_id: asset.id, hostname: asset.hostname, site_id: asset.site_id,
        site_name: "Synthetic site", version: asset.version, state: "NEW" }] : [],
      device_members: [], device_member_count: 0, fixed_devices: [],
    }] } });
  });
  await page.route("**/api/findings/technician-items?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    expect(params.get("asset_id")).toBe(asset.id);
    expect(params.get("team_scope")).toBe("East");
    expect(params.get("site_id")).toBe(asset.site_id);
    const verify = params.get("queue") === "verification";
    return route.fulfill({ json: { items: [{ ...asset, asset_id: asset.id, advisory_id: advisoryId,
      site_name: "Synthetic site", date: "2026-12-01T10:00:00Z", team: asset.responsible_team, outcome: verify ? "OPEN" : "RESOLVED",
      evidence: verify ? "Confirm inventory" : "Decision recorded", next_step: "Review inventory" }],
    total: 1, customers: [asset.customer_name], source_gap_advisories: 0 } });
  });
  await page.route("**/api/findings?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    expect(params.get("asset_id")).toBe(asset.id);
    expect(params.get("team_scope")).toBe("East");
    expect(params.get("site_id")).toBe(asset.site_id);
    if (params.get("advisory_id")) expect(params.get("advisory_id")).toBe(advisoryId);
    return route.fulfill({ json: { items: [{
      ...asset, asset_id: asset.id, vendor_advisory_id: advisoryId,
      advisory_title: "Synthetic advisory", source_url: "https://fortiguard.fortinet.com/psirt/" + advisoryId, match_state: "UNKNOWN", evaluation_stale: false,
      latest_revision_sha256: "a".repeat(64), exposure_state: "UNKNOWN", evaluated_at: "2026-12-01T10:00:00Z", reason: "Confirm inventory", evidence_pointers: [],
    }] } });
  });
  await page.route("**/api/advisories/fortinet/" + advisoryId + "/revisions/*", (route) =>
    route.fulfill({ json: { content_sha256: "a".repeat(64), parse_status: "PARSED",
      imported_at: "2026-12-01T10:00:00Z", issues: [] } }));
  await page.goto("/?page=assets&team=team%3AEast&site=" + asset.site_id);
  const controls = page.getByRole("group", { name: "Inventory controls" });
  await expect(controls.getByRole("combobox", { name: "Team workspace view" })).toContainText("East");
  expect(await controls.locator("#team-scope").evaluate((team) =>
    !!(team.compareDocumentPosition(document.getElementById("site-filter")!) & Node.DOCUMENT_POSITION_FOLLOWING))).toBe(true);
  await page.getByRole("button", { name: "View findings", exact: true }).click();
  await expect(page).toHaveURL(/view=device-work/);
  const title = page.getByRole("heading", { name: "Findings for manager.example" });
  await expect(title).toBeVisible();
  expect((await page.getByRole("button", { name: "Back to Assets", exact: true }).boundingBox())!.y)
    .toBeLessThan((await title.boundingBox())!.y);
  const table = page.getByRole("table", { name: "Findings work queue" });
  await expect(table.getByRole("columnheader")).toHaveText(["Priority", "Finding", "Affected", "Next step", "Progress"]);
  await table.getByRole("cell", { name: "Review vendor guidance" }).click();
  await expect(page.getByRole("heading", { name: "Finding details" })).toBeFocused();
  await expect(page.getByRole("region", { name: "What is affected" })).toContainText("1 device");
  await expect(page.getByRole("table", { name: "Affected devices" })).toContainText(asset.hostname);
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  }
  await page.getByRole("button", { name: "Back to device findings" }).click();
  await expect(table.getByRole("button", { name: /Synthetic advisory/ })).toBeFocused();
  for (const [tab, name] of [["Needs verification", "Needs verification"], ["Handled", "Handled findings"]]) {
    await page.getByRole("button", { name: tab, exact: true }).click();
    const row = page.getByRole("table", { name }).getByRole("button", { name: new RegExp(advisoryId) });
    await row.press("Enter");
    await expect(page.getByRole("heading", { name: "Finding details" })).toBeFocused();
    await expect(page.getByRole("region", { name: "What is affected" })).toContainText(advisoryId);
    await page.getByRole("table", { name: "Device assessment" }).getByRole("button", { name: asset.hostname }).press("Enter");
    const detail = page.getByRole("region", { name: "Device finding details" });
    await expect(detail.getByRole("button", { name: "Record decision", exact: true })).toHaveCount(0);
    await detail.getByText("Vendor guidance and match evidence", { exact: true }).press("Enter");
    await expect(detail.getByRole("link", { name: "Open the official Fortinet advisory" })).toBeVisible();
    await expect(detail.getByText("Software applicability", { exact: true })).toHaveCount(1);
    await expect(detail.getByText("Configuration exposure", { exact: true })).toHaveCount(1);
    await page.getByRole("button", { name: "Back to device findings" }).click();
    await expect(row).toBeFocused();
  }
  await page.getByRole("link", { name: "Assessment history and CSV" }).click();
  await expect(page.getByRole("heading", { name: "Assessment history" })).toBeVisible();
  const history = page.locator(".assessment-history-record").first();
  const summary = history.locator(":scope > summary");
  await expect(summary).toContainText(advisoryId);
  await expect(summary).toContainText("Configuration exposure");
  await expect(history.getByRole("article")).toBeHidden();
  await summary.press("Space");
  await expect(history.getByRole("article")).toBeVisible();
  expect(await summary.evaluate(node =>
    getComputedStyle(node).gridTemplateColumns.split(" ").length)).toBe(2);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await expect(history.getByRole("link", { name: "Open vendor advisory source" })).toBeVisible();
  await summary.press("Enter");
  await expect(history.getByRole("article")).toBeHidden();
  expect(await page.getByRole("link", { name: "Export CSV" }).getAttribute("href")).toContain("asset_id=" + asset.id);
  await page.getByRole("button", { name: "Back to device findings" }).click();
  await expect(title).toBeVisible();
  await page.getByRole("button", { name: "Back to Assets", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Assets" })).toBeVisible();
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByRole("button", { name: "View findings", exact: true }).click();
  await expect(table.getByRole("button", { name: /Synthetic advisory/ })).toBeVisible();
  expectDeviceScope = false;
  await page.getByRole("navigation", { name: "Workspace" }).getByRole("link", { name: "Findings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Findings", exact: true })).toBeVisible();
  const toolbar = page.getByRole("group", { name: "Findings controls" });
  await expect(toolbar.getByRole("combobox", { name: "Team workspace view" })).toContainText("East");
  expect(await toolbar.locator("#team-scope").evaluate((team) =>
    !!(team.compareDocumentPosition(document.getElementById("site-filter")!) & Node.DOCUMENT_POSITION_FOLLOWING))).toBe(true);
});
