import { expect, test } from "@playwright/test";

test("shares the page size control across Sites and Audit on desktop and compact screens", async ({ page }) => {
  const sizeReads: URL[] = [];
  const assetScope = "123e4567-e89b-12d3-a456-426614174001";
  const workspace = "123e4567-e89b-12d3-a456-426614174000";
  await page.emulateMedia({ colorScheme: "dark" });
  await page.route("**/auth/session", route => route.fulfill({ status: 404 }));
  await page.route("**/api/context", route => route.fulfill({ json: { name: "Synthetic workspace" } }));
  await page.route(/\/api\/(sites|teams)(?:\?|$)/, route => route.fulfill({ json: { items: [] } }));
  await page.route("**/api/msp/overview?*", route => {
    const url = new URL(route.request().url());
    sizeReads.push(url);
    const offset = Number(url.searchParams.get("offset"));
    return route.fulfill({ json: { has_more: offset === 0, items: [{
      workspace_id: workspace, workspace: "Synthetic workspace", site_id: assetScope,
      site: "Synthetic site", assets: 1, affected_assets: 1, open_findings: 1, uncertain_assets: 0,
    }] } });
  });
  await page.route("**/api/audit?*", route => {
    const url = new URL(route.request().url());
    sizeReads.push(url);
    return route.fulfill({ json: { has_more: !url.searchParams.has("before"), items: [{
      id: assetScope, actor_id: workspace, object_id: workspace, action: "ASSET_CREATED",
      created_at: "2026-12-05T11:00:00Z",
    }] } });
  });

  async function choose(label: string, value: string) {
    await page.getByLabel(label).getByRole("combobox", { name: "Per page", exact: true }).click();
    await page.getByRole("option", { name: value, exact: true }).click();
  }
  for (const [width, value] of [[1440, "50"], [390, "100"], [320, "50"]] as const) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/?page=sites");
    const sites = page.getByLabel("Sites pagination");
    await expect(sites.getByRole("combobox", { name: "Per page" })).toHaveAttribute("data-value", "25");
    await sites.getByRole("button", { name: "Next" }).click();
    await expect(sites).toContainText("Page 2");
    await choose("Sites pagination", value);
    await expect(sites).toContainText("Page 1");
    expect(sizeReads.at(-1)?.searchParams.get("limit")).toBe(value);
    expect(sizeReads.at(-1)?.searchParams.get("offset")).toBe("0");
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);

    await page.goto("/?page=audit");
    const audit = page.getByLabel("Audit pagination");
    await expect(audit.getByRole("combobox", { name: "Per page" })).toHaveAttribute("data-value", "25");
    await audit.getByRole("button", { name: "Next" }).click();
    await expect(audit).toContainText("Page 2");
    await choose("Audit pagination", value);
    await expect(audit).toContainText("Page 1");
    const [position, previous, next] = await Promise.all([
      audit.getByText("Page 1", { exact: true }).boundingBox(),
      audit.getByRole("button", { name: "Previous", exact: true }).boundingBox(),
      audit.getByRole("button", { name: "Next", exact: true }).boundingBox(),
    ]);
    expect(position!.x).toBeLessThan(previous!.x);
    expect(previous!.x).toBeLessThan(next!.x);
    expect(previous!.y).toBe(next!.y);
    const query = sizeReads.at(-1)?.searchParams;
    expect(query?.get("limit")).toBe(value);
    expect(query?.has("before_id")).toBe(false);
    expect(query?.has("date_from")).toBe(true);
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
      await audit.scrollIntoViewIfNeeded();
      await page.screenshot({ path: `/tmp/fortiwatch-pagination-audit-${width}.png`, animations: "disabled" });
    }
  }
});

