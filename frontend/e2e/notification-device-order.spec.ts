import { expect, test } from "@playwright/test";

test("notification delivery leads with the device at desktop and compact sizes", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.route("**/auth/session", route => route.fulfill({ status: 404 }));
  await page.route(/\/api\/(sites|teams)(?:\?|$)/, route => route.fulfill({ json: { items: [] } }));
  await page.route(/\/api\/findings(?:\/|\?|$)/, route => route.fulfill({ json: { items: [] } }));
  await page.route("**/api/context", route => route.fulfill({ json: {
    name: "Synthetic workspace", coverage: "CURRENT_RSS_ONLY", applicability_limit: "NO_NEGATIVE_SAFETY_VERDICTS",
  } }));
  await page.route("**/api/notifications?*", route => route.fulfill({ json: { items: [
    { id: "notification-1", asset_id: "asset-1", asset_hostname: "router.example",
      vendor_advisory_id: "synthetic-advisory-id-that-wraps-on-compact-screens",
      event_type: "NEW_AFFECTED", status: "PENDING", attempts: 0,
      last_error_type: null, created_at: "2026-11-25T12:00:00Z" },
  ] } }));
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  await page.getByRole("link", { name: "System status", exact: true }).click();
  const delivery = page.getByRole("region", { name: "Notification delivery" });
  const device = delivery.getByRole("rowheader", { name: "router.example" });
  const advisory = delivery.getByRole("cell", { name: "synthetic-advisory-id-that-wraps-on-compact-screens" });
  await expect(delivery.getByRole("columnheader").first()).toHaveText("Device");
  expect((await device.boundingBox())!.x).toBeLessThan((await advisory.boundingBox())!.x);
  await expect(delivery.getByRole("columnheader", { name: "Details" })).toHaveCount(0);
  const control = device.getByRole("button", { name: "router.example" });
  const panel = delivery.getByLabel("Delivery diagnostics");
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    await expect(device).toBeVisible();
    if (width < 640) expect((await device.boundingBox())!.y).toBeLessThan((await advisory.boundingBox())!.y);
    await expect(control).toHaveAttribute("aria-expanded", "false");
    await expect(panel).toBeHidden();
    const down = await control.locator("svg path").getAttribute("d");
    await control.press("Enter");
    await expect(control).toHaveAttribute("aria-expanded", "true");
    await expect(control.locator("svg path")).not.toHaveAttribute("d", down!);
    await expect(panel).toContainText("Attempts0");
    await expect(panel.getByText("None recorded")).toBeVisible();
    const colors = await delivery.locator(".expandable-record, .expandable-record-panel")
      .evaluateAll(rows => rows.map(row => getComputedStyle(row).backgroundColor));
    expect(colors[0]).toBe(colors[1]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    if ((process.env.BEACON_DESIGN_CAPTURE ?? process.env.FORTIWATCH_DESIGN_CAPTURE) === "1") {
      await control.scrollIntoViewIfNeeded();
      await page.screenshot({ path: `/tmp/fortiwatch-delivery-expanded-${width}.png`, animations: "disabled" });
    }
    await advisory.click();
    await expect(control).toHaveAttribute("aria-expanded", "false");
  }
});
