import { expect, test } from "@playwright/test";

const rows = [
  { id: "a".repeat(64), headline: "Synthetic vendor advisory for adaptive security appliances and firewall software" },
  { id: "b".repeat(64), headline: "Synthetic long title for a separate firewall software release" },
  { id: "c".repeat(64), headline: "Synthetic critical advisory without exploitation evidence" },
  { id: "d".repeat(64), headline: "Synthetic medium advisory without exploitation evidence" },
  { id: "e".repeat(64), headline: "Synthetic high advisory without exploitation evidence" },
];

for (const width of [1440, 390, 320]) {
  const touch = width !== 1440;
  test.describe(`Findings at ${width}px`, () => {
    test.use({ hasTouch: touch, isMobile: touch, colorScheme: "dark",
      viewport: { width, height: 900 } });

    test("Finding navigation uses an arrow and leaves no selected cell surface on return", async ({ page }, testInfo) => {
      await page.route("**/auth/session", route => route.fulfill({ status: 404 }));
      await page.route("**/api/context", route => route.fulfill({ json: {
        name: "Synthetic workspace", approved_workqueue: true,
      } }));
      await page.route(/\/api\/(sites|teams)(?:\?|$)/, route => route.fulfill({ json: { items: [] } }));
      await page.route("**/api/findings/overview?*", route => {
        const selected = new URL(route.request().url()).searchParams.get("work_id");
        return route.fulfill({ json: { customers: [], total_groups: rows.length, work_actions: rows
          .filter(row => !selected || row.id === selected).map(row => ({
            ...row, identity: "DEMO-ADVISORY", product: "ftd", vendor: "cisco",
            severity: row === rows[2] ? "CRITICAL" : row === rows[4] ? "HIGH" : "MEDIUM", kev: rows.indexOf(row) < 2, device_count: 1, site_count: 1, remaining: 1,
            verified_fixed: 0, advisory_count: 1, planned: 0, awaiting: 0,
            next_step: "Review vendor guidance", open_devices: [], device_members: [], fixed_devices: [],
          })) } });
      });
      await page.goto("/");
      const table = page.getByRole("table", { name: "Findings work queue" });
      const second = table.getByRole("row").filter({ hasText: rows[1].headline });
      const action = second.getByRole("button", { name: /Open finding details:/ });
      await expect(action).toBeVisible();
      await expect(action.locator(".row-navigation")).toBeVisible();
      await expect(action.locator(".row-chevron")).toHaveCount(0);
      expect(await action.getAttribute("aria-expanded")).toBeNull();
      const colors = async () => second.evaluate(element => ({
        row: getComputedStyle(element).backgroundColor,
        cells: [...element.cells].map(cell => getComputedStyle(cell).backgroundColor)
          .filter(color => color !== "rgba(0, 0, 0, 0)"),
      }));
      const before = await colors();
      expect(before.cells).toEqual([]);
      const kevBadge = second.locator(".known-exploited-badge");
      const critical = table.getByText("Critical", { exact: true });
      const medium = table.getByText("Medium", { exact: true });
      await expect(kevBadge.getByText("KEV", { exact: true })).toBeVisible();
      await expect(kevBadge.locator(".cds--tag--cool-gray.cds--tag--md")).toBeVisible();
      await expect(kevBadge).toHaveAttribute("title", "Known exploited · Vendor CVSS: MEDIUM");
      const centerOffset = (label: typeof critical) => label.evaluate(element => {
        const box = element.getBoundingClientRect();
        const cell = element.closest("td")!.getBoundingClientRect();
        return (box.top + box.bottom - cell.top - cell.bottom) / 2;
      });
      expect(Math.abs(await centerOffset(kevBadge))).toBeLessThan(2);
      for (const other of [critical, table.getByText("High", { exact: true }), medium]) {
        await expect(other).toBeVisible();
        await expect(other.locator("xpath=ancestor::*[contains(@class, 'severity-pill')]")).toBeVisible();
        expect(Math.abs(await centerOffset(other))).toBeLessThan(2);
      }
      const next = second.locator('[data-label="Next step"]');
      if (touch) {
        const count = second.getByText("1 device", { exact: true });
        const site = second.getByText("1 Site", { exact: true });
        expect((await count.boundingBox())!.x).toBeCloseTo((await site.boundingBox())!.x, 0);
        await next.tap();
      } else {
        await next.click();
      }
      const heading = page.getByRole("heading", { name: "Finding details", exact: true });
      await expect(heading).toBeFocused();
      await expect(table).toBeHidden();
      const back = page.getByRole("button", { name: "Back to Findings", exact: true });
      if (touch) {
        await back.tap();
      } else {
        await back.press("Enter");
        await page.mouse.move(8, 8);
      }
      await expect(action).toBeFocused();
      expect(await colors()).toEqual(before);
      const first = table.getByRole("row").filter({ hasText: rows[0].headline });
      await expect(first).toHaveCSS("background-color", before.row);
      await page.screenshot({ path: testInfo.outputPath(`returned-${width}.png`) });
    });
  });
}
