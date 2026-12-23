import { expect, test } from "@playwright/test";

const advisory = "FG-IR-26-247";
const workId = "d".repeat(64);
const vendor = "fortinet";
const siteId = "123e4567-e89b-12d3-a456-426614174001";
const ids = ["123e4567-e89b-12d3-a456-426614174011",
  "123e4567-e89b-12d3-a456-426614174012", "123e4567-e89b-12d3-a456-426614174013"];
const eventId = "123e4567-e89b-12d3-a456-426614174099";
const devices = ids.map((id, i) => ({ asset_id: id, hostname: "manager-" + (i + 1) + ".example",
  site_id: siteId, site_name: "Synthetic site", version: "7.4.9", state: i === 1 ? "INVESTIGATING" : "NEW" }));

test("batch decisions preview only explicitly selected devices and require confirmation", async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ colorScheme: "dark" });
  await page.route("**/auth/session", route => route.fulfill({ status: 404 }));
  await page.route("**/api/context", route => route.fulfill({ json: {
    name: "Synthetic workspace", approved_workqueue: true, can_assign_team: true,
  } }));
  await page.route("**/api/teams", route => route.fulfill({ json: { items: ["East"] } }));
  await page.route(/\/api\/sites(?:\?|$)/, route => route.fulfill({ json: {
    items: [{ id: siteId, name: "Synthetic site" }],
  } }));
  await page.route("**/api/findings/overview?*", route => route.fulfill({ json: {
    customers: [], total_groups: 1, work_actions: [{
      id: workId, headline: "Synthetic single-advisory action", product: "fortimanager", identity: advisory,
      severity: "HIGH", vendor, advisory_count: 1, device_count: 3, site_count: 1, remaining: 3, planned: 0,
      awaiting: 0, verified_fixed: 0, next_step: "Review vendor guidance",
      open_devices: devices, device_members: [], device_member_count: 0, fixed_devices: [],
    }],
  } }));
  await page.route("**/api/findings?*", route => {
    const params = new URL(route.request().url()).searchParams;
    expect(params.get("advisory_id")).toBe(advisory);
    expect(params.get("site_id")).toBe(siteId);
    expect(params.get("team_scope")).toBe("East");
    const i = ids.indexOf(params.get("asset_id") ?? "");
    expect([0, 1]).toContain(i);
    return route.fulfill({ json: { items: [{ ...devices[i], vendor, vendor_advisory_id: advisory,
      workflow_state: devices[i].state, latest_revision_sha256: "a".repeat(64),
      latest_asset_fingerprint: String(i).repeat(64), match_state: "AFFECTED", evaluation_stale: false,
    }] } });
  });
  await page.route(/\/api\/findings\/[^/]+\/fortinet\/[^/]+\/workflow$/, route => route.fulfill({ json: {
    items: route.request().url().includes(ids[1]) ? [{ id: eventId }] : [],
  } }));
  const payloads: unknown[] = [];
  await page.route("**/api/findings/workflow/batch", route => {
    payloads.push(route.request().postDataJSON());
    return route.fulfill({ status: payloads.length === 1 ? 409 : 200, json: { items: [] } });
  });
  await page.goto("/?team=team%3AEast&site=" + siteId);
  await page.getByRole("table", { name: "Findings work queue" }).getByRole("button", { name: /Synthetic single/ }).click();
  const affected = page.getByRole("table", { name: "Affected devices" });
  await expect(affected.getByRole("checkbox")).toHaveCount(0);
  await page.getByRole("button", { name: "Select devices", exact: true }).click();
  const selectionHeader = affected.getByRole("columnheader", { name: "Select" });
  expect((await selectionHeader.boundingBox())!.width).toBeLessThanOrEqual(64);
  const review = page.getByRole("button", { name: "Review selected devices" });
  await affected.getByRole("checkbox", { name: "Select manager-1.example" }).check();
  await expect(review).toBeEnabled();
  await review.click();
  const single = page.getByRole("dialog", { name: "Record decision for 1 device" });
  await expect(single.getByRole("list", { name: "Devices receiving this decision" })).toContainText("manager-1.example");
  await expect(single).not.toContainText("manager-2.example");
  await single.getByRole("button", { name: "Cancel" }).click();
  await expect(review).toBeFocused();
  await affected.getByRole("checkbox", { name: "Select manager-2.example" }).check();
  await expect(affected.getByRole("button", { name: "manager-1.example" })).toHaveAttribute("aria-expanded", "false");
  await review.click();
  const dialog = page.getByRole("dialog", { name: "Record decision for 2 devices" });
  await expect(dialog.getByRole("list", { name: "Devices receiving this decision" })).toContainText("manager-2.example");
  await expect(dialog).not.toContainText("manager-3.example");
  await expect(dialog.getByRole("button", { name: "Save decision" })).toBeDisabled();
  await dialog.getByRole("combobox", { name: "Decision", exact: true }).selectOption("NOT_APPLICABLE");
  await dialog.getByLabel("Reason", { exact: true }).fill("Verified the prerequisite is disabled.");
  await dialog.getByLabel("Ticket reference (optional)").fill("LAB-17");
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    await page.screenshot({ path: testInfo.outputPath("batch-preview-" + width + ".png") });
  }
  expect(payloads).toHaveLength(0);
  await dialog.getByRole("button", { name: "Save decision" }).click();
  await expect(dialog.getByRole("alert")).toContainText("Nothing was saved");
  await expect(dialog.getByRole("button", { name: "Save decision" })).toBeDisabled();
  expect(payloads).toEqual([{ vendor, advisory_id: advisory, state: "NOT_APPLICABLE",
    reason: "Verified the prerequisite is disabled.", ticket_reference: "LAB-17",
    items: [0, 1].map(i => ({ asset_id: ids[i], expected_event_id: i ? eventId : null,
      expected_revision_sha256: "a".repeat(64), expected_asset_fingerprint: String(i).repeat(64) })) }]);
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(review).toBeFocused();
  await review.click();
  await dialog.getByRole("combobox", { name: "Decision", exact: true }).selectOption("RESOLVED");
  await dialog.getByLabel("Reason", { exact: true }).fill("Handled under approved maintenance.");
  await dialog.getByRole("button", { name: "Save decision" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Decisions saved for 2 devices.")).toBeVisible();
  expect(payloads).toHaveLength(2);
});
