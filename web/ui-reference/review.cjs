const { chromium, expect } = require('@playwright/test');
const { spawn } = require('node:child_process');
const { resolve } = require('node:path');
const url = 'http://127.0.0.1:4176/';

(async () => {
  const server = spawn(process.execPath, [
    resolve(__dirname, '../node_modules/vite/bin/vite.js'),
    'preview', '--host', '127.0.0.1', '--port', '4176', '--strictPort',
  ], {cwd: __dirname});
  let browser;
  try {
    await new Promise((ok, fail) => {
      const timeout = setTimeout(() => fail(new Error('Vite preview did not start')), 8000);
      const finish = (error) => { clearTimeout(timeout); error ? fail(error) : ok(); };
      server.once('error', finish);
      server.once('exit', (code) => finish(new Error(`Vite preview exited: ${code}`)));
      server.stderr.on('data', (data) => process.stderr.write(data));
      server.stdout.on('data', (data) => { if (data.toString().includes(url)) finish(); });
    });
    browser = await chromium.launch();
    const page = await browser.newPage({ viewport: {width: 1440, height: 900}, reducedMotion: 'reduce' });
    const errors = [];
    page.on('pageerror', (error) => errors.push(error.message));
    await page.goto(url);
    const table = page.getByRole('table', {name: 'Devices'});
    const filter = page.getByRole('combobox', {name: 'Filter by vendor'});
    const selectAll = table.getByRole('checkbox', {name: 'Select all visible devices'});
    const hostname = table.getByRole('button', {name: 'Hostname'});
    await expect(table.locator('tbody tr')).toHaveCount(3);
    await expect(page.locator('html')).toHaveClass('cds--g100');
    const height = locator => locator.evaluate(el => el.getBoundingClientRect().height);
    for (const element of [table.locator('thead tr'), table.locator('tbody tr').first(),
      page.locator('.cds--table-toolbar')]) {
      // Rendered table borders can contribute a fractional pixel.
      expect(Math.abs((await height(element)) - 48)).toBeLessThan(1);
    }

    const search = page.getByRole('searchbox', {name: 'Search by hostname'});
    await search.fill('south-core');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await search.fill('');
    await expect(table.locator('tbody tr')).toHaveCount(3);

    // Keyboard sort; the indicator describes the actual order.
    await hostname.focus();
    await page.keyboard.press('Enter');
    await expect(hostname.locator('..')).toHaveAttribute('aria-sort', 'ascending');

    // Pointer filter, then keyboard selection and modal opening.
    await filter.click();
    await filter.fill('fort');
    await page.getByText('Fortinet', {exact: true}).first().click();
    await page.keyboard.press('Escape');
    await expect(table.locator('tbody tr')).toHaveCount(2);
    await selectAll.focus();
    await page.keyboard.press('Space');
    await expect(selectAll).toBeChecked();
    const batchButton = page.getByRole('group', {name: 'data table toolbar'}).getByRole('button', {name: 'Mark reviewed', exact: true});
    await expect(batchButton).toBeVisible();
    expect(await height(page.locator('.cds--batch-actions'))).toBe(48);
    await batchButton.focus();
    await page.keyboard.press('Enter');
    const modal = page.getByRole('dialog', {name: 'Mark 2 devices reviewed?'});
    const note = modal.getByRole('textbox', {name: 'Review note'});
    const submit = modal.getByRole('button', {name: 'Mark reviewed'});
    await expect(modal).toBeVisible();
    await expect(note).toBeFocused();
    await expect(submit).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(modal).toBeHidden();
    await expect(batchButton).toBeFocused();
    await expect(table.getByText('Reviewed', {exact: true})).toHaveCount(0);

    // Pointer reopens; keyboard reaches the enabled primary action after filling.
    await batchButton.click();
    await note.fill('Synthetic inventory reviewed.');
    await expect(submit).toBeEnabled();
    if (process.env.REFERENCE_SCREENSHOT) await page.screenshot({path: process.env.REFERENCE_SCREENSHOT + '-modal.png'});
    await page.keyboard.press('Tab');
    await page.keyboard.press('Tab');
    await expect(submit).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByText('2 devices marked reviewed')).toBeVisible();
    await expect(table.getByText('Reviewed', {exact: true})).toHaveCount(2);
    await expect(selectAll).not.toBeChecked();
    await expect(filter).toBeFocused();
    await filter.click();
    await filter.fill('cisc');
    await page.getByText('Cisco', {exact: true}).click();
    await page.keyboard.press('Escape');
    await expect(table.locator('tbody tr')).toHaveCount(3);
    await expect(table.getByRole('row').filter({hasText: 'south-core-01'})).toContainText('Open');
    expect(errors).toEqual([]);
    if (process.env.REFERENCE_SCREENSHOT) await page.screenshot({path: process.env.REFERENCE_SCREENSHOT + '-table.png'});
    console.log('Desktop Gray 100: table, sorting, filter, batch selection, modal, focus and scoped outcome passed.');
  } finally {
    await browser?.close();
    server.kill();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
