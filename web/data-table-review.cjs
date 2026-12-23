const { chromium, expect } = require('@playwright/test');
const base = process.env.REVIEW_URL || 'http://127.0.0.1:9454/';
const close = (actual, expected) => expect(Math.abs(actual - expected)).toBeLessThan(1);

(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [1440, 390]) {
      const page = await browser.newPage({ viewport: { width, height: 900 }, reducedMotion: 'reduce' });
      page.setDefaultTimeout(5000);
      const advisory = '#/work/scenarios/advisory/fortinet:FG-IR-26-229';
      await page.goto(base + '#/assets/lab-device-001-01');
      const assignment = page.getByRole('region', { name: 'Assignment', exact: true });
      const customer = await assignment.getByRole('link', { name: 'Tallviks Energi', exact: true }).getAttribute('href');
      const site = (await assignment.getByRole('link', { name: 'Driftcentral', exact: true }).getAttribute('href')).replace('/sites/', '/site/');
      for (const [hash, name, size, id, paginated = true, toolbar = true] of [
        ['#/work/scenarios', 'Advisories', 48, 'megatable-advisories'],
        [advisory, 'Progress by team', 32, 'team-progress', false, false],
        [advisory, 'Devices and customers', 48, 'megatable-devices'],
        ['#/assets', 'Devices', 48, 'assets'],
        [site, 'Devices', 48, 'assets'],
        ['#/assets/firmware', 'Firmware releases', 48, 'firmware-catalog'],
        ['#/assets/customers', 'Customers', 48, 'customers'],
        [customer, 'Sites', 48, 'customer-sites'],
        ['#/assets/sites', 'Sites', 48, 'sites'],
        ['#/system', 'Advisory feeds', 48, 'sources', false],
        ['#/system', 'Delivery history', 48, 'delivery'],
        ['#/system/audit', 'Audit events', 48, 'audit'],
      ]) {
        await page.goto(base + hash);
        const table = page.getByRole('table', { name, exact: true });
        await expect(table).toBeVisible();
        await expect(table).toHaveAttribute('data-fortiwatch-table', id);
        await expect(page.locator('main table:not([data-fortiwatch-table])')).toHaveCount(0);
        const metrics = await table.evaluate(t => {
          const height = e => e.getBoundingClientRect().height;
          return {
            header: height(t.tHead.rows[0]),
            gap: t.tBodies[0].rows[0].getBoundingClientRect().top-t.tHead.rows[0].getBoundingClientRect().bottom,
            rows: Array.from(t.tBodies[0].rows, height),
            headerFont: getComputedStyle(t.tHead.rows[0].cells[1]).fontSize,
          };
        });
        console.log(width, name, metrics.header, [...new Set(metrics.rows)]);
        close(metrics.header, size);
        close(metrics.gap, 0);
        expect(metrics.headerFont).toBe('14px');
        for (const height of metrics.rows) close(height, size);
        if (toolbar) close(await table.evaluate(n => n.closest('.cds--data-table-container').querySelector('.cds--table-toolbar').getBoundingClientRect().height), 48);
        if (paginated) close(await page.locator('.cds--pagination').filter({has:page.locator('#cds-pagination-select-' + id + '-pagination')}).evaluate(n => n.getBoundingClientRect().height), 48);
        if (!['Advisories', 'Delivery history'].includes(name)) continue;
        await table.locator('tbody button[aria-expanded]').first().click();
        const panel = table.locator('.cds--child-row-inner-container').first();
        await expect(panel).toBeVisible();
        if (name === 'Advisories') await expect(panel.getByRole('link', { name: 'View source advisory' })).toBeVisible();
        const expansion = await panel.evaluate(n => {
          const cell = getComputedStyle(n.closest('td'));
          const panelStyle = getComputedStyle(n);
          const columns = [...(n.querySelector('.column-aligned-details-grid')?.children ?? [])].map(c => c.getBoundingClientRect());
          return {
            padding: [cell.paddingInlineStart, cell.paddingInlineEnd, cell.paddingBlockStart, cell.paddingBlockEnd, panelStyle.paddingBlockStart, panelStyle.paddingBlockEnd],
            stacked: columns.length ? columns[1].y > columns[0].y : null,
          };
        });
        expect(expansion.padding).toEqual(['48px', '16px', '0px', '0px', '16px', '24px']);
        if (name === 'Advisories') expect(expansion.stacked).toBe(width === 390);
      }
      await page.goto(base+'#/work/scenarios');
      const advisoryTable=page.getByRole('table',{name:'Advisories',exact:true});
      await expect(advisoryTable.getByRole('button',{name:'Devices',exact:true})).toBeVisible();
      const longAdvisory=require('./archive-fixture.json').advisories.find(item=>item[6].length>=10 && item[8].length && item[7].length);
      await page.getByRole('searchbox',{name:'Search advisories',exact:true}).fill(longAdvisory[8][0]);
      const row=advisoryTable.locator('tbody tr.cds--parent-row').filter({
        has:page.locator('[data-advisory-entry="'+longAdvisory[0]+'"]'),
      });
      const preview=row.locator('[data-table-column="product"]');
      await expect(preview).toContainText('+'+(longAdvisory[6].length-2)+' more');
      await expect(preview.locator('[title]')).toHaveAttribute('title',/.+, .+, /);
      await row.locator('button[aria-expanded]').click();
      const details=advisoryTable.locator('.column-aligned-details');
      await expect(details.locator('[data-full-product-list]')).toHaveText(await preview.locator('[title]').getAttribute('title'));
      if(width===1440){
        const measured=await details.evaluate(el=>{
          const row=el.closest('tr').previousElementSibling;
          const scroller=el.closest('.scenario-table-scroll');
          return {
            overflow:scroller.scrollWidth-scroller.clientWidth,
            deltas:['advisory','product'].map(key=>{
              const cell=row.querySelector('[data-table-column="'+key+'"]');
              return el.querySelector('[data-detail-column="'+key+'"]').getBoundingClientRect().left
               -cell.getBoundingClientRect().left-parseFloat(getComputedStyle(cell).paddingInlineStart);
            }),
          };
        });
        expect(measured.overflow).toBeLessThan(2);
        for(const offset of measured.deltas)close(offset,0);
      }else{
        expect(await details.evaluate(el=>el.clientWidth)).toBeLessThan(width);
      }
      await page.close();
    }
    console.log('Carbon table dimensions and advisory expansion passed at 1440 and 390 px.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
