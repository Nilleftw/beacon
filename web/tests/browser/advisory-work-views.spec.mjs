import {expect,test} from '@playwright/test';
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}

const titles=['Older open gateway advisory','Recent completed advisory','Recent review advisory','Recent unassessed advisory','Recent assessed but unmatched advisory'];
const cases=titles.map((title,i)=>({title,vendor:'fortinet',advisory_id:'TEST-'+i,
 published_date:i===0?'2024-01-03':'2026-12-19',advisory_severity:i===0?'CRITICAL':'HIGH',advisory_cvss_base_score:i===0?10:undefined}));
const statuses=cases.flatMap(({vendor,advisory_id},i)=>i===3?[]:[{
 vendor,advisory_id,open_decisions:i===0?1:0,completed_decisions:i<2?1:0,verified_fixed_assets:0,pending_recheck:i===2?1:0,
}]);

for(const width of [1512,1065,390,320])test('active and completed work is clear at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.clock.setFixedTime(new Date('2026-12-21T17:00:00Z'));
 await page.route(/\/(?:auth|api)\//,route=>{
  const u=new URL(route.request().url()),items=items=>route.fulfill({json:{items,has_more:false}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:'lab'}]);
   case '/api/advisories':return items(cases);
   case '/api/msp/advisory-status':return items(statuses);
   default:return items([]);
  }
 });
 await page.goto('/#/advisories');
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 const list=page.getByRole('tablist',{name:'Advisory view'});
 const tab=name=>list.getByRole('tab',{name,exact:true});
 const completed=tab('Completed'),remaining=tab('Work remaining'),all=tab('All');
 const row=i=>table.getByRole('row').filter({hasText:titles[i]});
 await expect(remaining).toHaveAttribute('aria-selected','true');
 await expect(list).toHaveClass(/cds--content-switcher--low-contrast/);
 const colors=await remaining.evaluate(el=>{
  const probe=document.createElement('span');
  el.parentElement.append(probe);
  probe.style.backgroundColor='var(--cds-content-switcher-selected)';
  const selected=getComputedStyle(probe).backgroundColor;
  probe.style.backgroundColor='var(--cds-layer-selected-inverse)';
  const inverse=getComputedStyle(probe).backgroundColor;
  probe.remove();
  return {actual:getComputedStyle(el,'::after').backgroundColor,selected,inverse};
 });
 expect(colors.actual).toBe(colors.selected);
 expect(colors.actual).not.toBe(colors.inverse);
 const widths=await list.getByRole('tab').evaluateAll(tabs=>tabs.map(tab=>tab.getBoundingClientRect().width));
 if(width>=1065)expect(Math.max(...widths)-Math.min(...widths)).toBeLessThan(1);

 await expect(list.getByRole('tab')).toHaveText(['All','Work remaining','Completed']);
 await expect(table.locator('tbody tr')).toHaveCount(2);
 await expect(row(0)).toBeVisible();
 const critical=row(0).locator('.advisory-severity-cell .advisory-severity');
 await expect(critical).toContainText('Critical');
 await expect(critical.locator('.advisory-cvss-score')).toContainText('10.0');
 await expect(critical).toHaveClass(/cds--tag--red/);
 expect(await critical.evaluate(el=>{
  const label=el.querySelector('.cds--tag__label'),score=el.querySelector('.advisory-cvss-score');
  const box=el.getBoundingClientRect(),text=label.getBoundingClientRect(),number=score.getBoundingClientRect();
  return text.right<=box.right+1&&text.left>=box.left-1&&number.bottom<=text.bottom+1&&number.top>=text.top-1;
 })).toBe(true);
 await expect(row(2).locator('.advisory-severity-cell .severity-pill-high')).toBeVisible();
 await expect(row(2).locator('.advisory-severity-cell')).toHaveText('High');
 await expect(row(0).locator('.advisory-remaining-positive')).toHaveText('1');
 await expect(row(0).locator('[data-count-positive]')).toHaveCount(0);
 await expect(row(1)).toHaveCount(0);
 await expect(row(2)).toBeVisible();
 await expect(row(3)).toHaveCount(0);
 await expect(row(4)).toHaveCount(0);
 for(const target of [all,remaining,completed]){
  const fits=await target.evaluate(el=>{
   const label=el.querySelector('span'),range=document.createRange(),b=el.getBoundingClientRect();
   range.selectNodeContents(label);
   const text=range.getBoundingClientRect();
   return {text:label.textContent,button:b.toJSON(),labelBox:text.toJSON(),fits:b.right<=el.parentElement.getBoundingClientRect().right+1&&b.right<=innerWidth+1&&text.right<=b.right+1&&text.left>=b.left-1&&text.bottom<=b.bottom+1&&label.scrollWidth<=label.clientWidth+1};
  });
  expect(fits.fits,JSON.stringify(fits)).toBe(true);
 }
 await page.screenshot({path:info.outputPath('remaining.png'),animations:'disabled'});
 if(width>400)await remaining.press('ArrowRight');else await completed.click();
 await expect(completed).toHaveAttribute('aria-selected','true');
 await expect(table.locator('tbody tr')).toHaveCount(1);
 await expect(row(1).locator('[data-count-positive]')).toHaveText('1');
 await expect(row(0)).toHaveCount(0);
 await expect(row(2)).toHaveCount(0);
 await expect(row(3)).toHaveCount(0);
 await expect(row(4)).toHaveCount(0);
 await page.screenshot({path:info.outputPath('completed.png'),animations:'disabled'});
 await all.click();
 const notAssessed=row(3).getByText('Not assessed',{exact:true});
 await expect(notAssessed).toBeVisible();
 await expect(notAssessed).toHaveAccessibleDescription('No assessment results');
 await row(3).getByRole('button',{name:'Summary for TEST-3',exact:true}).focus();
 await page.keyboard.press('Tab');
 await expect(notAssessed).toBeFocused();
 const explanation=page.locator('#'+await notAssessed.getAttribute('aria-describedby'));
 await expect(explanation.locator('.cds--popover-content')).toBeVisible();
 await expect(explanation).toHaveAttribute('aria-hidden','false');
 await expect(explanation).toContainText('No assessment results');
 await expect(notAssessed).toBeFocused();
 await page.screenshot({path:info.outputPath('not-assessed-tooltip-dark.png'),animations:'disabled'});
 await notAssessed.press('Escape');
 await expect(explanation).toHaveAttribute('aria-hidden','true');
 if(width>=1065){
  await notAssessed.hover();
  await expect(explanation.locator('.cds--popover-content')).toBeVisible();
  await notAssessed.press('Escape');
  await expect(explanation).toHaveAttribute('aria-hidden','true');
 }
 await expect(row(4)).toContainText('No matches');
 await expect(row(4)).not.toContainText('Completed');
 if(width>=1065){
  const cellContentFits=locator=>locator.evaluate(el=>{
   const range=document.createRange(),cell=el.closest('td').getBoundingClientRect();
   const visibleSeverity=el.querySelector('.advisory-severity');
   if(visibleSeverity){
    const padding=parseFloat(getComputedStyle(el.closest('td')).paddingRight);
    return visibleSeverity.getBoundingClientRect().right<=cell.right-padding+1;
   }
   range.selectNodeContents(el);
   return [...range.getClientRects()].filter(b=>b.width>1&&b.height>1).every(b=>b.right<=cell.right+1);
  });
  expect(await cellContentFits(row(0).locator('.advisory-severity-cell'))).toBe(true);
  expect(await cellContentFits(row(3).locator('[data-table-column="remainingCount"] .advisory-count-secondary'))).toBe(true);
 }

 await page.screenshot({path:info.outputPath('all.png'),animations:'disabled'});
 await remaining.click();
 const search=page.getByRole('searchbox',{name:'Search advisories'});
 await search.fill(titles[3]);
 await expect(row(3)).toHaveCount(0);
 await page.getByRole('button',{name:'Search all advisories'}).press('Enter');
 await expect(all).toBeFocused();
 await expect(search).toHaveValue(titles[3]);
 await expect(row(3)).toBeVisible();
 await search.fill('');
 await remaining.click();
 const toggle=page.getByRole('button',{name:'Filter advisories',exact:true});
 await toggle.click();
 const panel=page.getByRole('complementary',{name:'Advisory filters'});
 await panel.getByRole('combobox',{name:'Published',exact:true}).click();
 await panel.getByRole('option',{name:'Last 90 days',exact:true}).click();
 await expect(row(0)).toHaveCount(0);
 await panel.getByRole('button',{name:'Close filters',exact:true}).click();
 await page.getByRole('button',{name:'Reset filters',exact:true}).click();
 await expect(row(0)).toBeVisible();
});

for(const width of [1280,390,320])test('published menu remains pointer-selectable with short results at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:720});
 await page.clock.setFixedTime(new Date('2026-12-21T17:00:00Z'));
 await page.route(/\/(?:auth|api)\//,route=>{
  const u=new URL(route.request().url()),items=items=>route.fulfill({json:{items,has_more:false}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:'lab'}]);
   case '/api/advisories':return items(cases);
   case '/api/msp/advisory-status':return items(statuses);
   default:return items([]);
  }
 });
 await page.goto('/#/advisories');
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 await expect(table.locator('tbody tr')).toHaveCount(2);
 await page.getByRole('button',{name:'Filter advisories',exact:true}).click();
 const panel=page.getByRole('complementary',{name:'Advisory filters'});
 const published=panel.getByRole('combobox',{name:'Published',exact:true});
 await published.click();
 await page.screenshot({path:info.outputPath('published-open-dark.png'),animations:'disabled'});
 if(ace){const report=await ace.scan(page,'published-open-'+width);await fs.writeFile(info.outputPath('native-ace.json'),JSON.stringify(report));console.log('ACE',width,JSON.stringify(report.summary.counts));expect(report.summary.counts.violation).toBe(0);}
 await panel.getByRole('option',{name:'Last 7 days',exact:true}).click();
 await expect(published).toContainText('Last 7 days');
 await expect(table.locator('tbody tr')).toHaveCount(1);
 await published.click();
 await panel.getByRole('option',{name:'Last 90 days',exact:true}).click();
 await expect(published).toContainText('Last 90 days');
 await published.press('Enter');
 await panel.getByRole('option',{name:'Custom',exact:true}).click();
 await expect(published).toContainText('Custom');
 await panel.getByLabel(/^From date/).fill('2026-12-19');
 await panel.getByLabel(/^To date/).fill('2026-12-19');
 await expect(table.locator('tbody tr')).toHaveCount(1);
 await published.press('Enter');
 await published.press('Home');
 await published.press('Enter');
 await expect(published).toContainText('Any date');
 await expect(table.locator('tbody tr')).toHaveCount(2);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
