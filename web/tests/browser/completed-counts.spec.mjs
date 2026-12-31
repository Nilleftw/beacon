import {paintedContrast} from './completion-contrast.mjs';
import {expect,test} from '@playwright/test';

test('advisory lists and detail progress count the same completed work',async({page,baseURL},testInfo)=>{
 const origin=new URL(baseURL).origin, tenant_id='synthetic';
 const advisory_id='FG-IR-26-901', fullyDone='FG-IR-26-904';
 const cases=[
  {advisory_id,vendor:'fortinet',title:'Synthetic active',advisory_severity:'HIGH',
   published_date:'2026-12-15',cisa_kev:false,affected_products:['FortiOS']},
  {advisory_id:'FG-IR-26-902',vendor:'fortinet',title:'Synthetic waiting',advisory_severity:'MEDIUM',
   published_date:'2026-12-14',cisa_kev:false,affected_products:['FortiOS']},
  {advisory_id:fullyDone,vendor:'fortinet',title:'Synthetic fully completed',advisory_severity:'HIGH',
   published_date:'2026-12-15',cisa_kev:false,affected_products:['FortiOS']},
  {advisory_id:'FG-IR-26-903',vendor:'fortinet',title:'Synthetic not yet assessed',advisory_severity:'HIGH',
   published_date:'2026-12-16',cisa_kev:false,affected_products:['FortiOS']},
 ];
 const overview=[
  {advisory_id,vendor:'fortinet',open_decisions:1,unresolved_assets:1,pending_recheck:1,completed_decisions:1,verified_fixed_assets:1,not_affected_assets:2},
  {advisory_id:'FG-IR-26-902',vendor:'fortinet',open_decisions:1,completed_decisions:0,verified_fixed_assets:0},
 ];
 overview.push({advisory_id:fullyDone,vendor:'fortinet',open_decisions:0,completed_decisions:0,verified_fixed_assets:1});
 const findings=[
  ['pending','AFFECTED','NEW'],['open','AFFECTED','NEW'],['review','UNKNOWN','NEW'],['fixed','NOT_AFFECTED','NEEDS_REVIEW'],
  ['closed','AFFECTED','NOT_APPLICABLE'],['excluded','NOT_AFFECTED','NEW'],
 ].map(([id,match_state,workflow_state])=>({asset_id:id,hostname:id+'.example.test',
  tenant_id,vendor:'fortinet',vendor_advisory_id:advisory_id,product:'fortios',site_id:'test-site',
  version:'7.4.13',match_state,workflow_state,evaluation_stale:id==='pending',
  responsible_team:id==='closed'?'West':'East',...(id==='fixed'?{fixed_firmware_from:'7.4.11'}:{})}));
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin||request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id,name:'Synthetic customer'}});
   case '/api/teams':return items(['East','West']);
   case '/api/msp/workspaces':return items([{id:tenant_id,name:'Synthetic customer',can_record:false}]);
   case '/api/advisories':return items(cases);
   case '/api/msp/advisory-status':return items(url.searchParams.get('team_scope')==='East'?[
    {...overview[0],completed_decisions:0},
    {advisory_id:fullyDone,vendor:'fortinet',open_decisions:0,completed_decisions:0,verified_fixed_assets:0},
   ]:overview);
   case '/api/findings':return items(findings);
   default:return /^\/(api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
 await page.setViewportSize({width:1512,height:982});
 await page.goto('/#/advisories');
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 await expect(table).toBeVisible();
 await page.getByRole('tab',{name:'All',exact:true}).click();
 const active=table.getByRole('row').filter({hasText:'Synthetic active'});
 const waiting=table.getByRole('row').filter({hasText:'Synthetic waiting'});
 const metric=row=>row.locator('[data-table-column="completedCount"]');
 const visual=row=>row.locator('.advisory-progress-visual');
 const expectInline=async ratio=>{
  const wholeValue=ratio.locator('strong');
  const totalValue=ratio.locator('.advisory-list-total');
  await expect.poll(async()=>{
   const [whole,fraction]=await Promise.all([wholeValue.boundingBox(),totalValue.boundingBox()]);
   if(!whole||!fraction)return 'waiting for visible counts';
   return {
    onRight:fraction.x>=whole.x+whole.width-1,
    onSameLine:fraction.y<whole.y+whole.height,
    noTaller:fraction.height<=whole.height,
   };
  },{message:'Both counts appear inline after the responsive layout settles'}).toEqual({
   onRight:true,onSameLine:true,noTaller:true,
  });
 };
 const remaining=row=>row.locator('[data-table-column="remainingCount"]');
 await expect(table.getByRole('columnheader',{name:/Unresolved|Needs review/})).toHaveCount(0);
 await expect(remaining(active)).toHaveText('3');
 await expect(remaining(waiting)).toHaveText('1');
 await expect(remaining(table.getByRole('row').filter({hasText:'Synthetic fully completed'}))).toHaveText('0');
 await expect(table.getByText('Synthetic not yet assessed',{exact:true})).toBeVisible();
 const sort=table.getByRole('button',{name:/^Work remaining/});
 await sort.press('Enter');
 await expect(table.locator('tbody>tr').first()).toContainText('Synthetic fully completed');
 await sort.click();
 await expect(table.locator('tbody>tr').first()).toContainText('Synthetic active');
 await expect(visual(metric(active))).toHaveText('2/5');
 await expect(metric(active).locator('.cds--visually-hidden')).toHaveText('2 of 5 findings completed');
 await expect(visual(metric(waiting))).toHaveText('0/1');
 await expect(metric(active).locator('[data-count-positive]')).toHaveCount(0);
 const fullMetric=metric(table.getByRole('row').filter({hasText:'Synthetic fully completed'}));
 await expect(fullMetric.locator('[data-count-positive]')).toHaveText('1');
 const checkFull=async()=>{const marker=fullMetric.locator('.advisory-completion-icon');await expect(marker).toBeVisible();await expect(marker).toHaveAttribute('aria-hidden','true');
  const text=await paintedContrast(fullMetric.locator('[data-count-positive]')),icon=await paintedContrast(marker,'fill');
  console.log('COMPLETED_COUNT_CONTRAST',JSON.stringify({text,icon}));expect(text.ratio).toBeGreaterThanOrEqual(4.5);expect(icon.ratio).toBeGreaterThanOrEqual(3);
  await expect(fullMetric.locator('.cds--visually-hidden')).toHaveText('1 of 1 findings completed');};
 await checkFull();await page.getByRole('button',{name:'Light mode',exact:true}).click();await checkFull();await page.getByRole('button',{name:'Dark mode',exact:true}).click();
 await expect(metric(waiting).locator('[data-count-positive]')).toHaveCount(0);
 await table.getByRole('button',{name:/^Completed/}).press('Enter');
 await expect(table.locator('tbody>tr').first()).toContainText('Synthetic waiting');
 await table.getByRole('button',{name:/^Completed/}).press('Enter');
 await expect(table.locator('tbody>tr').first()).toContainText('Synthetic active');
 const filter=page.getByRole('button',{name:'Filter advisories',exact:true});await filter.click();
 const panel=page.getByRole('complementary',{name:'Advisory filters'});
 const work=panel.getByRole('combobox',{name:/^Work/});
 const menu=panel.getByRole('listbox',{name:/^Work/});
 const choice=name=>menu.getByRole('option',{name,exact:true});
 const select=async name=>choice(name).click();
 await work.press('Enter');
 await expect(menu.getByRole('option')).toHaveCount(4);
 await expect(choice('Completed')).toHaveAttribute('aria-selected','false');
 await select('Completed');
 const close=page.getByRole('button',{name:'Close filters',exact:true});
 await close.press('Enter');
 await expect(page.getByText('Work: Completed',{exact:true})).toBeVisible();
 await expect(table.locator('tbody>tr')).toHaveCount(2);
 await expect(active).toBeVisible();
 await expect(table.getByText('Synthetic fully completed',{exact:true})).toBeVisible();
 await expect(waiting).toHaveCount(0);
 await expect(table.getByText('Synthetic not yet assessed',{exact:true})).toHaveCount(0);
 await filter.press('Enter');
 await work.press('Enter');await choice('Unresolved').click();
 await expect(choice('Completed')).toHaveAttribute('aria-selected','true');
 await expect(choice('Unresolved')).toHaveAttribute('aria-selected','true');
 await expect(table.locator('tbody>tr')).toHaveCount(3);
 await expect(waiting).toBeVisible();
 await page.screenshot({path:testInfo.outputPath('work-filters-1512.png')});
 await close.press('Enter');
 const tags=page.getByRole('group',{name:'Active advisory filters'});
 await expect(tags.getByText('Work: 2 selected',{exact:true})).toBeVisible();
 await tags.getByRole('button',{name:'Remove Work: 2 selected',exact:true}).press('Enter');
 await expect(table.locator('tbody>tr')).toHaveCount(4);
 await page.getByRole('tab',{name:'All',exact:true}).click();
 await expect(remaining(table.getByRole('row').filter({hasText:'Synthetic not yet assessed'})).locator('.advisory-count-secondary')).toHaveText('Not assessed');
 await page.screenshot({path:testInfo.outputPath('advisories-1512.png')});
 await page.setViewportSize({width:390,height:844});
 await expect(visual(active)).toHaveText('2/5');
 await expectInline(visual(active));
 await expect(visual(waiting)).toHaveText('0/1');
 await expect(active).toContainText('Work remaining: 3');
 await expect(active).not.toContainText(/Unresolved|Needs review/);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth)).toBe(0);
 await page.screenshot({path:testInfo.outputPath('advisories-390.png')});
 for(const width of [1065,844,320]){
  await page.setViewportSize({width,height:844});
  if(width===844)await page.setViewportSize({width,height:390});
  await page.screenshot({path:testInfo.outputPath('advisories-'+width+'.png')});
  if(width<1056){
   await expect(visual(active)).toHaveText('2/5');
   await expect(active).toContainText('Work remaining: 3');
   expect(await active.getByRole('link').evaluate(el=>el.getBoundingClientRect().right<=innerWidth)).toBe(true);
  }
  else await expect(visual(metric(active))).toHaveText('2/5');
  await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth-innerWidth),
   {message:'No page overflow at '+width+'px'}).toBe(0);
 }

 await page.setViewportSize({width:1512,height:982});
 await page.goto('/#/');
 const priority=page.getByRole('table',{name:'Priority advisories',exact:true});
 const first=priority.getByRole('row').filter({hasText:'Synthetic active'});
 const overviewProgress=first.locator('.advisory-list-progress').first();
 for(const [width,height] of [[1512,982],[1065,844],[390,844],[844,390],[320,844]]){
  await page.setViewportSize({width,height});
  await expect(visual(overviewProgress)).toHaveText('2/5');
  await expectInline(visual(overviewProgress));
  await expect(overviewProgress.locator('.cds--visually-hidden')).toHaveText('2 of 5 findings completed');
  await expect(priority).not.toContainText(/Unresolved|Needs review/);
  if(width>=1056)await expect(priority.locator('thead th .cds--table-header-label')).toHaveText(['CVE ID','Advisory title','Severity','CISA KEV','Vendor','Product','Work remaining','Completed','Open']);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth)).toBe(0);
  await page.screenshot({path:testInfo.outputPath('overview-'+width+'.png'),fullPage:true});
 }
 await page.setViewportSize({width:1512,height:982});
 const teamPicker=page.getByRole('combobox',{name:'Team',exact:true});
 await teamPicker.click();
 await page.getByRole('option',{name:'East',exact:true}).click();
 await expect(visual(overviewProgress)).toHaveText('1/4');
 await page.getByRole('link',{name:/Browse all advisories/}).click();
 await expect(visual(metric(active))).toHaveText('1/4');
 await expect(remaining(table.getByRole('row').filter({hasText:'Synthetic fully completed'}))).toHaveText('No matches');
 await teamPicker.click();
 await page.getByRole('option',{name:'All teams',exact:true}).click();
 await expect(visual(metric(active))).toHaveText('2/5');
 await page.goto('/#/advisories/fortinet%3A'+advisory_id);
 const details=page.getByRole('table',{name:'Devices and customers',exact:true});
 await expect(details.getByText('Fixed',{exact:true})).toBeVisible();
 await expect(page.getByRole('progressbar')).toHaveCount(0);
 await expect(details.getByText('Reassessment pending',{exact:true})).toBeVisible();
 await expect(page.getByRole('tab',{name:'Work remaining (3)',exact:true})).toBeVisible();
 await expect(page.getByRole('tab',{name:'Completed (2)',exact:true})).toBeVisible();
 await expect(page.getByRole('tab',{name:'Assessed devices (6)',exact:true})).toBeVisible();
 await expect(details.locator('[data-table-column="decision"]').getByText('Not affected',{exact:true})).toBeVisible();
 await expect(page.getByRole('tab',{name:'Not affected (1)',exact:true})).toBeVisible();
 const teamToggle=page.getByRole('button',{name:'Progress by team',exact:true});await teamToggle.press('Enter');
 const team=page.getByRole('table',{name:'Progress by team',exact:true});
 await expect(team.getByRole('row').filter({hasText:'East'}).locator('[data-table-column="complete"]')).toHaveText('1');
 await expect(team.getByRole('row').filter({hasText:'West'}).locator('[data-table-column="complete"]')).toHaveText('1');
 await page.getByRole('tab',{name:'Completed (2)',exact:true}).press('Enter');
 await expect(details.locator('tbody>tr')).toHaveCount(2);
 await expect(details.getByText('excluded.example.test',{exact:true})).toHaveCount(0);
 await page.getByRole('tab',{name:'Not affected (1)',exact:true}).press('Enter');
 await expect(details.locator('tbody>tr')).toHaveCount(1);
 await expect(details.getByText('excluded.example.test',{exact:true})).toBeVisible();
 await page.screenshot({path:testInfo.outputPath('details-1512.png')});
 await page.setViewportSize({width:390,height:844});
 await expect(team).toContainText('Unresolved: 1, Needs review: 2, Completed: 1');
 await team.screenshot({path:testInfo.outputPath('teams-390.png')});
});
