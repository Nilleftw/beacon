import {expect,test} from '@playwright/test';

test.use({locale:'en-US',timezoneId:'America/New_York'});

const now='2026-12-12T13:00:00Z';
const revision='0123456789abcdef0123456789abcdef01234567';
const latest='2026-12-12T12:50:37Z';
const recent='2026-12-12T12:30:00Z';
const old='2026-12-11T12:00:00Z';
const username='synthetic.observer.for.system.status.and.audit@example.test';
const run=(status,time=latest,details={})=>({status,completed_at:time,discovered:42,attempted:42,imported:42,failure_count:0,...details});
const value=(latest_run,last_complete_sync=null)=>({latest_run,last_complete_sync});
const sources={fortinet:value(run('COMPLETE'),latest),cisco:value(run('PARTIAL',latest,{imported:39,failure_count:3}))};
const auditEvents=Array.from({length:62},(_,index)=>({
 id:'audit-'+index,action:index%2===0?'ASSET_VERSION_CHANGED':'SITE_RENAMED',
 actor_id:index===0?'synthetic-actor-'+('long-').repeat(16)+'001':'fixture-actor-'+index,
 object_id:'fixture-record-'+index,
 actor_label:index===0?'Synthetic long-standing operations technician for Nordic customer infrastructure':null,
 record_type:index%2===0?'Device':'Site',
 record_label:index===0?'synthetic-edge-firewall-with-an-exceptionally-long-hostname.example.test':null,
 state:index===0?'INVESTIGATING':null,
 reason:index===0?'Verified against the approved change window.':null,
 ticket_reference:index===0?'SYN-9001':null,
 created_at:'2026-12-'+(index<2?'12':'11')+'T11:'+String(59-index%60).padStart(2,'0')+':00Z',
}));
const link=(page,name)=>page.getByRole('link',{name,exact:true});
const button=(page,name)=>page.getByRole('button',{name,exact:true});
const tab=(page,name)=>page.getByRole('tab',{name,exact:true});
const table=(page,name)=>page.getByRole('table',{name,exact:true});
const rows=(page,name)=>table(page,name).locator('tbody>tr:not([data-child-row])');

async function fixture(page,baseURL,{source=sources,audit='full',identity=true,build=revision,version='9.8.7',aboutError=false,history={}}={}){
 const origin=new URL(baseURL).origin;
 let authenticated=true,logout=0;
 const auditRequests=[];
 await page.clock.setFixedTime(new Date(now));
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  if(url.pathname==='/auth/logout'&&request.method()==='POST'){
   authenticated=false;
   logout++;
   return route.fulfill({status:204});
  }
  if(request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false}});
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{auth_mode:'local',authenticated,...(authenticated&&identity?{username}:{})}});
   case '/api/about':return aboutError?route.fulfill({status:403,json:{}}):route.fulfill({json:{running_version:version,running_build_revision:build,interactive_demo:false}});
   case '/api/context':return source==='denied'?route.fulfill({status:403,json:{}}):route.fulfill({json:{source_health_by_vendor:source,running_build_revision:build,...history}});
   case '/api/msp/workspaces':return items([{id:'fixture-workspace',name:'Synthetic customer'}]);
   case '/api/teams':return items(['Synthetic long-standing network operations team']);
   case '/api/audit':{
    auditRequests.push([...url.searchParams]);
    if(audit==='denied')return route.fulfill({status:403,json:{}});
    const from=url.searchParams.get('date_from'),to=url.searchParams.get('date_to');
    const start=url.searchParams.get('time_from'),end=url.searchParams.get('time_to');
    return items(audit==='empty'?[]:auditEvents.filter(row=>(!from||row.created_at.slice(0,10)>=from)&&
     (!to||row.created_at.slice(0,10)<=to)&&(!start||Date.parse(row.created_at)>=Date.parse(start))&&
     (!end||Date.parse(row.created_at)<=Date.parse(end))));
   }
   case '/api/notifications':return items([{id:'delivery-a',asset_hostname:'synthetic-very-long-distribution-edge-router.example.test',
    event_type:'NEW_FINDING',status:'FAILED',created_at:latest,attempts:2,last_error_type:'Synthetic error'},
    ...(url.searchParams.get('status')?[]:[{id:'delivery-b',asset_hostname:'synthetic-short-router.example.test',
     event_type:'NEW_FINDING',status:'SENT',created_at:recent,attempts:1}])]);
   default:return /^\/(?:api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
 return {auditRequests,logouts:()=>logout};
}
async function fit(page,width){
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(await page.locator('.scenario-table-scroll').evaluateAll(tables=>tables.filter(el=>el.clientWidth).every(el=>el.scrollWidth<=el.clientWidth+1))).toBe(true);
}
async function capture(page,testInfo,name){
 await page.evaluate(async()=>{await document.fonts.ready;scrollTo(0,0);});
 await page.screenshot({path:testInfo.outputPath(name+'.png'),animations:'disabled'});
}
const exact=(page,text)=>page.getByText(text,{exact:true});
const auditEmpty=page=>exact(page,'No audit events match this view.');

for(const width of [1512,390,320]){
 test('system and audit navigation with account at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width===1512?982:844});
  const api=await fixture(page,baseURL);
  await page.addInitScript(()=>localStorage.setItem('beacon-workspace-team-v2',JSON.stringify('Synthetic long-standing network operations team')));
  await page.goto('/#/assets');
  await expect(page.getByRole('heading',{name:'Inventory',exact:true})).toBeVisible();
  await expect(page.locator('html')).toHaveClass('cds--g100');

  async function openSettings(){
   if(width!==1512)await button(page,'Open navigation').press('Enter');
   const settings=link(page.getByRole('navigation',{name:'Beacon navigation'}),'Settings');
   await expect(settings.locator('svg')).toHaveCount(1);
   await expect(settings).not.toHaveAttribute('aria-expanded',/./);
   await settings.press('Enter');
   await expect(page.getByRole('heading',{name:'Settings',exact:true})).toBeVisible();
   await expect(page.locator('#main-content')).toBeFocused();
  }
  if(width!==1512)await button(page,'Open navigation').press('Enter');
  const nav=page.getByRole('navigation',{name:'Beacon navigation'});
  const sectionLinks=nav.getByRole('link',{name:/^(Overview|Advisories|Customers|Inventory)$/});
  await expect(sectionLinks).toHaveText(['Overview','Advisories','Customers','Inventory']);
  await expect(link(nav,'Inventory')).toHaveAttribute('aria-current','page');
  await link(nav,'Overview').press('Enter');
  await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
  await expect(page.getByRole('region',{name:'Open advisories by severity',exact:true})).toHaveCount(0);
  if(width!==1512)await button(page,'Open navigation').press('Enter');
  await expect(link(nav,'Overview')).toHaveAttribute('aria-current','page');
  if(width!==1512)await button(page,'Close navigation').press('Enter');
  await openSettings();
  await fit(page,width);
  await capture(page,testInfo,'settings-observer');
  await link(page,'System status').press('Enter');
  await expect(page.getByRole('heading',{name:'System status',exact:true})).toBeVisible();
  await expect(exact(page,'Beacon v9.8.7')).toBeVisible();
  await expect(exact(page,'Build revision: '+revision.slice(0,12))).toBeVisible();
  await expect(exact(page,revision.slice(0,12))).toHaveAttribute('title',revision);
  await expect(page.locator('#main-content')).toBeFocused();
  const health=table(page,'Advisory sources');
  await expect(health.getByRole('row').filter({hasText:'Fortinet PSIRT feed'})).toContainText('OK');
  const cisco=health.getByRole('row').filter({hasText:'Cisco PSIRT change index'});
  await expect(cisco).toContainText('Partial');
  await expect(cisco).toContainText('No successful sync');
  await fit(page,width);
  await page.getByRole('heading',{name:'System status',exact:true}).click();
  await capture(page,testInfo,'system-status');
  await button(page,'Light mode').click();
  await capture(page,testInfo,'system-status-light');
  await button(page,'Dark mode').click();

  await tab(page,'Sources').focus();
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('Enter');
  const history=table(page,'Sync history');
  await expect(history).toContainText('Latest successful attempt');
  await expect(history).toContainText('39 imported');
 await expect(history).toContainText('2026-12-12 07:50:37');
  await expect(rows(page,'Sync history')).toHaveCount(2);
  await expect(history.getByRole('button',{name:'Expand all',exact:true})).toHaveCount(0);
  await fit(page,width);
  await capture(page,testInfo,'sync-history');
  await tab(page,'Notification delivery').click();
  const notifications=table(page,'Notification delivery');
  await notifications.getByRole('button',{name:'Expand all',exact:true}).press('Enter');
  await expect(notifications.locator('[id^="delivery-history-row-"]')).toHaveCount(2);
  await expect(notifications.getByRole('button',{name:'Collapse all',exact:true})).toBeFocused();
  await fit(page,width);
  await notifications.getByRole('button',{name:'Collapse all',exact:true}).press('Space');
  await expect(notifications.locator('[id^="delivery-history-row-"]')).toHaveCount(0);
  await notifications.getByRole('button',{name:/Diagnostics for synthetic-very-long-distribution-edge-router/}).press('Enter');
  await expect(notifications).toContainText('Synthetic error');
  await expect(notifications).toContainText('2026-12-12 07:50:37');
  await fit(page,width);

  await link(page,'Back to Settings').click();
  await link(page,'Audit log').click();
  await expect(page.getByRole('heading',{name:'Audit log',exact:true})).toBeVisible();
  await expect(page.getByRole('radio',{name:'Last 24 hours',exact:true})).toBeChecked();
  await expect(rows(page,'Audit events')).toHaveCount(2);
  await expect(table(page,'Audit events')).toContainText('2026-12-12 06:59:00');
  expect(api.auditRequests.at(-1)).toEqual(expect.arrayContaining([
   ['time_from','2026-12-11T13:00:00.000Z'],['time_to','2026-12-12T13:00:00.000Z'],
  ]));
  await page.getByRole('radio',{name:'Last hour',exact:true}).press('Space');
  await expect(auditEmpty(page)).toBeVisible();
  await expect(table(page,'Audit events').getByRole('button',{name:'Expand all',exact:true})).toHaveCount(0);
  expect(api.auditRequests.at(-1)).toContainEqual(['time_from','2026-12-12T12:00:00.000Z']);
  await page.getByRole('radio',{name:'Last 30 days',exact:true}).press('Space');
  await expect(rows(page,'Audit events')).toHaveCount(25);
  expect(api.auditRequests.at(-1)).toContainEqual(['time_from','2026-11-12T13:00:00.000Z']);
  await page.getByRole('radio',{name:'Last 7 days',exact:true}).press('Space');
  await expect(rows(page,'Audit events')).toHaveCount(25);
  expect(api.auditRequests.at(-1)).toContainEqual(['time_from','2026-12-05T13:00:00.000Z']);
  await fit(page,width);
  await page.getByRole('heading',{name:'Audit log',exact:true}).click();
  await capture(page,testInfo,'audit-log');
  const audit=table(page,'Audit events');
  const expandAll=audit.getByRole('button',{name:'Expand all',exact:true});
  const collapseAll=audit.getByRole('button',{name:'Collapse all',exact:true});
  const expanded=audit.locator('[id^="audit-history-row-"]');
  await expandAll.press('Enter');
  await expect(expanded).toHaveCount(25);
  await expect(collapseAll).toBeFocused();
  await expect(collapseAll).toHaveAttribute('aria-expanded','true');
  await fit(page,width);
  await collapseAll.scrollIntoViewIfNeeded();
  await page.screenshot({path:testInfo.outputPath('audit-expanded.png'),animations:'disabled'});
  await button(page,'Next page').click();
  await expect(expanded).toHaveCount(0);
  await expect(expandAll).toBeVisible();
  await button(page,'Previous page').click();
  await expect(expanded).toHaveCount(25);
  await collapseAll.press('Space');
  await expect(expanded).toHaveCount(0);
  await expect(expandAll).toBeFocused();
  if(width===1512)await expect(audit.getByRole('columnheader',{name:'Actor',exact:true})).toBeVisible();
  await expect(audit.getByRole('columnheader',{name:'Actor ID'})).toHaveCount(0);
  await expect(audit.getByRole('columnheader',{name:'Record ID'})).toHaveCount(0);
  await expect(rows(page,'Audit events').first()).toContainText(auditEvents[0].actor_label);
  await expect(rows(page,'Audit events').first()).toContainText(auditEvents[0].record_label);
  await expect(rows(page,'Audit events').first()).not.toContainText(auditEvents[0].actor_id);
  await expect(rows(page,'Audit events').first()).not.toContainText('fixture-record-0');
  const details=audit.getByRole('button',{name:/Details for Firmware version updated/}).first();
  const icon=details.locator('svg');
  const iconSize=()=>icon.evaluate(el=>[el.clientWidth,el.clientHeight]);
  expect(await iconSize()).toEqual([16,16]);
  await details.press('Enter');
  await expect(audit).toContainText(auditEvents[0].actor_id);
  await expect(audit).toContainText('fixture-record-0');
  await expect(audit).toContainText('Verified against the approved change window.');
  await expect(audit).toContainText('SYN-9001');
  expect(await iconSize()).toEqual([16,16]);
  await fit(page,width);
  await details.click();
  await expect(details).toHaveAttribute('aria-expanded','false');

  const auditSearch=page.getByRole('searchbox',{name:'Search audit events'});
  await auditSearch.click();
  await auditSearch.fill('fixture-record-0');
  await expect(rows(page,'Audit events')).toHaveCount(1);
  await expect(page.getByLabel('From date',{exact:true})).toHaveCount(0);
  await page.getByRole('radio',{name:'Custom',exact:true}).press('Space');
  await page.getByLabel('From date',{exact:true}).fill('2026-12-12');
  await expect(auditSearch).toHaveValue('fixture-record-0');
  await expect(rows(page,'Audit events')).toHaveCount(1);
  await page.getByLabel('To date',{exact:true}).fill('2026-12-11');
  await expect(page.getByText('The end date must be on or after the start date.')).toBeVisible();
  await button(page,'Clear dates').click();
  await auditSearch.fill('');
  await button(page,'Filter audit events').press('Enter');
  const filter=page.getByRole('complementary',{name:'Audit events filters'});
  await filter.getByRole('checkbox',{name:'Site renamed',exact:true}).press('Space');
  await expect(button(filter,'Apply')).toHaveCount(0);
  await expect(rows(page,'Audit events').first()).toContainText('Site renamed');
  await expect(rows(page,'Audit events').first()).not.toContainText('Firmware version updated');
  await button(filter,'Reset filters').click();
  await expect(rows(page,'Audit events').first()).toContainText('Firmware version updated');
  await page.keyboard.press('Escape');
  await expect(filter).toBeHidden();
  await expect(button(page,'Filter audit events')).toBeFocused();
  expect(api.auditRequests.flatMap(params=>params.map(([key])=>key)).every(key=>['limit','offset','date_from','date_to','time_from','time_to'].includes(key))).toBe(true);

  await page.reload();
  await expect(page.getByRole('heading',{name:'Audit log',exact:true})).toBeVisible();
  if(width!==1512)await button(page,'Open navigation').press('Enter');
  await expect(link(nav,'Settings')).toHaveAttribute('aria-current','page');
  if(width!==1512){await capture(page,testInfo,'mobile-settings-menu');await button(page,'Close navigation').press('Enter');}
  const accountTrigger=button(page,'Account: '+username);
  await accountTrigger.click();
  const account=page.getByRole('region',{name:'Account'});
  await expect(button(account,'Recovery email')).toBeFocused();
  await expect(account).toContainText(username);
  await fit(page,width);
  await capture(page,testInfo,'account');
  await page.keyboard.press('Escape');
  await expect(accountTrigger).toBeFocused();
  await expect(account).toHaveCount(0);
  await accountTrigger.press('Enter');
  await expect(button(account,'Recovery email')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(button(account,'Notification settings')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(button(account,'About Beacon')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(button(account,'Log out')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
  expect(api.logouts()).toBe(1);
 });
}

test('old, failed and unavailable evidence stays distinct',async({page,baseURL})=>{
 await fixture(page,baseURL,{source:{fortinet:value(run('COMPLETE',old),old),cisco:value(run('FAILED'),recent)},audit:'denied',identity:false});
 await page.goto('/#/system');
 const health=table(page,'Advisory sources');
 await expect(health.getByRole('row').filter({hasText:'Fortinet'})).toContainText('Overdue');
 await expect(health.getByRole('row').filter({hasText:'Cisco'})).toContainText('Failed');
 await expect(health).not.toContainText('OK');
 await tab(page,'Sync history').click();
 await expect(rows(page,'Sync history')).toHaveCount(3);
 await expect(table(page,'Sync history')).toContainText('Last successful sync');
 await page.goto('/#/system/audit');
 await expect(exact(page,'Your account cannot view the audit log.')).toBeVisible();
 await expect(table(page,'Audit events')).toHaveCount(0);
 await button(page,'Account').press('Enter');
 await expect(page.getByRole('region',{name:'Account'})).not.toContainText(username);
 await expect(button(page,'Log out')).toBeVisible();
});
test('no recorded data is an empty state, not healthy',async({page,baseURL})=>{
 await fixture(page,baseURL,{source:{},audit:'empty'});
 await page.goto('/#/system');
 await expect(table(page,'Advisory sources')).toContainText('Not verified');
 await expect(table(page,'Advisory sources').getByText('No successful sync',{exact:true})).toHaveCount(2);
 await tab(page,'Sync history').click();
 await expect(exact(page,'No source runs have been recorded.')).toBeVisible();
 await page.goto('/#/system/audit');
 await expect(auditEmpty(page)).toBeVisible();
 await button(page,'Show last 7 days').press('Enter');
 await expect(page.getByRole('radio',{name:'Last 7 days',exact:true})).toBeChecked();
});

test('pending status and unavailable source status do not appear healthy',async({page,baseURL})=>{
 await fixture(page,baseURL,{source:{cisco:value(run('PENDING',latest,{pending_count:3}),recent)}});
 await page.goto('/#/system');
 const cisco=table(page,'Advisory sources').getByRole('row').filter({hasText:'Cisco'});
 await expect(cisco).toContainText('Syncing');
 await expect(cisco).not.toContainText('OK');
 await page.unrouteAll();
 await fixture(page,baseURL,{source:'denied'});
 await page.reload();
 await expect(exact(page,'Your account cannot view advisory source status.')).toBeVisible();
 await expect(table(page,'Advisory sources')).toHaveCount(0);
});

for(const width of [1512,390])test('Issues shows actionable failures without a time cutoff at '+width+'px',async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 await fixture(page,baseURL,{source:{fortinet:value(run('COMPLETE',old),old),cisco:value(run('FAILED'),recent)}});
 const requests=[];
 const olderFailure={id:'old-failure',asset_hostname:'synthetic-device.example.test',status:'FAILED',
  event_type:'NEW_AFFECTED',created_at:'2026-10-10T12:15:00Z',attempts:5};
 await page.route(/\/api\/notifications\?/,route=>{
  const query=new URL(route.request().url()).searchParams;
  requests.push(query);
  return route.fulfill({json:{items:[olderFailure],has_more:false}});
 });
 await page.goto('/#/system');
 const issues=page.getByRole('region',{name:'Issues',exact:true});
 await expect(issues.getByText('Fortinet: sync overdue',{exact:true})).toBeVisible();
 await expect(issues.getByText('Cisco: sync failed',{exact:true})).toBeVisible();
 await expect(issues.getByText('Notification delivery failed',{exact:true})).toBeVisible();
 await expect(issues).toContainText('2026-10-10');
 expect(requests[0].get('status')).toBe('FAILED');
 expect(requests[0].get('limit')).toBe('1');
 expect(requests[0].has('time_from')).toBe(false);
 await fit(page,width);
 await expect(page.getByRole('tabpanel')).toContainText('Advisory sync and history coverage for each vendor');
 const valueStarts=await page.getByLabel('Advisory sync summary').locator('dd').evaluateAll(cells=>cells.map(cell=>cell.getBoundingClientRect().top));
 expect(valueStarts).toHaveLength(2);
 expect(valueStarts[0]).toBe(valueStarts[1]);
 await capture(page,testInfo,'system-issues');
 await issues.getByRole('button',{name:'View sync history for Cisco',exact:true}).press('Enter');
 await expect(tab(page,'Sync history')).toBeFocused();
 await expect(table(page,'Sync history')).toBeVisible();
 await issues.getByRole('button',{name:'View delivery history',exact:true}).click();
 await expect(tab(page,'Notification delivery')).toBeFocused();
 await expect(table(page,'Notification delivery')).toContainText('synthetic-device.example.test');
});

test('Issues does not treat an unconfigured queue or unavailable checks as a confirmed failure',async({page,baseURL})=>{
 await fixture(page,baseURL,{source:{fortinet:value(run('COMPLETE'),latest),cisco:value(run('COMPLETE'),latest)}});
 await page.route(/\/api\/notifications\?/,route=>route.fulfill({json:{items:[],has_more:false}}));
 await page.goto('/#/system');
 const issues=page.getByRole('region',{name:'Issues',exact:true});
 await expect(issues.getByText('No issues found in advisory sync or notification delivery.',{exact:true})).toBeVisible();
 await page.route(/\/api\/notifications\?/,route=>route.fulfill({status:403,json:{}}));
 await page.reload();
 await expect(issues).toContainText('Notification delivery is not visible to your account.');
 await expect(issues).not.toContainText('No issues found in advisory sync or notification delivery.');
});

for(const width of [1512,1065,390,320]){
 test('audit groups recorded details and delivery retains aligned disclosure at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width>=1065?982:844});
  await fixture(page,baseURL);
  async function checkAlignment(panel,pairs){
   await expect.poll(async()=>await panel.evaluate((detail,pairs)=>{
    const row=detail.closest('tr').previousElementSibling;
    return Math.max(...pairs.map(([label,anchor])=>{
     const block=detail.querySelector('[data-detail-column="'+label+'"]');
     const cell=row.querySelector('[data-table-column="'+anchor+'"]');
     return Math.abs(block.getBoundingClientRect().left-cell.getBoundingClientRect().left-parseFloat(getComputedStyle(cell).paddingInlineStart));
    }));
   },pairs)).toBeLessThan(2);
  }
  await page.goto('/#/system/audit');
  const audit=table(page,'Audit events');
  const auditExpand=audit.getByRole('button',{name:/Details for /}).first();
  await auditExpand.press('Enter');
  const auditPanel=audit.locator('.row-detail-panel');
  await expect(auditPanel.getByText('Investigating',{exact:true})).toBeVisible();
  await expect(auditPanel.getByText('New status',{exact:true})).toBeVisible();
  const status=await auditPanel.getByText('Investigating',{exact:true}).evaluate(el=>parseFloat(getComputedStyle(el).fontSize));
  const label=await auditPanel.getByText('New status',{exact:true}).evaluate(el=>parseFloat(getComputedStyle(el).fontSize));
  expect(status).toBeGreaterThan(label);
  const tech=auditPanel.getByRole('region',{name:'Technical details'});
  await expect(tech.getByText('Actor ID',{exact:true})).toBeVisible();
  await expect(tech.getByText('Affected record ID',{exact:true})).toBeVisible();
  await expect(tech.getByText('Audit event ID',{exact:true})).toBeVisible();
  const detailBounds=await auditPanel.getByRole('region',{name:'Event details'}).boundingBox(),technicalBounds=await tech.boundingBox();
  expect(Math.abs(detailBounds.x-technicalBounds.x)).toBeLessThan(2);
  expect(technicalBounds.y).toBeGreaterThan(detailBounds.y+detailBounds.height);
  await fit(page,width);
  await auditPanel.screenshot({path:testInfo.outputPath('audit-activity.png')});
  await auditExpand.press('Enter');
  await expect(auditPanel).toHaveCount(0);
  await page.goto('/#/system');
  await tab(page,'Notification delivery').click();
  const deliveries=table(page,'Notification delivery');
  const diagnostics=deliveries.getByRole('button',{name:/Diagnostics for synthetic-very-long-distribution-edge-router/});
  await diagnostics.click();
  const deliveryPanel=deliveries.locator('.row-detail-panel');
  await expect(deliveryPanel.getByText('Failed',{exact:true})).toBeVisible();
  await expect(deliveryPanel.getByText('Synthetic error',{exact:true})).toBeVisible();
  await checkAlignment(deliveryPanel,width>=1065?[['device','device'],['delivery','delivery']]:[['device','device'],['delivery','device']]);
  await fit(page,width);
  await deliveryPanel.screenshot({path:testInfo.outputPath('delivery-diagnostics.png')});
  await diagnostics.click();
  await expect(deliveryPanel).toHaveCount(0);
  const trigger=button(page,'Filter Delivery');
  const deliveryFilter=page.getByRole('dialog',{name:'Filter Delivery'});
  await trigger.click();
  await deliveryFilter.getByRole('checkbox',{name:'Sent',exact:true}).press('Space');
  await expect(rows(page,'Notification delivery')).toHaveCount(1);
  await expect(rows(page,'Notification delivery').first()).toContainText('Sent');
  await expect(button(deliveryFilter,'Apply')).toHaveCount(0);
  await deliveryFilter.getByRole('checkbox',{name:'Failed',exact:true}).press('Space');
  await expect(rows(page,'Notification delivery')).toHaveCount(2);
  await expect(deliveryFilter.getByRole('checkbox',{name:'Sent',exact:true})).toBeChecked();
  await deliveryFilter.screenshot({path:testInfo.outputPath('delivery-filter.png')});
  await page.keyboard.press('Escape');
  await expect(trigger).toBeFocused();
  await expect(deliveryFilter).toBeHidden();
  await trigger.press('Enter');
  await button(deliveryFilter,'Clear filter').press('Enter');
  await expect(trigger).toBeFocused();
  await expect(deliveryFilter).toBeHidden();
  await expect(page.getByRole('group',{name:'Active filters'})).toHaveCount(0);
 });
}

test('system does not guess the running build when metadata is missing',async({page,baseURL})=>{
 await fixture(page,baseURL,{build:null,version:null});
 await page.goto('/#/system/status');
 await expect(exact(page,'Beacon version: Not recorded')).toBeVisible();
 await expect(exact(page,'Build revision: Not recorded')).toBeVisible();
 await expect(page.getByRole('link',{name:/^About Beacon:/})).toBeVisible();
});

for(const width of [1512,390,320])test('all advisory history is grouped by vendor at '+width+'px',async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 const history={fortinet_history_enabled:true,fortinet_history_years:3,
  fortinet_history:{latest:{status:'PENDING',history_cutoff:'2024-01-01',discovered_ids:216,pending:12,
   confirmed:204,failed:0,recorded_at:latest}}};
 const ciscoRun=run('PENDING',latest,{pending_count:464,attempted:20,imported:11});
 const source={fortinet:sources.fortinet,cisco:{...value(ciscoRun,null),history:{mode:'combined',enabled:true,years:3,latest:ciscoRun}}};
 await fixture(page,baseURL,{source,history});
 await page.goto('/#/system');
 const grid=table(page,'Advisory sources');
 await expect(grid.getByRole('row').filter({hasText:'Fortinet PSIRT feed'})).toContainText('12 pending');
 await expect(grid.getByRole('row').filter({hasText:'Cisco PSIRT change index'})).toContainText('464 pending (combined)');
 await expect(page.getByLabel('Advisory sync summary')).toContainText('Syncing');
 await grid.getByRole('button',{name:'History details for Fortinet'}).press('Enter');
 const panel=grid.locator('.row-detail-panel');
 await expect(panel).toContainText('From 2024-01-01');
 await expect(panel).toContainText('216');
 await expect(panel).toContainText('204');
 await panel.screenshot({path:info.outputPath('fortinet-backfill-progress.png'),animations:'disabled'});
 await grid.getByRole('button',{name:'History details for Fortinet'}).press('Enter');
 await grid.getByRole('button',{name:'History details for Cisco'}).click();
 await expect(panel).toContainText('New and historical documents share one sync queue.');
 await expect(panel).toContainText('464');
 await expect(panel).toContainText('20');
 await panel.screenshot({path:info.outputPath('cisco-backfill-progress.png'),animations:'disabled'});
 await grid.getByRole('button',{name:'History details for Cisco'}).click();
 await page.evaluate(()=>scrollTo(0,0));
 await page.screenshot({path:info.outputPath('advisory-source-page.png'),animations:'disabled',fullPage:true});
 await fit(page,width);
 await tab(page,'Sources').press('ArrowRight');
 await expect(table(page,'Sync history')).toBeVisible();
 await tab(page,'Sources').click();
 await expect(grid).toBeVisible();

 await page.unrouteAll();
 history.fortinet_history_enabled=false;
 await fixture(page,baseURL,{source,history});
 await page.reload();
 await expect(grid.getByRole('row').filter({hasText:'Fortinet PSIRT feed'})).toContainText('Disabled');
 await grid.getByRole('button',{name:'History details for Fortinet'}).click();
 await expect(panel).toContainText('Importing older advisories is off.');
 await expect(panel).not.toContainText('204');
});

for(const width of [1512,390,320])test('Advisories sync details use local ISO-style timestamps at '+width+'px',async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 await fixture(page,baseURL);
 await page.goto('/#/advisories');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const details=button(page,'Sync details');
 if(width===1512)await details.press('Enter');else await details.click();
 const fortinet=page.getByRole('region',{name:'Fortinet source'});
 await expect(fortinet).toContainText('Last successful sync: 2026-12-12 07:50:37');
 const cisco=page.getByRole('region',{name:'Cisco source'});
 await expect(cisco).toContainText('Some advisories couldn’t be updated at 2026-12-12 07:50:37.');
 await expect(cisco).toContainText('Last successful sync: not recorded');
 await fit(page,width);
 await capture(page,testInfo,'advisory-sync-timestamps');
});

for(const width of [1512,390,320])test('audit login has one user ID and no empty details title at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 await fixture(page,baseURL);
 const id='00000000-aaaa-bbbb-cccc-000000000001',event='00000000-aaaa-bbbb-cccc-000000000002';
 await page.route(/\/api\/audit\?/,route=>route.fulfill({json:{items:[{
  id:event,actor_id:id,object_id:id,action:'LOGIN_SUCCEEDED',actor_label:'Synthetic Microsoft user',
  record_type:'Session',created_at:latest,
 }],has_more:false}}));
 await page.goto('/#/system/audit');
 const audit=table(page,'Audit events');
 await expect(audit.getByText('Account',{exact:true})).toBeVisible();
 const expand=audit.getByRole('button',{name:/Details for Signed in/});
 await (width===1512?expand.press('Enter'):expand.click());
 const panel=audit.locator('.row-detail-panel');
 await expect(panel.getByText('No additional event details recorded.')).toBeVisible();
 await expect(panel.getByRole('heading',{name:'Event details',exact:true})).toHaveCount(0);
 await expect(panel.getByText('User ID',{exact:true})).toBeVisible();
 await expect(panel.getByText(id,{exact:true})).toHaveCount(1);
 await expect(panel.getByText(event,{exact:true})).toBeVisible();
 await expect(panel.getByText('Affected record ID',{exact:true})).toHaveCount(0);
 await fit(page,width);
 await panel.screenshot({path:info.outputPath('login-details.png'),animations:'disabled'});
 await expand.press('Enter');await expect(panel).toHaveCount(0);
});

for(const width of [1512,1280,390,320])test('Audit column headers stay visible with one page scroll at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width>=1065?720:844});
 await fixture(page,baseURL);
 await page.route(/\/api\/audit\?/,route=>route.fulfill({json:{items:Array.from({length:50},(_,i)=>({
  id:'audit-sticky-'+i,actor_id:'fixture-actor',object_id:'fixture-actor',action:'LOGIN_SUCCEEDED',
  actor_label:'Synthetic user',record_type:'Session',created_at:latest,
 })),has_more:false}}));
 await page.goto('/#/system/audit');
 const region=page.getByRole('region',{name:'Audit events table'});
 const head=region.locator('thead');
 await expect(head).toBeVisible();
 await expect(region).toHaveAttribute('data-page-sticky','true');
 await region.evaluate(el=>window.scrollTo(0,el.getBoundingClientRect().top+window.scrollY+300));
 await expect.poll(()=>head.evaluate(el=>el.getBoundingClientRect().top)).toBeCloseTo(48,0);
 expect(await region.evaluate(el=>[el.scrollTop,el.scrollHeight-el.clientHeight])).toEqual([0,0]);
 await page.screenshot({path:info.outputPath('audit-sticky.png'),animations:'disabled'});
 await fit(page,width);
});

for(const width of [1512,390,320])test('security audit events are readable without false identity at '+width+'px',async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 await fixture(page,baseURL);
 const id='00000000-aaaa-bbbb-cccc-000000000001',anonymous='00000000-0000-0000-0000-000000000000';
 await page.route(/\/api\/audit\?/,route=>route.fulfill({json:{items:[{
  id:'00000000-aaaa-bbbb-cccc-000000000002',actor_id:anonymous,object_id:anonymous,action:'LOGIN_FAILED',
  actor_label:'Not signed in',record_type:'Local sign-in',reason:'Local sign-in was rejected.',created_at:latest,
 },{
  id:'00000000-aaaa-bbbb-cccc-000000000003',actor_id:id,object_id:'00000000-aaaa-bbbb-cccc-000000000004',
  action:'SMTP_SETTINGS_CHANGED',actor_label:'operator',record_type:'SMTP configuration',created_at:latest,
 }],has_more:false}}));
 await page.goto('/#/system/audit');
 const audit=table(page,'Audit events');
 await expect(audit.getByText('Not signed in',{exact:true})).toBeVisible();
 await expect(audit.getByText('SMTP settings changed',{exact:true})).toBeVisible();
 await expect(audit.getByText('SMTP configuration',{exact:true})).toBeVisible();
 const expand=audit.getByRole('button',{name:/Details for Sign-in failed/});
 await (width===1512?expand.press('Enter'):expand.click());
 const panel=audit.locator('.row-detail-panel');
 await expect(panel.getByText('Local sign-in was rejected.')).toBeVisible();
 await expect(panel.getByText(anonymous,{exact:true})).toHaveCount(0);
 await expect(panel.getByText('User ID',{exact:true})).toHaveCount(0);
 await fit(page,width);
 await capture(page,info,'security-audit-events');
});

test('version lookup failure does not hide source status or invent a version',async({page,baseURL})=>{
 await fixture(page,baseURL,{aboutError:true});
 await page.goto('/#/system/status');
 await expect(exact(page,'Version information unavailable')).toBeVisible();
 await expect(table(page,'Advisory sources')).toBeVisible();
 await expect(exact(page,revision.slice(0,12))).toHaveCount(0);
 await expect(page.getByRole('link',{name:/^About Beacon:/})).toBeVisible();
});
test('system status version is independent of source permissions',async({page,baseURL})=>{
 await fixture(page,baseURL,{source:'denied'});
 await page.goto('/#/system/status');
 await expect(exact(page,'Beacon v9.8.7')).toBeVisible();
 await page.getByRole('link',{name:/^About Beacon:/}).press('Enter');
 await expect(page.getByRole('heading',{name:'About Beacon',level:1})).toBeVisible();
 await expect(exact(page,revision)).toBeVisible();
});

test('long version wraps without obscuring build details or status',async({page,baseURL},info)=>{
 await page.setViewportSize({width:320,height:844});
 const version='9.8.7+'+'a'.repeat(65);
 await fixture(page,baseURL,{version});
 await page.goto('/#/system/status');
 await expect(exact(page,'Beacon v'+version)).toBeVisible();
 await expect(exact(page,revision.slice(0,12))).toBeVisible();
 await fit(page,320);
 await capture(page,info,'long-version');
});

for(const width of [1920,1512,1065,390,320])test('audit bulk disclosure and first header have distinct targets at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 await fixture(page,baseURL);
 await page.goto('/#/system/audit');
 const audit=table(page,'Audit events');
 const bulk=audit.getByRole('button',{name:'Expand all',exact:true});
 await expect(bulk).toBeVisible();
 const firstRow=audit.getByRole('button',{name:/Details for /}).first();
 const time=audit.locator('th.beacon-column-time .cds--table-sort');
 const metrics=()=>bulk.evaluate(btn=>{
  const head=btn.closest('th'),next=head.nextElementSibling,row=head.closest('table').querySelector('tbody td.cds--table-expand'),rowSvg=row.querySelector('svg');
  const box=el=>{const b=el.getBoundingClientRect();return {left:b.left,right:b.right,center:b.left+b.width/2,width:b.width};};
  return {button:box(btn),head:box(head),next:box(next),row:box(row),rowIcon:box(rowSvg),headerIcon:box(btn.querySelector('svg'))};
 });
 const m=await metrics();
 expect(m.button.right).toBeLessThanOrEqual(m.head.right+0.5);
 expect(m.button.left).toBeGreaterThanOrEqual(m.head.left-0.5);
 expect(m.button.right).toBeLessThanOrEqual(m.next.left+0.5);
 expect(Math.abs(m.rowIcon.center-m.headerIcon.center)).toBeLessThan(1);
 if(width>=1065){
  await expect(time).toBeVisible();
  await time.press('Enter');
  await expect(time).toBeFocused();
 }
 await bulk.press('Enter');
 const collapse=audit.getByRole('button',{name:'Collapse all',exact:true});
 await expect(collapse).toBeFocused();
 await collapse.press('Space');
 await expect(bulk).toBeFocused();
 await firstRow.press('Enter');
 await expect(firstRow).toBeFocused();
 await firstRow.press('Enter');
 await expect(bulk).toBeVisible();
 await page.screenshot({path:info.outputPath('audit-header.png'),animations:'disabled'});
 await fit(page,width);
});
