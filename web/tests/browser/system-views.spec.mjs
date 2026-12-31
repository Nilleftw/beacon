import {expect,test} from '@playwright/test';
import fs from 'node:fs/promises';
import {createRequire} from 'node:module';
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}
async function scan(page,info,label){if(!ace)return;const report=await ace.scan(page,label);await fs.writeFile(info.outputPath(label+'.native.json'),JSON.stringify(report));console.log('ACE',label,JSON.stringify(report.summary.counts));}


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
const historyFilter=page=>page.getByRole('combobox',{name:'Source',exact:true});
async function selectHistorySource(page,name,keyboard=false){
 const filter=historyFilter(page);
 if(keyboard)await filter.press('ArrowDown');else await filter.click();
 await expect(filter).toHaveAttribute('aria-expanded','true');
 const option=page.getByRole('option',{name,exact:true});
 if(keyboard){
  const options=page.getByRole('option');
  const index=(await options.allTextContents()).findIndex(label=>label.trim()===name);
  expect(index).toBeGreaterThanOrEqual(0);
  await filter.press('Home');
  for(let i=0;i<index;i++)await filter.press('ArrowDown');
  await filter.press('Enter');
 }
 else await option.click();
 await expect(filter).toContainText(name);
}

async function fixture(page,baseURL,{source=sources,audit='full',identity=true,build=revision,version='9.8.7',aboutError=false,history={},historyRuns=null}={}){
 const origin=new URL(baseURL).origin;
 let authenticated=true,logout=0;
 const auditRequests=[],historyRequests=[];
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
   case '/api/sources/sync-history':{
    historyRequests.push(Object.fromEntries(url.searchParams));
    if(source==='denied')return route.fulfill({status:403,json:{}});
    // Independent synthetic ingestion observations, not the live implementation's
    // old latest-attempt/last-success projection.
    const all=historyRuns??Object.entries(source).flatMap(([vendor,entry])=>{
     const list=[];
     if(entry.latest_run)list.push({...entry.latest_run,id:vendor+'-latest',vendor,kind:'current'});
     if(entry.last_complete_sync&&entry.last_complete_sync!==entry.latest_run?.completed_at)list.push({
      id:vendor+'-older',vendor,kind:'current',status:'COMPLETE',completed_at:entry.last_complete_sync,
     });
     if(entry.history?.mode==='separate'&&entry.history.latest?.recorded_at)list.push({
      ...entry.history.latest,id:vendor+'-history',vendor,kind:'history',completed_at:entry.history.latest.recorded_at,
     });
     return list;
    }).sort((a,b)=>Date.parse(b.completed_at)-Date.parse(a.completed_at));
    const vendor=url.searchParams.get('vendor'),limit=Number(url.searchParams.get('limit')??25),offset=Number(url.searchParams.get('offset')??0);
    const filtered=vendor?all.filter(row=>row.vendor===vendor):all;
    return route.fulfill({json:{items:filtered.slice(offset,offset+limit),total:filtered.length}});
   }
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
 return {auditRequests,historyRequests,logouts:()=>logout};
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
  await expect(exact(page,'Build revision: '+revision.slice(0,12))).toHaveCount(0);
  await expect(page.locator('[title="'+revision+'"]')).toHaveCount(0);
  await expect(page.locator('#main-content')).toBeFocused();
  const health=table(page,'Advisory sources');
  await expect(health.getByRole('row').filter({hasText:'Fortinet'})).toContainText('OK');
  const cisco=health.getByRole('row').filter({hasText:'Cisco'});
  await expect(cisco).toContainText('Partial');
  await expect(cisco).toContainText('—');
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
  await expect(history).toContainText('OK');
  await expect(history).toContainText('39');
 await expect(history).toContainText('2026-12-12 07:50:37');
  await expect(rows(page,'Sync history')).toHaveCount(2);
  await expect(historyFilter(page)).toContainText('All sources');
  await selectHistorySource(page,'Cisco');
  await expect(rows(page,'Sync history')).toHaveCount(1);
  await expect(history).not.toContainText('Fortinet');
  expect(api.historyRequests.at(-1)).toMatchObject({vendor:'cisco',offset:'0',limit:'25'});
  await selectHistorySource(page,'All sources');
  await expect(rows(page,'Sync history')).toHaveCount(2);
  await expect(history.getByRole('button',{name:'Expand all',exact:true})).toBeVisible();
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
  await expect(audit.getByRole('region',{name:'Technical details',exact:true})).toHaveCount(0);
  await expect(audit.getByRole('button',{name:'Copy event reference',exact:true})).toHaveCount(25);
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
  await expect(audit).not.toContainText(auditEvents[0].actor_id);
  await expect(audit).not.toContainText('fixture-record-0');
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
  await expect(button(account,'About Beacon')).toHaveCount(0);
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
 await expect(table(page,'Sync history')).toContainText('2026-12-12 07:30:00');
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
 await expect(table(page,'Advisory sources').getByText('—',{exact:true}).first()).toBeVisible();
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

for(const width of [1512,390])test('source rows show actionable failures and notification delivery retains failure discovery at '+width+'px',async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const api=await fixture(page,baseURL,{source:{fortinet:value(run('COMPLETE',old),old),cisco:value(run('FAILED'),recent)}});
 const requests=[];
 const olderFailure={id:'old-failure',asset_hostname:'synthetic-device.example.test',status:'FAILED',
  event_type:'NEW_AFFECTED',created_at:'2026-10-10T12:15:00Z',attempts:5};
 await page.route(/\/api\/notifications\?/,route=>{
  const params=new URL(route.request().url()).searchParams;
  requests.push(params);
  return route.fulfill({json:{items:[olderFailure],has_more:false}});
 });
 await page.goto('/#/system');
 const grid=table(page,'Advisory sources');
 await expect(grid.getByRole('row').filter({hasText:'Fortinet'})).toContainText('Sync overdue');
 await expect(grid.getByRole('row').filter({hasText:'Cisco'})).toContainText('Failure reason not recorded');
 await expect(page.getByRole('region',{name:'Issues',exact:true})).toHaveCount(0);
 await expect(page.getByLabel('Advisory sync summary')).toHaveCount(0);
 await grid.getByRole('button',{name:'History details for Cisco'}).press('Enter');
 await fit(page,width);
 await capture(page,testInfo,'system-issues');
 if(width===1512)await scan(page,testInfo,'system-issues');
 const action=grid.getByRole('link',{name:'View sync history',exact:true});
 await expect(action).toHaveCount(1);
 await action.press('Enter');
 await expect(tab(page,'Sync history')).toBeFocused();
 const history=table(page,'Sync history');
 await expect(history).toBeVisible();
 await expect(history).not.toContainText('Fortinet');
 expect(api.historyRequests.at(-1).vendor).toBe('cisco');
 await expect(historyFilter(page)).toContainText('Cisco');
 await selectHistorySource(page,'All sources',true);
 await expect(history).toContainText('Fortinet');
 await capture(page,testInfo,'system-issues-history');
 if(width===1512)await scan(page,testInfo,'system-issues-history');
 await tab(page,'Notification delivery').click();
 await expect(page.getByText('Notification delivery failed',{exact:true})).toBeVisible();
 await expect(table(page,'Notification delivery')).toContainText('synthetic-device.example.test');
 expect(requests.some(p=>p.get('status')==='FAILED'&&p.get('limit')==='1'&&!p.has('time_from'))).toBe(true);
});

for(const width of [1512,320])test('delivery empty state has no duplicate count or false failure '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 await fixture(page,baseURL,{source:{fortinet:value(run('COMPLETE'),latest),cisco:value(run('COMPLETE'),latest)}});
 await page.route(/\/api\/notifications\?/,route=>route.fulfill({json:{items:[],has_more:false}}));
 await page.goto('/#/system');
 await tab(page,'Notification delivery').click();
 await expect(exact(page,'No notification deliveries recorded.')).toBeVisible();
 await expect(table(page,'Notification delivery')).toHaveCount(0);
 await expect(page.getByRole('searchbox',{name:'Search notification delivery'})).toHaveCount(0);
 await expect(exact(page,'0 deliveries')).toHaveCount(0);
 await expect(page.getByRole('status',{name:'Notification delivery result count'})).toHaveCount(0);
 await fit(page,width);
 await capture(page,info,'delivery-empty-dark');
 if(width===1512)await scan(page,info,'delivery-empty');
 await button(page,'Light mode').click();
 await capture(page,info,'delivery-empty-light');
 await expect(page.getByText('Notification delivery failed',{exact:true})).toHaveCount(0);
 await page.route(/\/api\/notifications\?/,route=>route.fulfill({status:403,json:{}}));
 await page.reload();
 await tab(page,'Notification delivery').click();
 await expect(page.getByText('Your account cannot view notification delivery.',{exact:true})).toBeVisible();
 await expect(page.getByText('Notification delivery failed',{exact:true})).toHaveCount(0);
});

for(const width of [1512,1065,390,320]){
 test('audit groups recorded details and delivery retains aligned disclosure at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width>=1065?982:844});
  await fixture(page,baseURL);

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
  for(const name of ['Actor ID','Affected record ID','Audit event ID'])await expect(auditPanel.getByText(name,{exact:true})).toHaveCount(0);
  const reference=auditPanel.getByRole('button',{name:'Copy event reference',exact:true});
  await expect(reference).toBeVisible();
  if(width===1512){
   await page.context().grantPermissions(['clipboard-read','clipboard-write']);
   await reference.press('Enter');
   expect(await page.evaluate(()=>navigator.clipboard.readText())).toContain('Audit event ID: audit-0');
   expect(await page.evaluate(()=>navigator.clipboard.readText())).toContain('Actor ID: '+auditEvents[0].actor_id);
  }
  await fit(page,width);
  await auditPanel.screenshot({path:testInfo.outputPath('audit-activity.png')});
  await auditExpand.press('Enter');
  await expect(auditPanel).toHaveCount(0);
  await page.goto('/#/system');
  await tab(page,'Notification delivery').click();
  const deliveries=table(page,'Notification delivery');
  const deliveryCount=page.getByRole('status',{name:'Notification delivery result count'});
  await expect(deliveryCount).toHaveText('2 deliveries');
  const diagnostics=deliveries.getByRole('button',{name:/Diagnostics for synthetic-very-long-distribution-edge-router/});
  await diagnostics.click();
  const deliveryPanel=deliveries.locator('.row-detail-panel');
  await expect(deliveryPanel.getByText('Failed',{exact:true})).toBeVisible();
  await expect(deliveryPanel.getByText('Synthetic error',{exact:true})).toBeVisible();
  await expect(deliveryPanel.getByText('Delivery ID',{exact:true})).toHaveCount(0);
  await expect(deliveryPanel.getByRole('button',{name:'Copy delivery reference'})).toBeVisible();
  const headingBounds=await deliveryPanel.locator('.row-detail-heading').boundingBox();
  const copyBounds=await deliveryPanel.getByRole('button',{name:'Copy delivery reference'}).boundingBox();
  expect(Math.abs(headingBounds.x-copyBounds.x)).toBeLessThan(2);
  expect(copyBounds.y).toBeGreaterThan(headingBounds.y+headingBounds.height);
  await fit(page,width);
  await deliveryPanel.screenshot({path:testInfo.outputPath('delivery-diagnostics.png')});
  await diagnostics.click();
  await expect(deliveryPanel).toHaveCount(0);
  const trigger=button(page,'Filter Delivery');
  const deliveryFilter=page.getByRole('dialog',{name:'Filter Delivery'});
  await trigger.click();
  await deliveryFilter.getByRole('checkbox',{name:'Sent',exact:true}).press('Space');
  await expect(rows(page,'Notification delivery')).toHaveCount(1);
  await expect(deliveryCount).toHaveText('1 matching delivery (2 total)');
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
 await expect(exact(page,'Build revision: Not recorded')).toHaveCount(0);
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
 await expect(grid.getByRole('row').filter({hasText:'Fortinet'})).toContainText('OK');
 await expect(grid.getByRole('row').filter({hasText:'Cisco'})).toContainText('464 pending');
 await grid.getByRole('button',{name:'History details for Fortinet'}).press('Enter');
 const panel=grid.locator('.source-history-details').filter({visible:true});
 await grid.getByRole('button',{name:'Coverage and catalog'}).click();
 await expect(panel).toContainText('From 2024-01-01');
 await expect(panel).toContainText('216');
 await expect(panel).toContainText('204');
 await panel.screenshot({path:info.outputPath('fortinet-backfill-progress.png'),animations:'disabled'});
 await grid.getByRole('button',{name:'History details for Fortinet'}).press('Enter');
 await grid.getByRole('button',{name:'History details for Cisco'}).click();
 await grid.getByRole('button',{name:'Coverage and catalog'}).click();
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
 await grid.getByRole('button',{name:'History details for Fortinet'}).click();
 await grid.getByRole('button',{name:'Coverage and catalog'}).click();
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
 await expect(page.getByText('Beacon checks each source for new and updated advisories.',{exact:true})).toHaveCount(0);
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
 await expect(panel.getByText('User ID',{exact:true})).toHaveCount(0);
 await expect(panel.getByText(id,{exact:true})).toHaveCount(0);
 await expect(panel.getByText(event,{exact:true})).toHaveCount(0);
 await expect(panel.getByRole('button',{name:'Copy event reference'})).toBeVisible();
 if(width===1512){await page.context().grantPermissions(['clipboard-read','clipboard-write']);await panel.getByRole('button',{name:'Copy event reference'}).press('Enter');expect(await page.evaluate(()=>navigator.clipboard.readText())).toBe('User ID: '+id+'\nAudit event ID: '+event);}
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
 await expect(exact(page,revision)).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Copy version information'})).toBeVisible();
});

test('long version wraps without obscuring build details or status',async({page,baseURL},info)=>{
 await page.setViewportSize({width:320,height:844});
 const version='9.8.7+'+'a'.repeat(65);
 await fixture(page,baseURL,{version});
 await page.goto('/#/system/status');
 await expect(exact(page,'Beacon v'+version)).toBeVisible();
 await expect(exact(page,revision.slice(0,12))).toHaveCount(0);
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
 await expect(audit.getByRole('region',{name:'Technical details',exact:true})).toHaveCount(0);
 await expect(audit.getByRole('button',{name:'Copy event reference',exact:true})).toHaveCount(await audit.locator('tbody tr[data-parent-row=true]').count());
 await collapse.press('Space');
 await expect(bulk).toBeFocused();
 await firstRow.press('Enter');
 await expect(firstRow).toBeFocused();
 await firstRow.press('Enter');
 await expect(bulk).toBeVisible();
 await page.screenshot({path:info.outputPath('audit-header.png'),animations:'disabled'});
 await fit(page,width);
});

for(const width of [1512,390,320])test('sync diagnostics remain actionable without revealing private details at '+width+'px',async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const fortinet={...value(run('COMPLETE'),latest),history:{mode:'separate',enabled:true,latest:{
  status:'FAILED',recorded_at:latest,checked:0,confirmed:0,failed:1,pending:42,automatic_retry:true,
  failure_details:[{category:'NETWORK_REQUEST'}],
 }}};
 const cisco=value(run('FAILED',recent,{attempted:1,imported:0,failure_count:1,pending_count:1,
  failure_details:[{category:'CHECKSUM_MISMATCH',advisory_id:'cisco-sa-synthetic-checksum-mismatch'}],
  retry_interval_seconds:1800,
 }),old);
 await fixture(page,baseURL,{source:{fortinet,cisco}});
 await page.goto('/#/system');
 const grid=table(page,'Advisory sources');
 await expect(grid.getByRole('row').filter({hasText:'Fortinet'})).toContainText('History: Network request failed');
 await expect(grid.getByRole('row').filter({hasText:'Cisco'})).toContainText('Checksum mismatch');
 await expect(grid.getByText('cisco-sa-synthetic-checksum-mismatch',{exact:true})).toHaveCount(0);
 await grid.getByRole('button',{name:'History details for Cisco'}).press('Enter');
 await expect(grid.getByText('cisco-sa-synthetic-checksum-mismatch',{exact:true})).toBeVisible();
 await expect(grid.getByText('Published SHA-512 does not match the file.',{exact:true})).toBeVisible();
 await expect(grid.getByText('Automatic retry every 30 minutes',{exact:true})).toBeVisible();
 await expect(grid.getByText('1 advisory not imported',{exact:true})).toBeVisible();
 if(width===1512){
  const first=await grid.getByText('Rejected advisory',{exact:true}).boundingBox();
  const link=await grid.getByRole('link',{name:'View sync history',exact:true}).boundingBox();
  expect(Math.abs(first.x-link.x)).toBeLessThanOrEqual(1);
 }
 await fit(page,width);
 await capture(page,testInfo,'diagnostic-issues');
 if(width===1512)await scan(page,testInfo,'diagnostic-issues');
 await grid.getByRole('link',{name:'View sync history',exact:true}).press('Enter');
 await expect(tab(page,'Sync history')).toBeFocused();
 const history=table(page,'Sync history');
 await expect(history.getByText('Checksum mismatch',{exact:true})).toBeVisible();
 await history.getByRole('button',{name:/Details for Cisco at /}).first().press('Enter');
 await expect(history.getByText('cisco-sa-synthetic-checksum-mismatch',{exact:true})).toBeVisible();
 await expect(history.getByRole('row').filter({hasText:'2026-12-11 07:00:00'})).not.toContainText('Checksum mismatch');
 await fit(page,width);
 await capture(page,testInfo,'diagnostic-history');
 if(width===1512)await scan(page,testInfo,'diagnostic-history');
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await fit(page,width);
 await capture(page,testInfo,'diagnostic-history-light');
});

test('recorded history source scope and real server pagination including direct link',async({page,baseURL},info)=>{
 await page.setViewportSize({width:1512,height:982});
 const historyRuns=Array.from({length:56},(_,i)=>({...run(i%3?'FAILED':'COMPLETE',
  new Date(Date.parse(latest)-i*1800*1000).toISOString(),{attempted:1,imported:i%3?0:1,failure_count:i%3?1:0}),
  id:'run-'+i,vendor:i<52?'cisco':'fortinet',kind:'current'}));
 const api=await fixture(page,baseURL,{historyRuns});
 await page.goto('/#/system/sync-history/cisco');
 await expect(tab(page,'Sync history')).toHaveAttribute('aria-selected','true');
 await expect(historyFilter(page)).toContainText('Cisco');
 const history=table(page,'Sync history');
 await expect(rows(page,'Sync history')).toHaveCount(25);
 await expect(history).not.toContainText('Fortinet');
 const pager=page.getByLabel('Sync history pagination');
 await pager.getByRole('button',{name:'Next page'}).press('Enter');
 await expect(rows(page,'Sync history')).toHaveCount(25);
 expect(api.historyRequests.at(-1)).toMatchObject({vendor:'cisco',limit:'25',offset:'25'});
 await expect(pager.getByRole('button',{name:'Next page'})).toBeFocused();
 await pager.getByRole('button',{name:'Next page'}).press('Enter');
 await expect(rows(page,'Sync history')).toHaveCount(2);
 expect(api.historyRequests.at(-1)).toMatchObject({vendor:'cisco',limit:'25',offset:'50'});
 await selectHistorySource(page,'All sources');
 await expect(rows(page,'Sync history')).toHaveCount(25);
 expect(api.historyRequests.at(-1)).toMatchObject({offset:'0',limit:'25'});
 expect(api.historyRequests.at(-1)).not.toHaveProperty('vendor');
 await expect(page).toHaveURL(/#\/system\/sync-history$/);
 await selectHistorySource(page,'Fortinet');
 await expect(rows(page,'Sync history')).toHaveCount(4);
 expect(api.historyRequests.at(-1)).toMatchObject({vendor:'fortinet',offset:'0',limit:'25'});
 await expect(history).not.toContainText('Cisco');
 await expect(page).toHaveURL(/#\/system\/sync-history\/fortinet$/);
 await page.reload();
 await expect(historyFilter(page)).toContainText('Fortinet');
 await expect(rows(page,'Sync history')).toHaveCount(4);
 await selectHistorySource(page,'Juniper');
 await expect(history).toHaveCount(0);
 await expect(page.getByText('No source runs have been recorded.',{exact:true})).toBeVisible();
 await expect(historyFilter(page)).toContainText('Juniper');
 await selectHistorySource(page,'All sources');
 await expect(rows(page,'Sync history')).toHaveCount(25);
 await fit(page,1512);
 await capture(page,info,'dense-recorded-history');
});

for(const width of [1512,320]){
 test('sync history source selector remains usable with all eleven options '+width,async({page,baseURL},info)=>{
  await page.setViewportSize({width,height:900});
  const api=await fixture(page,baseURL);
  await page.goto('/#/system/sync-history');
  const filter=historyFilter(page);
  await expect(filter).toContainText('All sources');
  await filter.click();
  const options=page.getByRole('option');
  await expect(options).toHaveText(['All sources','Cisco','CVE List V5','Fortinet','HPE / Aruba','Juniper','Microsoft','MikroTik','Netgate','Palo Alto Networks','Ubiquiti']);
  await page.screenshot({path:info.outputPath('source-select-open-dark.png'),animations:'disabled'});
  if(width===1512)await scan(page,info,'source-select-open');
  await filter.press('Escape');
  await expect(filter).toHaveAttribute('aria-expanded','false');
  await expect(filter).toBeFocused();
  await selectHistorySource(page,'Palo Alto Networks');
  await expect(page.getByText('No source runs have been recorded.',{exact:true})).toBeVisible();
  expect(api.historyRequests.at(-1)).toMatchObject({vendor:'palo_alto',offset:'0',limit:'25'});
  await fit(page,width);
  await button(page,'Light mode').click();
  await capture(page,info,'source-select-empty-light');
  await selectHistorySource(page,'All sources',true);
  await expect(rows(page,'Sync history')).toHaveCount(2);
  await fit(page,width);
 });
}
