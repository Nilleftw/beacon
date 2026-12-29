import {expect,test} from '@playwright/test';

const asset='a1000000-0000-4000-8000-000000000001';
const workspace='a2000000-0000-4000-8000-000000000001';
const key='CVE-2025-91001', secondKey='CVE-2025-91002', affectedKey='CVE-2025-91003';
const reviewReason='Missing monthly security update KB9999999 (fixed build 20348.200). Verify whether the component or role is installed';
const affectedReason='Missing monthly security update KB9999999 (fixed build 20348.200)';
const host='server-west-operations-domain-controller-very-long-hostname.example';
const update={asset_id:asset,workspace_id:workspace,workspace:'Synthetic customer',hostname:host,site:'Northern site',site_code:'LAB001',
 product:'Windows Server 2022 (Server Core installation)',track:'x64 LTSC',edition:'Datacenter',
 installed_build:'20348.100',kb:'KB9999999',fixed_build:'20348.200',affected:64,needs_review:19234,reassessment_pending:0};

for(const width of [1512,390,320])test('grouped Windows updates and exact Overview metrics at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const origin=new URL(baseURL).origin;
 let memberReads=0,writes=0;
 const catalog=[{vendor:'microsoft',advisory_id:key,title:'Synthetic Windows assessment',cves:[key],
  advisory_severity:'HIGH',published_date:'2025-03-11'}];
 await page.route('**/*',route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.origin!==origin)return route.abort();
  if(request.method()!=='GET'){writes++;return route.abort();}
  const items=(rows,extra={})=>route.fulfill({json:{items:rows,has_more:false,total:rows.length,...extra}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:workspace,name:update.workspace,can_record:false}]);
   case '/api/sites':return items([{id:'site-a',name:update.site,site_code:update.site_code}]);
   case '/api/msp/overview':return items([{workspace_id:workspace,workspace:update.workspace,site_id:'site-a',site:update.site,site_code:update.site_code}]);
   case '/api/findings':return items([{asset_id:asset,tenant_id:workspace,site_id:'site-a',hostname:host,vendor:'microsoft',vendor_advisory_id:key,
    product:'11923',version:update.installed_build,edition:update.edition,platform:update.track,match_state:'UNKNOWN',workflow_state:'NEW',
    reason:reviewReason,fix_kb:update.kb,fixed_build:update.fixed_build,windows_evidence:{statuses:['Known affected'],severity:['Important'],scores:[]}}]);
   case '/api/advisories':return items(catalog);
   case '/api/msp/advisory-status':return items([{vendor:'microsoft',advisory_id:key,open_decisions:19234,
    unresolved_assets:0,completed_decisions:0,verified_fixed_assets:0}]);
   case '/api/my-work':return items([],{total:999,needs_review:0});
   case '/api/server-updates':{
    expect(u.searchParams.get('area')).toBe('servers');
    if(u.searchParams.has('asset_id')){
     memberReads++;
     expect(u.searchParams.get('workspace_id')).toBe(workspace);
     if(u.searchParams.get('kb')==='unverified'){
      expect(u.searchParams.has('fixed_build')).toBe(false);
      return items([{cve:'CVE-2025-91004',status:'reassessment_pending',reason:'Recheck the installed build and current vendor evidence.',workflow_state:'RECHECK_PENDING'}],{total:14});
     }
     expect(u.searchParams.get('kb')).toBe('KB9999999');
     expect(u.searchParams.get('fixed_build')).toBe('20348.200');
     return items([{cve:key,status:'needs_review',reason:reviewReason,workflow_state:'NEW'},
      {cve:secondKey,status:'needs_review',reason:reviewReason,workflow_state:'NEW'},
      {cve:affectedKey,status:'affected',reason:affectedReason,workflow_state:'PLANNED'}],{total:19298});
    }
    return items(u.searchParams.get('search')==='no results'?[]:[update,{
     ...update,kb:null,fixed_build:null,affected:0,needs_review:0,reassessment_pending:14,
    }]);
   }
   default:return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
  }
 });
 await page.goto('/?area=servers#/');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const metric=page.locator('.overview-metric').filter({has:page.getByText(/^Work remaining$/)});
 const count=metric.locator('.overview-compact-trigger');
 await expect(count).toContainText('19.2K');
 await expect(page.locator('.overview-metric').filter({has:page.getByText(/^My work$/)}).locator('.overview-metric-value')).toHaveText('999');
 await expect(metric.locator('[role=tooltip]')).toHaveAttribute('aria-hidden','true');
 const priority=page.getByRole('table',{name:'Priority advisories',exact:true});
 if(width>=1065)await expect(priority.locator('[data-table-column="work"]')).toHaveText('19,234');
 else await expect(priority).toContainText('Work remaining: 19,234');
 await expect(priority.locator('.advisory-progress-visual')).toHaveText('0/19,234');
 await page.screenshot({path:info.outputPath('overview-compact-closed.png'),animations:'disabled'});
 if(width===1512){
  await count.hover();
  await expect(page.getByRole('tooltip',{name:'19,234'})).toBeVisible();
  await page.screenshot({path:info.outputPath('overview-compact-tooltip.png'),animations:'disabled'});
  await page.keyboard.press('Escape');
  await metric.getByRole('link').focus();
  await page.keyboard.press('Shift+Tab');
  await expect(count).toBeFocused();
  await expect(page.getByRole('tooltip',{name:'19,234'})).toBeVisible();
  await page.keyboard.press('Escape');
  await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await expect(priority.locator('[data-table-column="work"]')).toHaveText('19,234');
  await page.screenshot({path:info.outputPath('overview-large-count-light.png'),animations:'disabled'});
  await page.getByRole('button',{name:'Dark mode',exact:true}).click();
 }
 await page.getByRole('link',{name:'View server updates'}).click();
 const table=page.getByRole('table',{name:'Server update groups',exact:true});
 await expect(table.getByRole('link',{name:'KB9999999',exact:true})).toHaveAttribute('href','https://support.microsoft.com/help/9999999');
 await expect(table.getByRole('link',{name:'KB9999999',exact:true})).toHaveAttribute('target','_blank');
 await expect(table).toContainText('Fixed build 20348.200');
 if(width===1512)await expect(table.getByRole('columnheader',{name:'Fix',exact:true})).toBeVisible();
 else await expect(table.locator('.advisory-device-compact-facts dt').filter({hasText:/^Fix$/}).first()).toBeVisible();
 await expect(table).toContainText('LAB001');
 await expect(table).toContainText('No verified update');
 await expect(table).toContainText('19,234');
 await expect(table).toContainText('14 pending reassessment');
 expect(memberReads).toBe(0);
 if(width===1512){
  const finalHeader=await table.getByRole('columnheader',{name:'Needs review'}).boundingBox();
  expect(finalHeader.width).toBeGreaterThan(100);
  expect(finalHeader.height).toBeLessThan(88);
  expect(finalHeader.x+finalHeader.width).toBeLessThanOrEqual(width);
 }

 await page.screenshot({path:info.outputPath('server-update-groups.png'),animations:'disabled'});
 const expandAll=table.getByRole('button',{name:'Expand all',exact:true});
 const collapseAll=table.getByRole('button',{name:'Collapse all',exact:true});
 await expandAll.press('Enter');
 await expect(table.getByRole('region',{name:'CVE findings'})).toHaveCount(2);
 await expect(table.getByRole('link',{name:'CVE-2025-91004',exact:true})).toBeVisible();
 await expect(collapseAll).toBeFocused();
 expect(memberReads).toBe(2);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await collapseAll.press('Space');
 await expect(table.getByRole('region',{name:'CVE findings'})).toHaveCount(0);
 await expect(expandAll).toBeFocused();
 memberReads=0;
 const expand=table.getByRole('button',{name:'CVEs for '+host+', KB9999999',exact:true});
 if(width===1512){
  await expand.focus();
  await page.keyboard.press('Enter');
 }else await expand.click();
 const members=page.getByRole('list',{name:'Individual CVE findings',exact:true});
 const cve=members.getByRole('link',{name:key});
 await expect(cve).toBeVisible();
 await expect(cve).toHaveAttribute('href', '#/advisories/'+encodeURIComponent('microsoft:'+key)+'/server-updates/'+asset);
 await expect(members.getByText(reviewReason,{exact:true})).toHaveCount(1);
 await expect(members.getByText(affectedReason,{exact:true})).toHaveCount(1);
 await expect(members.getByRole('link',{name:secondKey,exact:true})).toBeVisible();
 await expect(members.getByRole('link',{name:affectedKey,exact:true})).toBeVisible();
 await expect(table.getByRole('region',{name:'Next step'})).toContainText('Install the listed update');
 await expect(table.getByRole('heading',{name:'Next step'})).toHaveCSS('font-size','20px');
 await expect(table.getByRole('region',{name:'Next step'})).toContainText('verify whether the affected component or role is installed');
 expect(memberReads).toBe(1);
 if(width!==1512)await members.scrollIntoViewIfNeeded();
 await page.screenshot({path:info.outputPath('server-update-cves.png'),animations:'disabled'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await cve.press('Enter');
 await expect(page.getByRole('link',{name:'Back to Server updates'})).toBeVisible();
 const details=page.getByRole('button',{name:'Details for '+host,exact:true});
 if(width===1512)await details.press('Enter');else await details.click();
 const findingNext=page.getByRole('region',{name:'Next step'});
 await expect(findingNext.getByRole('link',{name:'KB9999999',exact:true})).toHaveAttribute('href','https://support.microsoft.com/help/9999999');
 await expect(findingNext.getByRole('heading',{name:'Next step'})).toHaveCSS('font-size','20px');
 await expect(findingNext.getByRole('link',{name:'KB9999999',exact:true})).toHaveCSS('font-size','16px');
 await expect(page.getByRole('heading',{name:'Assessment evidence'})).toHaveCSS('font-size','14px');
 await expect(findingNext).toContainText('Fixed build 20348.200');
 await expect(findingNext).toContainText('If affected, install');
 await page.screenshot({path:info.outputPath('server-finding-fix.png'),animations:'disabled'});
 await page.locator('.advisory-row-details').first().screenshot({path:info.outputPath('server-finding-panel.png'),animations:'disabled'});
 await page.getByRole('link',{name:'Back to Server updates'}).click();
 const unverified=table.getByRole('button',{name:'CVEs for '+host+', no verified update',exact:true});
 if(width===1512)await unverified.press('Enter');else await unverified.click();
 await expect(table.getByRole('region',{name:'Next step'})).toContainText('Wait for reassessment.');
 await expect(table.getByRole('region',{name:'Next step'}).getByRole('link')).toHaveCount(0);
 await expect(table.getByRole('link',{name:'CVE-2025-91004',exact:true})).toBeVisible();
 if(width!==1512)await table.getByRole('link',{name:'CVE-2025-91004',exact:true}).scrollIntoViewIfNeeded();
 await page.screenshot({path:info.outputPath('server-update-unverified.png'),animations:'disabled'});
 await page.getByRole('searchbox',{name:'Search server, customer, product, build or KB'}).fill('no results');
 await expect(page.getByText('No server updates match this search.')).toBeVisible();
 await page.goto('/?area=servers#/advisories');
 const advisories=page.getByRole('table',{name:'Advisories',exact:true});
 await expect(advisories.locator('.advisory-remaining-positive')).toHaveText('19,234');
 await expect(advisories.locator('.advisory-progress-visual')).toHaveText('0/19,234');
 await page.screenshot({path:info.outputPath('advisory-large-count.png'),animations:'disabled'});
 expect(writes).toBe(0);
});

for(const width of [1512,390,320])test('WinRE fix is visibly distinct from the installed OS at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const origin=new URL(baseURL).origin;
 const winre={...update,installed_build:'20348.6016',kb:'KB5046399',fixed_build:'20348.2751',fix_kind:'winre',
  affected:0,needs_review:1};
 const reason='WinRE update KB5046399 (fixed WinRE build 20348.2751). Verify the installed WinRE version separately from the OS build';
 await page.route('**/*',route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.origin!==origin||request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:workspace,name:update.workspace,can_record:false}]);
   case '/api/sites':return items([{id:'site-a',name:update.site,site_code:update.site_code}]);
   case '/api/msp/overview':return items([{workspace_id:workspace,workspace:update.workspace,site_id:'site-a',site:update.site,site_code:update.site_code}]);
   case '/api/findings':return items([{asset_id:asset,tenant_id:workspace,site_id:'site-a',hostname:host,vendor:'microsoft',vendor_advisory_id:key,
    product:'11923',version:winre.installed_build,edition:winre.edition,platform:winre.track,match_state:'UNKNOWN',workflow_state:'NEW',
    reason,component_fix:{kind:'winre',kb:winre.kb,fixed_build:winre.fixed_build},windows_evidence:{statuses:['Known affected'],severity:['Important'],scores:[]}}]);
   case '/api/advisories':return items([{vendor:'microsoft',advisory_id:key,title:'Synthetic WinRE assessment',cves:[key],
     advisory_severity:'HIGH',published_date:'2025-03-11'}]);
   case '/api/msp/advisory-status':return items([{vendor:'microsoft',advisory_id:key,open_decisions:0,
    unresolved_assets:1,completed_decisions:0,verified_fixed_assets:0}]);
   case '/api/server-updates':
    if(u.searchParams.has('asset_id')){
     expect(u.searchParams.get('kb')).toBe(winre.kb);
     expect(u.searchParams.get('fixed_build')).toBe(winre.fixed_build);
     return items([{cve:key,status:'needs_review',reason,workflow_state:'NEW'}]);
    }
    return items([winre]);
   default:return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
  }
 });
 await page.goto('/?area=servers#/server-updates');
 const table=page.getByRole('table',{name:'Server update groups',exact:true});
 await expect(table.getByRole('link',{name:winre.kb})).toHaveAttribute('href','https://support.microsoft.com/help/5046399');
 await expect(table).toContainText('Fixed WinRE build 20348.2751');
 await expect(table).toContainText('20348.6016');
 const expand=table.getByRole('button',{name:'CVEs for '+host+', '+winre.kb});
 if(width===1512)await expand.press('Enter');else await expand.click();
 await expect(table.getByRole('region',{name:'Next step'})).toContainText('The OS build does not verify this fix.');
 const cve=table.getByRole('link',{name:key,exact:true});
 await expect(cve).toBeVisible();
 await page.screenshot({path:info.outputPath('winre-group.png'),animations:'disabled'});
 await cve.press('Enter');
 const details=page.getByRole('button',{name:'Details for '+host,exact:true});
 await details.click();
 const next=page.getByRole('region',{name:'Next step'});
 await expect(next.getByRole('link',{name:winre.kb})).toBeVisible();
 await expect(next).toContainText('Fixed WinRE build 20348.2751');
 await expect(next).toContainText('The OS build does not verify this fix.');
 await expect(next).not.toContainText('Record the installed build');
 await next.scrollIntoViewIfNeeded();
 await page.screenshot({path:info.outputPath('winre-advisory.png'),animations:'disabled'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

test('touch Overview reveals the exact count only on tap',async({browser,baseURL},info)=>{
 const page=await browser.newPage({viewport:{width:390,height:844},hasTouch:true,isMobile:true});
 const origin=new URL(baseURL).origin;
 await page.route('**/*',route=>{
  const u=new URL(route.request().url());
  if(u.origin!==origin)return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  if(u.pathname==='/api/msp/workspaces')return items([{id:workspace,name:'Synthetic'}]);
  if(u.pathname==='/api/advisories')return items([{vendor:'fortinet',advisory_id:'FG-IR-26-900',title:'Synthetic advisory'}]);
  if(u.pathname==='/api/msp/advisory-status')return items([{vendor:'fortinet',advisory_id:'FG-IR-26-900',open_decisions:1000,unresolved_assets:0}]);
  return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
 });
 await page.goto('/?area=network#/');
 const metric=page.locator('.overview-metric').filter({has:page.getByText(/^Work remaining$/)});
 await expect(metric.locator('.overview-compact-trigger')).toContainText('1K');
 const count=metric.locator('.overview-compact-trigger');
 const tooltip=metric.locator('[role=tooltip]');
 await expect(tooltip).toHaveAttribute('aria-hidden','true');
 await expect(metric.locator('.overview-exact-count')).toHaveCount(0);
 await page.screenshot({path:info.outputPath('overview-touch-closed.png'),animations:'disabled'});
 await count.tap();
 await expect(tooltip).toHaveAttribute('aria-hidden','false');
 await expect(tooltip).toBeVisible();
 await expect(tooltip).toHaveText('1,000');
 await expect(page).toHaveURL(/#\/$/);
 await page.screenshot({path:info.outputPath('overview-touch-open.png'),animations:'disabled'});
 await page.getByRole('heading',{name:'Overview',exact:true}).tap();
 await expect(tooltip).toHaveAttribute('aria-hidden','true');
 await expect(page.getByRole('link',{name:'View server updates'})).toHaveCount(0);
 await page.close();
});
