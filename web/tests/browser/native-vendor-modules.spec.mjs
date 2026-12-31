import {expect,test} from '@playwright/test';

const native=['fortinet','cisco','microsoft'];
const archive=['palo_alto','ubiquiti','juniper'];
const timestamp='2026-12-28T15:00:00Z';

for(const [width,operator,light=false] of [[1512,true],[1065,true],[390,true],[320,true],[320,false],[1512,true,true]]){
 test('six-vendor module settings at '+width+'px'+(light?' in Light Mode':operator?'':' as Viewer'),async({page},testInfo)=>{
  await page.setViewportSize({width,height:900});
  await page.clock.setFixedTime(new Date('2026-12-28T15:10:00Z'));
  let rows=[...native.map((vendor,i)=>({vendor,source_kind:'native',enabled:true,ready:true,available:null,retained:[600,1013,5254][i],deployment_available:true})),
   ...archive.map((vendor,i)=>({vendor,source_kind:'cvelist',enabled:false,ready:false,available:i===0?227:null,retained:i===0?227:0,catalog_state:'paused',deployment_available:true}))];
  rows=rows.map(row=>({...row,product_generation:0,selected_products:null,products:row.vendor==='cisco'?[{id:'asa',name:'Cisco ASA',catalog:true,catalog_kind:'firmware'},{id:'ios_xe',name:'Cisco IOS XE',catalog:true,catalog_kind:'firmware'},{id:'aireos',name:'Cisco AireOS',catalog:false,catalog_kind:'none'}]:row.vendor==='fortinet'?['FortiOS','FortiProxy','FortiManager','FortiManager Cloud','FortiAnalyzer','FortiAnalyzer Cloud','FortiAnalyzer-BigData','FortiAuthenticator','FortiMail','FortiPAM','FortiAP','FortiAP-W2','FortiSwitch','FortiWeb'].map(name=>({id:name.toLowerCase(),name,catalog_kind:'firmware',catalog:['FortiOS','FortiManager','FortiAnalyzer','FortiAuthenticator','FortiAP','FortiAP-W2','FortiSwitch'].includes(name)})):[{id:row.vendor,name:row.vendor,catalog:row.vendor!=='microsoft'}]}));
  rows[0].catalogs=[{id:'fortios',name:'FortiOS',selected:true,phase:'ready',last_success_at:timestamp,last_result:'success',release_count:40,model_count:20}];
  rows[1].catalogs=[{id:'cisco-asa',name:'Cisco ASA',selected:true,phase:'queued',release_count:10,model_count:5}];
  const calls=[],productCalls=[];let history=3;
  await page.route(/\/(?:api|auth)\//,route=>{
   const request=route.request(),url=new URL(request.url());
   if(url.pathname==='/auth/session')return route.fulfill({json:{auth_mode:'local',authenticated:true,can_manage_accounts:operator,username:operator?'synthetic.operator':'synthetic.viewer'}});
   if(url.pathname==='/api/context')return route.fulfill({json:{vendor_modules:true,archive_modules:true,source_health_by_vendor:{
    fortinet:{module_enabled:rows[0].enabled,latest_run:{status:'COMPLETE',completed_at:timestamp,discovered:42,attempted:42,imported:42},last_complete_sync:timestamp},
    cisco:{module_enabled:rows[1].enabled,latest_run:{status:'PENDING',completed_at:timestamp,pending_count:484},last_complete_sync:timestamp},
    cvelist:{enabled_modules:rows.filter(r=>r.source_kind==='cvelist'&&r.enabled).length,pending_modules:rows.filter(r=>r.source_kind==='cvelist'&&r.enabled&&!r.ready).length}
   }}});
   if(url.pathname==='/api/sources/history')return route.fulfill({json:{years:history,cutoff_year:2027-history,can_manage:operator}});
   if(url.pathname.startsWith('/api/sources/history/')&&request.method()==='PUT'){history=Number(url.pathname.split('/').pop());return route.fulfill({json:{years:history,cutoff_year:2027-history,can_manage:operator}});}
   if(url.pathname==='/api/vendor-modules')return route.fulfill({json:{items:rows,can_manage:operator,archive_status:{state:'paused'}}});
   if(url.pathname==='/api/sources/msrc')return route.fulfill({json:{available:true,module_paused:!rows[2].enabled,automatic_enabled:rows[2].enabled}});
   if(url.pathname==='/api/fortios-releases/sync')return route.fulfill({json:{phase:'ready',module_paused:!rows[0].enabled,enabled:true,can_manage:operator}});
   if(url.pathname.endsWith('/products')&&request.method()==='PUT'){
    const vendor=url.pathname.split('/')[3],selected=request.postDataJSON().products;productCalls.push([vendor,selected]);
    rows=rows.map(row=>row.vendor===vendor?{...row,selected_products:selected,product_generation:row.product_generation+1,excluded_inventory:1}:row);
    return route.fulfill({json:{selected_products:selected}});
   }
   if(url.pathname.startsWith('/api/vendor-modules/')&&request.method()==='PUT'){
    const [,vendor,state]=url.pathname.match(/vendor-modules\/([^/]+)\/([^/]+)$/);
    calls.push([vendor,state]);
    rows=rows.map(row=>row.vendor===vendor?{...row,enabled:state==='enabled',ready:row.source_kind==='native'&&state==='enabled'}:row);
    return route.fulfill({json:{enabled:state==='enabled'}});
   }
   return route.fulfill({json:{items:[],has_more:false}});
  });
  await page.goto('/#/settings/sources');
  await expect(page.getByText('Pausing stops new sync cycles and retains advisories, inventory and work history.',{exact:false})).toBeVisible();
  if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
  await expect(page.getByRole('heading',{name:'Vendors',exact:true})).toBeVisible();
  const table=page.getByRole('table',{name:'Vendors'});
  await expect(table).toBeVisible();
  for(const name of ['Fortinet','Cisco','Microsoft','Palo Alto Networks','Ubiquiti','Juniper'])await expect(table.getByText(name,{exact:true})).toBeVisible();
  await expect(table.getByText('Windows build data (MSRC)',{exact:true})).toBeVisible();
  await expect(table.getByText('Same advisory sync',{exact:true})).toHaveCount(0);
  await expect(table.getByText('Syncing',{exact:true})).toBeVisible();
  await expect(table.getByText('Waiting for first sync',{exact:true})).toHaveCount(1);
  await expect(page.getByRole('switch',{name:'Automatic Microsoft advisory sync'})).toHaveCount(0);
  const expandAll=table.getByRole('button',{name:'Expand all',exact:true});
  const collapseAll=table.getByRole('button',{name:'Collapse all',exact:true});
  const expanded=table.locator('[id^="vendor-modules-row-"]');
  await expect(expandAll).toHaveAttribute('aria-expanded','false');
  await expandAll.press('Enter');
  await expect(expanded).toHaveCount(6);
  await expect(collapseAll).toBeFocused();
  await expect(collapseAll).toHaveAttribute('aria-expanded','true');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await table.getByRole('button',{name:'Collapse all',exact:true}).scrollIntoViewIfNeeded();
  await page.screenshot({path:testInfo.outputPath('vendor-expanded.png'),animations:'disabled'});
  await collapseAll.press('Space');
  await expect(expanded).toHaveCount(0);
  await expect(expandAll).toBeFocused();
  const historyWindow=page.getByLabel('Calendar years');
  if(operator){await expect(historyWindow).toHaveValue('3');await expect(historyWindow.locator('option')).toHaveText(['1','2','3']);expect((await historyWindow.boundingBox()).width).toBeLessThan(160);}
  else await expect(page.getByLabel('Advisory history settings').getByText('3',{exact:true})).toBeVisible();
  await page.evaluate(()=>scrollTo(0,0));
  await page.screenshot({path:testInfo.outputPath('history-settings.png'),animations:'disabled'});
  await page.getByLabel('Advisory history settings').screenshot({path:testInfo.outputPath('history-form.png'),animations:'disabled'});
  if(operator){
   await historyWindow.selectOption('1');
   await page.getByRole('button',{name:'Save history'}).press('Enter');
   await expect(page.getByText('History window saved.',{exact:false})).toBeVisible();
   await expect(page.getByText('2026-01-01',{exact:true})).toBeVisible();
   await page.getByLabel('Advisory history settings').screenshot({path:testInfo.outputPath('history-saved.png'),animations:'disabled'});
   await table.getByRole('switch',{name:'Automatic sync for Microsoft'}).locator('..').locator('.cds--toggle__appearance').click();
   await expect(table.getByRole('switch',{name:'Automatic sync for Microsoft'})).not.toBeChecked();
   await table.getByRole('switch',{name:'Automatic sync for Microsoft'}).press('Space');
   await expect(table.getByRole('switch',{name:'Automatic sync for Microsoft'})).toBeChecked();
   await table.getByRole('button',{name:'Coverage for Microsoft'}).press('Enter');
   await expect(page.getByRole('heading',{name:'MSRC releases',exact:true})).toBeVisible();
   await expect(page.getByRole('button',{name:'Details for Microsoft Security Response Center'})).toHaveCount(0);
   await table.getByRole('button',{name:'Coverage for Microsoft'}).press('Enter');
   await table.getByRole('button',{name:'Coverage for Cisco'}).click();
   await expect(page.getByRole('group',{name:'Product selection'})).toBeVisible();
   await expect(page.getByRole('checkbox',{name:'Cisco ASA, Catalog supported',exact:true})).toBeChecked();
   await expect(page.getByRole('checkbox',{name:'Cisco IOS XE, Catalog supported',exact:true})).toBeChecked();
   await expect(page.getByRole('checkbox',{name:'Cisco AireOS, Advisories only',exact:true})).toBeChecked();
   await expect(page.getByRole('button',{name:'Save products'})).toBeDisabled();
   await page.getByText('Include future products',{exact:true}).click();
   await page.getByText('Select all products',{exact:true}).click();
   await expect(page.getByRole('checkbox',{name:'Select all'})).not.toBeChecked();
   await page.getByRole('checkbox',{name:'Cisco ASA, Catalog supported',exact:true}).press('Space');
   await expect(page.getByRole('checkbox',{name:'Cisco ASA, Catalog supported',exact:true})).toBeChecked();
   await page.getByRole('button',{name:'Save products'}).press('Enter');
   await expect(page.getByText('Product selection saved.',{exact:true})).toBeVisible();
   await expect(page.getByText('1 active device uses an excluded product')).toBeVisible();
   expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
   await page.screenshot({path:testInfo.outputPath('product-selection.png'),animations:'disabled',fullPage:true});
   await table.getByRole('button',{name:'Coverage for Cisco'}).press('Enter');
   expect(productCalls).toEqual([['cisco',['asa']]]);
  }else{
   await expect(historyWindow).toHaveCount(0);
   await expect(page.getByRole('button',{name:'Save history'})).toHaveCount(0);
  }
  const search=page.getByRole('searchbox',{name:'Search vendors'});
  await page.screenshot({path:testInfo.outputPath('six-vendors.png'),animations:'disabled'});
  await table.screenshot({path:testInfo.outputPath('module-table.png'),animations:'disabled'});
  await search.fill('Fortinet');
  await expandAll.click();
  await expect(expanded).toHaveCount(1);
  await collapseAll.click();
  await expect(expanded).toHaveCount(0);
  await expect(table.locator('tr[data-parent-row=true]').filter({hasText:'Fortinet'}).getByText(/600/)).toBeVisible();
  await table.getByRole('button',{name:'Coverage for Fortinet'}).press('Enter');
  await table.getByRole('button',{name:'Coverage details',exact:true}).press('Enter');
  await expect(table.locator('#vendor-modules-row-fortinet').getByText('PSIRT',{exact:true})).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await table.screenshot({path:testInfo.outputPath('coverage.png'),animations:'disabled'});
  if(operator){
   await table.getByRole('switch',{name:'Automatic sync for Fortinet'}).locator('..').locator('.cds--toggle__appearance').click();
   await expect(table.getByRole('switch',{name:'Automatic sync for Fortinet'})).not.toBeChecked();
   await expect(table.locator('tr[data-parent-row=true]').filter({hasText:'Fortinet'}).getByText(/600/)).toBeVisible();
   await expect(page.getByRole('switch',{name:'Automatic FortiOS sync'})).toHaveCount(0);
   await expect(table.locator('tr[data-parent-row=true]').filter({hasText:'Fortinet'})).toContainText('Paused');
   await page.locator('.page-description').getByRole('link',{name:'System status',exact:true}).click();
   const sources=page.getByRole('table',{name:'Advisory sources'});
   await expect(sources.getByRole('row').filter({hasText:'Fortinet'})).toContainText('Paused');
   await expect(page.getByRole('table',{name:'Vendors'})).toHaveCount(0);
   await page.getByRole('link',{name:'Settings → Sources'}).click();
   await expect(table).toBeVisible();
   await expect(page.getByLabel('Calendar years')).toHaveValue('1');
   await search.fill('Fortinet');
   await page.screenshot({path:testInfo.outputPath('fortinet-paused.png'),animations:'disabled'});
   await table.getByRole('switch',{name:'Automatic sync for Fortinet'}).press('Space');
   await expect(table.getByRole('switch',{name:'Automatic sync for Fortinet'})).toBeChecked();
   await table.getByRole('button',{name:'Coverage for Fortinet'}).press('Enter');
   await expect(page.getByRole('switch',{name:'Automatic FortiOS sync'})).toHaveCount(0);
   await expect(table.locator('tr[data-parent-row=true]').filter({hasText:'Fortinet'})).toContainText('products');
   await table.getByRole('button',{name:'Coverage details',exact:true}).press('Enter');
   await expect(table.locator('#vendor-modules-row-fortinet')).toContainText('Synced');
   await page.locator('.page-description').getByRole('link',{name:'System status',exact:true}).click();
   await expect(sources.getByRole('row').filter({hasText:'Fortinet'})).toContainText('OK');
   expect(calls).toEqual([['microsoft','disabled'],['microsoft','enabled'],['fortinet','disabled'],['fortinet','enabled']]);

  }else{
   await expect(table.getByRole('switch',{name:'Automatic sync for Fortinet'})).toHaveCount(0);
   await expect(table.getByText('* Advisories only',{exact:true}).first()).toBeVisible();
   await expect(table.getByRole('checkbox')).toHaveCount(0);
  }
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
}

for(const width of [1512,390])test('obsolete catalog controls are absent even in the lab at '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:900});
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),url=new URL(request.url());
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/cisco-checker':return route.fulfill({json:{phase:'vendor paused',enabled:true,requested:true,can_manage:true,can_enable:true,can_disable:true}});
   case '/api/sources/msrc':return route.fulfill({json:{available:true,module_paused:true,automatic_enabled:true,can_manage:true}});
   case '/api/fortios-releases/sync':return route.fulfill({json:{phase:'ready',module_paused:true,enabled:true,can_manage:true}});
   default:return route.fulfill({json:{items:[],has_more:false}});
  }
 });
 await page.goto('/#/settings/sources');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 await expect(page.getByRole('heading',{name:'Firmware catalogs'})).toHaveCount(0);
 await expect(page.getByRole('switch',{name:'Automatic FortiOS sync'})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Sync now'})).toHaveCount(0);
 const microsoft=page.locator('[aria-label="Microsoft Security Response Center"]');
 await expect(microsoft.getByText('Vendor module paused',{exact:true})).toBeVisible();
 await expect(microsoft.getByRole('switch',{name:'Automatic Microsoft advisory sync'})).toHaveCount(0);
 await microsoft.getByRole('button',{name:'Details for Microsoft Security Response Center'}).click();
 await expect(microsoft.locator('input[type="month"]')).toHaveCount(0);
 await expect(microsoft.getByRole('button',{name:'Sync month'})).toHaveCount(0);
 const cisco=page.locator('[aria-label="Cisco Software Checker"]');
 await expect(cisco.getByText('Paused',{exact:true})).toBeVisible();
 await expect(cisco.getByRole('switch',{name:'Authenticated Cisco lookups'})).toBeDisabled();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath('paused-sources.png'),animations:'disabled',fullPage:true});
});

test('module state changes have readable audit context',async({page},testInfo)=>{
 await page.setViewportSize({width:1512,height:900});
 await page.clock.setFixedTime(new Date('2026-12-28T15:10:00Z'));
 await page.route(/\/(?:api|auth)\//,route=>{
  const url=new URL(route.request().url());
  if(url.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true,username:'synthetic.operator'}});
  if(url.pathname==='/api/audit')return route.fulfill({json:{items:[
   {id:'synthetic-module-event',action:'VENDOR_MODULE_DISABLED',actor_id:'synthetic-operator',actor_label:'Synthetic Operator',
    object_id:'synthetic-module',record_type:'Vendor module',record_label:'Fortinet',created_at:timestamp}
  ],has_more:false}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/audit');
 await expect(page.getByRole('heading',{name:'Audit log',exact:true})).toBeVisible();
 await expect(page.getByText('Vendor module paused',{exact:true})).toBeVisible();
 await expect(page.getByText('Fortinet',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(1512);
 await page.screenshot({path:testInfo.outputPath('module-audit.png'),animations:'disabled'});
});

for(const width of [1512,1065,390,320])test('Microsoft build data mirrors one MSRC advisory source at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.clock.install({time:new Date('2026-12-28T15:10:00Z')});
 let row={vendor:'microsoft',source_kind:'native',enabled:true,ready:true,retained:100,deployment_available:true,
  selected_products:null,product_generation:0,products:[{id:'11923',name:'Windows Server 2022',catalog:false,catalog_kind:'none'}]};
 let state={available:true,automatic_enabled:true,module_paused:false,can_manage:true};
 let writes=[];
 const complete={status:'COMPLETE',completed_at:timestamp,discovered:10,attempted:10,imported:10,pending_count:0};
 const details=()=>({module_enabled:row.enabled,deployment_available:row.deployment_available,retained:row.retained,
  latest_run:state.status?{...complete,status:state.status==='INCOMPLETE'?'PARTIAL':state.status}:null,last_complete_sync:state.success,
  index_failed:state.index_status==='FAILED',history:{mode:'msrc',known_months:state.known_months??0,confirmed_months:state.confirmed_months??0}});
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),url=new URL(request.url());
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/context':return route.fulfill({json:{vendor_modules:true,archive_modules:true,source_details_by_vendor:{microsoft:details()}}});
   case '/api/sources/history':return route.fulfill({json:{years:3,cutoff_year:2024,can_manage:true}});
   case '/api/vendor-modules':return route.fulfill({json:{items:[row],can_manage:true}});
   case '/api/sources/msrc':return route.fulfill({json:state});
   case '/api/vendor-modules/microsoft/disabled':
   case '/api/vendor-modules/microsoft/enabled':
    expect(request.method()).toBe('PUT');row={...row,enabled:url.pathname.endsWith('/enabled')};
    state={...state,module_paused:!row.enabled,automatic_enabled:row.enabled};
    writes.push(row.enabled);return route.fulfill({json:{enabled:row.enabled}});
   default:return route.fulfill({json:{items:[],total:0,has_more:false}});
  }
 });
 async function assertState(table,label){
  const microsoft=table.locator('tr[data-parent-row=true]').filter({hasText:'Microsoft'});
  await expect(microsoft.getByText(label,{exact:true})).toHaveCount(1);
  await expect(microsoft.getByText('Windows build data (MSRC)',{exact:true})).toBeVisible();
  await expect(microsoft.getByText('Same advisory sync',{exact:true})).toHaveCount(0);
  await expect(microsoft.getByText('No firmware catalog',{exact:true})).toHaveCount(0);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 }
 await page.goto('/#/settings/sources');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const table=page.getByRole('table',{name:'Vendors'});
 await assertState(table,'Waiting for first sync');
 state={...state,status:'COMPLETE',success:timestamp,known_months:36,confirmed_months:35};
 await page.clock.fastForward(16000);
 await assertState(table,'History pending');
 state={...state,confirmed_months:36};
 await page.clock.fastForward(16000);
 await assertState(table,'Synced');
 await table.scrollIntoViewIfNeeded();
 await page.screenshot({path:info.outputPath('msrc-verified-dark.png'),animations:'disabled'});
 state={...state,status:'FAILED'};
 await page.clock.fastForward(16000);
 await assertState(table,'Failed');
 state={...state,status:'INCOMPLETE'};
 await page.clock.fastForward(16000);
 await assertState(table,'Partial');
 state={...state,status:'COMPLETE',running:true};
 await page.clock.fastForward(16000);
 await assertState(table,'Syncing');
 state={...state,running:false};
 const pause=table.getByRole('switch',{name:'Automatic sync for Microsoft',exact:true});
 if(width===1512)await pause.press('Space');else await pause.locator('..').locator('.cds--toggle__appearance').click();
 await assertState(table,'Paused');
 await table.getByRole('switch',{name:'Automatic sync for Microsoft',exact:true}).locator('..').locator('.cds--toggle__appearance').click();
 await assertState(table,'Synced');
 expect(writes).toEqual([false,true]);
 row={...row,deployment_available:false};state={...state,available:false};
 await page.clock.fastForward(31000);
 await assertState(table,'Unavailable');
 // Shared Settings surface is identical from the Servers workspace.
 row={...row,deployment_available:true};state={...state,available:true};
 await page.getByRole('button',{name:'Workspace: Network & Security',exact:true}).click();
 await page.getByRole('region',{name:'Workspace',exact:true}).getByRole('link',{name:'Servers',exact:true}).click();
 await expect(page).toHaveURL(/\?area=servers#\/$/);
 await page.goto('/?area=servers#/settings/sources');
 await expect(page.getByRole('button',{name:'Workspace: Servers',exact:true})).toBeVisible();
 await assertState(table,'Synced');
 await page.screenshot({path:info.outputPath('msrc-servers-dark.png'),animations:'disabled'});
 // System status repeats the same source state, not independent catalog health.
 await page.locator('.page-description').getByRole('link',{name:'System status',exact:true}).click();
 const status=page.getByRole('table',{name:'Advisory sources'});
 await expect(status.getByText('Windows build data (MSRC)',{exact:true})).toHaveCount(0);
 await expect(status.getByText('Same advisory sync',{exact:true})).toHaveCount(0);
 await status.getByRole('button',{name:'History details for Microsoft'}).press('Enter');
 await status.getByRole('button',{name:'Coverage and catalog'}).click();
 await expect(status.getByText('Same advisory sync',{exact:true})).toBeVisible();
});

for(const [width,theme,viewer] of [[1512,'dark',false],[1065,'light',false],[390,'dark',false],[320,'light',true]])test('MSRC compact release facts and automatic status refresh '+width+' '+theme,async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 await page.clock.install({time:new Date('2026-12-28T15:10:00Z')});
 let row={vendor:'microsoft',source_kind:'native',enabled:true,ready:true,retained:100,deployment_available:true,selected_products:null,product_generation:1,products:[{id:'11923',name:'Windows Server 2022',catalog:false,catalog_kind:'none'}]};
 let state={available:true,automatic_enabled:true,module_paused:false,can_manage:!viewer,month:'2026-Dec',status:'INCOMPLETE',finished:timestamp,success:'2026-12-27T15:00:00Z',index_status:'COMPLETE',index_checked:timestamp,known_months:36,confirmed_months:35,queued:null,running:false};
 let reads=0,readError=false;const posts=[],toggles=[],external=[];
 const origin=new URL(info.project.use.baseURL).origin;
 await page.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url());
  if(u.origin!==origin){external.push(u.origin);return route.abort();}
  const ok=json=>route.fulfill({json});
  switch(u.pathname){
   case '/auth/session':return ok({authenticated:true,role:viewer?'viewer':'operator',can_manage_accounts:!viewer});
   case '/api/context':return ok({vendor_modules:true,archive_modules:true,source_details_by_vendor:{microsoft:{module_enabled:row.enabled,deployment_available:row.deployment_available,history:{mode:'msrc',known_months:state.known_months,confirmed_months:state.confirmed_months}}}});
   case '/api/vendor-modules':return ok({items:[row],can_manage:!viewer});
   case '/api/sources/history':return ok({years:3,cutoff_year:2024,can_manage:!viewer});
   case '/api/sources/msrc':
    if(req.method()!=='GET'){posts.push(req.method());return route.abort();}
    reads++;
    return readError?route.fulfill({status:503,json:{}}):ok(state);
   case '/api/vendor-modules/microsoft/disabled':
   case '/api/vendor-modules/microsoft/enabled':
    expect(req.method()).toBe('PUT');expect(viewer).toBe(false);
    row={...row,enabled:u.pathname.endsWith('/enabled')};toggles.push(row.enabled);
    state={...state,module_paused:!row.enabled,automatic_enabled:row.enabled};return ok({enabled:row.enabled});
  }
  if(/^\/(api|auth)\//.test(u.pathname))return ok({items:[],total:0,has_more:false});
  return route.continue();
 });
 await page.goto('/#/settings/sources');const table=page.getByRole('table',{name:'Vendors',exact:true});
 const source=table.locator('tr[data-parent-row=true]');await expect(source.getByText('Partial',{exact:true})).toBeVisible();
 const readsBefore=reads;await table.getByRole('button',{name:'Coverage for Microsoft',exact:true}).press('Enter');
 const panel=table.locator('#vendor-modules-row-microsoft');
 await expect(panel.getByRole('heading',{name:'MSRC releases',exact:true})).toBeVisible();
 await expect(panel.getByRole('button',{name:'Details for Microsoft Security Response Center'})).toHaveCount(0);
 await expect(panel.getByText('2026-12: Incomplete',{exact:true})).toBeVisible();
 await expect(panel.getByText('35 of 36',{exact:true})).toBeVisible();
 await expect(panel.getByText('Missing or changed releases leave coverage incomplete.',{exact:true})).toBeVisible();
 await expect(panel.getByText(/\(failed\)/)).toHaveCount(0);
 expect(reads).toBe(readsBefore);
 const factBoxes=await panel.getByRole('heading',{name:'MSRC releases',exact:true}).locator('..').locator('dl.record-facts > div').evaluateAll(nodes=>nodes.slice(0,2).map(node=>{
  const box=node.getBoundingClientRect();return {x:box.x,y:box.y,bottom:box.bottom};
 }));
 expect(factBoxes).toHaveLength(2);
 if(width>=1065){expect(Math.abs(factBoxes[0].y-factBoxes[1].y)).toBeLessThan(2);expect(factBoxes[1].x).toBeGreaterThan(factBoxes[0].x);}
 else expect(factBoxes[1].y).toBeGreaterThanOrEqual(factBoxes[0].bottom);
 await panel.screenshot({path:info.outputPath('compact-msrc-ready.png'),animations:'disabled'});
 await expect(panel.locator('input[type="month"]')).toHaveCount(0);
 await expect(panel.getByRole('button',{name:'Sync month'})).toHaveCount(0);
 if(viewer){
  await expect(table.getByRole('switch',{name:'Automatic sync for Microsoft'})).toHaveCount(0);
 }else{
  state={...state,queued:'2026-Nov'};await page.clock.fastForward(16000);
  await expect(panel.getByText('Queued: 2026-11',{exact:true})).toBeVisible();
  state={...state,running:true};await page.clock.fastForward(6000);await expect(panel.getByText('Syncing: 2026-11',{exact:true})).toBeVisible();
  state={...state,queued:null,running:false,status:'COMPLETE',month:'2026-Nov',confirmed_months:36};
  await page.clock.fastForward(6000);await expect(panel.getByText('2026-11: Synced',{exact:true})).toBeVisible();
  await expect(panel.getByText('Missing or changed releases leave coverage incomplete.',{exact:true})).toHaveCount(0);
  state={...state,index_status:'FAILED'};await page.clock.fastForward(16000);
  await expect(source.getByText('Failed',{exact:true})).toBeVisible();await expect(panel.getByText('Unavailable',{exact:true})).toBeVisible();
  readError=true;await page.clock.fastForward(16000);await expect(source.getByText('Not verified',{exact:true})).toBeVisible();
  await expect(panel.getByText('Could not load Microsoft release status.',{exact:true})).toBeVisible();
  readError=false;state={...state,index_status:'COMPLETE'};
  await panel.getByRole('button',{name:'Retry',exact:true}).press('Enter');
  await expect(source.getByText('Synced',{exact:true})).toBeVisible();
  await expect(panel.getByRole('button',{name:'Retry',exact:true})).toHaveCount(0);
  const toggle=table.getByRole('switch',{name:'Automatic sync for Microsoft',exact:true});
  await toggle.press('Space');await expect(source.getByText('Paused',{exact:true})).toBeVisible();
  await toggle.press('Space');await expect(source.getByText('Synced',{exact:true})).toBeVisible();
  row={...row,deployment_available:false};state={...state,available:false};await page.clock.fastForward(31000);
  await expect(source.getByText('Unavailable',{exact:true})).toBeVisible();await expect(panel.getByRole('button',{name:'Sync month'})).toHaveCount(0);
  expect(toggles).toEqual([false,true]);
 }
 expect(posts).toEqual([]);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await panel.screenshot({path:info.outputPath('compact-msrc.png'),animations:'disabled'});
 expect(external).toEqual([]);
});
test.describe('Legacy MSRC with Swedish browser locale',()=>{
 test.use({locale:'sv-SE'});
 for(const [width,theme] of [[1512,'dark'],[390,'light']])test('legacy fallback displays queued releases without manual controls '+width,async({page},info)=>{
  await page.setViewportSize({width,height:900});await page.addInitScript(t=>localStorage.setItem('beacon-theme',t),theme);
  await page.clock.install({time:new Date('2026-12-28T15:10:00Z')});
  let state={available:true,can_manage:true,module_paused:false,automatic_enabled:true,queued:null,running:false,month:'2026-Dec',status:'COMPLETE',finished:timestamp,success:timestamp,index_status:'COMPLETE',index_checked:timestamp,known_months:36,confirmed_months:36};
  const posts=[];
  await page.route(/\/(?:api|auth)\//,route=>{
   const req=route.request(),u=new URL(req.url());
   if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   if(u.pathname==='/api/context')return route.fulfill({json:{vendor_modules:false}});
   if(u.pathname==='/api/sources/msrc'){
    if(req.method()!=='GET'){posts.push(req.method());return route.abort();}
    return route.fulfill({json:state});
   }
   return route.fulfill({json:{items:[],total:0,has_more:false}});
  });
  await page.goto('/#/settings/sources');const legacy=page.getByRole('listitem',{name:'Microsoft Security Response Center',exact:true});
  await expect(legacy.locator('.settings-source-row-main').getByRole('status')).toHaveText('2026-12: Synced');
  await expect(legacy.getByText(/Last successful sync:/)).toBeVisible();
  await legacy.getByRole('button',{name:'Details for Microsoft Security Response Center'}).press('Enter');
  await expect(legacy.getByText('2026-12: Synced',{exact:true})).toHaveCount(1);
  await expect(legacy.getByText('36 of 36',{exact:true})).toBeVisible();
  await expect(legacy.locator('input[type="month"]')).toHaveCount(0);
  await expect(legacy.getByRole('button',{name:'Sync month'})).toHaveCount(0);
  state={...state,queued:'2026-Nov'};await page.clock.fastForward(16000);
  await expect(legacy.locator('.settings-source-row-main').getByRole('status')).toHaveText('Queued: 2026-11');
  expect(posts).toEqual([]);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await legacy.screenshot({path:info.outputPath('legacy-msrc-queued.png'),animations:'disabled'});
 });
});
