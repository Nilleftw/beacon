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
  rows=rows.map(row=>({...row,product_generation:0,selected_products:null,products:row.vendor==='cisco'?[{id:'asa',name:'Cisco ASA',catalog:true,catalog_kind:'firmware'},{id:'ios_xe',name:'Cisco IOS XE',catalog:false,catalog_kind:'none'}]:row.vendor==='fortinet'?['FortiOS','FortiProxy','FortiManager','FortiManager Cloud','FortiAnalyzer','FortiAnalyzer Cloud','FortiAnalyzer-BigData','FortiAuthenticator','FortiMail','FortiPAM','FortiAP','FortiAP-W2','FortiSwitch','FortiWeb'].map(name=>({id:name.toLowerCase(),name,catalog:['FortiOS','FortiManager','FortiAnalyzer','FortiAuthenticator','FortiAP','FortiAP-W2','FortiSwitch'].includes(name)})):[{id:row.vendor,name:row.vendor,catalog:row.vendor!=='microsoft'}]}));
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
  await expect(page.getByText('Enable the vendors and products you want to monitor.',{exact:false})).toBeVisible();
  if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
  await expect(page.getByRole('heading',{name:'Vendor modules',exact:true})).toBeVisible();
  const table=page.getByRole('table',{name:'Vendor modules'});
  await expect(table).toBeVisible();
  for(const name of ['Fortinet','Cisco','Microsoft','Palo Alto Networks','Ubiquiti','Juniper'])await expect(table.getByText(name,{exact:true})).toBeVisible();
  await expect(table.getByText('Windows build data (MSRC)',{exact:true})).toBeVisible();
  await expect(table.getByText('Same advisory sync',{exact:true})).toBeVisible();
  await expect(table.getByText('Syncing',{exact:true})).toBeVisible();
  await expect(table.getByText('Waiting for first sync',{exact:true})).toHaveCount(2);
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
  const historyWindow=page.getByLabel('History window');
  if(operator)await expect(historyWindow).toHaveValue('3');
  else await expect(page.getByLabel('Advisory history settings').getByText('3 calendar years',{exact:true})).toBeVisible();
  await page.evaluate(()=>scrollTo(0,0));
  await page.screenshot({path:testInfo.outputPath('history-settings.png'),animations:'disabled'});
  await page.getByLabel('Advisory history settings').screenshot({path:testInfo.outputPath('history-form.png'),animations:'disabled'});
  if(operator){
   await historyWindow.selectOption('1');
   await page.getByRole('button',{name:'Save history window'}).press('Enter');
   await expect(page.getByText('History window saved.',{exact:false})).toBeVisible();
   await expect(page.getByText('Saved history starts January 1, 2026 (UTC).')).toBeVisible();
   await page.getByLabel('Advisory history settings').screenshot({path:testInfo.outputPath('history-saved.png'),animations:'disabled'});
   await table.getByRole('button',{name:'Pause Microsoft'}).click();
   await expect(table.getByRole('button',{name:'Enable Microsoft'})).toBeVisible();
   await table.getByRole('button',{name:'Enable Microsoft'}).press('Enter');
   await expect(table.getByRole('button',{name:'Pause Microsoft'})).toBeVisible();
   await table.getByRole('button',{name:'Coverage for Microsoft'}).press('Enter');
   await expect(page.getByLabel('Microsoft Security Response Center',{exact:true})).toBeVisible();
   await table.getByRole('button',{name:'Coverage for Microsoft'}).press('Enter');
   await table.getByRole('button',{name:'Coverage for Cisco'}).click();
   await expect(page.getByRole('group',{name:'Product selection'})).toBeVisible();
   await expect(page.getByRole('group',{name:'Advisories + firmware catalog'}).getByRole('checkbox',{name:'Cisco ASA'})).toBeChecked();
   await expect(page.getByRole('group',{name:'Advisories only'}).getByRole('checkbox',{name:'Cisco IOS XE'})).toBeChecked();
   await expect(page.getByRole('button',{name:'Save products'})).toBeDisabled();
   await page.getByText('All products (including future products)',{exact:true}).click();
   await expect(page.getByRole('checkbox',{name:'All products (including future products)'})).not.toBeChecked();
   await page.getByRole('checkbox',{name:'Cisco ASA',exact:true}).press('Space');
   await expect(page.getByRole('checkbox',{name:'Cisco ASA',exact:true})).toBeChecked();
   await page.getByRole('button',{name:'Save products'}).press('Enter');
   await expect(page.getByText('Product selection saved.',{exact:true})).toBeVisible();
   await expect(page.getByText('1 active device uses an excluded product')).toBeVisible();
   expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
   await page.screenshot({path:testInfo.outputPath('product-selection.png'),animations:'disabled',fullPage:true});
   await table.getByRole('button',{name:'Coverage for Cisco'}).press('Enter');
   expect(productCalls).toEqual([['cisco',['asa']]]);
  }else{
   await expect(historyWindow).toHaveCount(0);
   await expect(page.getByRole('button',{name:'Save history window'})).toHaveCount(0);
  }
  const search=page.getByRole('searchbox',{name:'Search vendor modules'});
  await page.screenshot({path:testInfo.outputPath('six-vendors.png'),animations:'disabled'});
  await table.screenshot({path:testInfo.outputPath('module-table.png'),animations:'disabled'});
  await search.fill('Fortinet');
  await expandAll.click();
  await expect(expanded).toHaveCount(1);
  await collapseAll.click();
  await expect(expanded).toHaveCount(0);
  await expect(table.getByText(/600/)).toBeVisible();
  await table.getByRole('button',{name:'Coverage for Fortinet'}).press('Enter');
  await expect(table.getByText(/Fortinet PSIRT current and historical advisories/)).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await table.screenshot({path:testInfo.outputPath('coverage.png'),animations:'disabled'});
  if(operator){
   await table.getByRole('button',{name:'Pause Fortinet'}).click();
   await expect(table.getByRole('button',{name:'Enable Fortinet'})).toBeVisible();
   await expect(table.getByText(/600/)).toBeVisible();
   await expect(page.getByRole('switch',{name:'Automatic FortiOS sync'})).toHaveCount(0);
   await expect(table.locator('tr[data-parent-row=true]').filter({hasText:'Fortinet'})).toContainText('Paused');
   await page.locator('.page-description').getByRole('link',{name:'System status',exact:true}).click();
   const sources=page.getByRole('table',{name:'Advisory sources'});
   await expect(sources.getByRole('row').filter({hasText:'Fortinet PSIRT feed'})).toContainText('Paused');
   await expect(page.getByRole('table',{name:'Vendor modules'})).toHaveCount(0);
   await page.getByRole('link',{name:'Settings → Sources'}).click();
   await expect(table).toBeVisible();
   await expect(page.getByLabel('History window')).toHaveValue('1');
   await search.fill('Fortinet');
   await page.screenshot({path:testInfo.outputPath('fortinet-paused.png'),animations:'disabled'});
   await table.getByRole('button',{name:'Enable Fortinet'}).press('Enter');
   await expect(table.getByRole('button',{name:'Pause Fortinet'})).toBeVisible();
   await table.getByRole('button',{name:'Coverage for Fortinet'}).press('Enter');
   await expect(page.getByRole('switch',{name:'Automatic FortiOS sync'})).toHaveCount(0);
   await expect(table.locator('tr[data-parent-row=true]').filter({hasText:'Fortinet'})).toContainText('Synced');
   await page.locator('.page-description').getByRole('link',{name:'System status',exact:true}).click();
   await expect(sources.getByRole('row').filter({hasText:'Fortinet PSIRT feed'})).toContainText('OK');
   expect(calls).toEqual([['microsoft','disabled'],['microsoft','enabled'],['fortinet','disabled'],['fortinet','enabled']]);

  }else{
   await expect(table.getByRole('button',{name:'Pause Fortinet'})).toHaveCount(0);
   await expect(table.getByText('Advisories + firmware catalog',{exact:true})).toBeVisible();
   await expect(table.getByText('Advisories only',{exact:true})).toBeVisible();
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
 await expect(microsoft.getByRole('button',{name:'Sync month'})).toBeDisabled();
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
  await expect(microsoft.getByText(label,{exact:true})).toHaveCount(2);
  await expect(microsoft.getByText('Windows build data (MSRC)',{exact:true})).toBeVisible();
  await expect(microsoft.getByText('Same advisory sync',{exact:true})).toBeVisible();
  await expect(microsoft.getByText('No firmware catalog',{exact:true})).toHaveCount(0);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 }
 await page.goto('/#/settings/sources');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const table=page.getByRole('table',{name:'Vendor modules'});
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
 const pause=table.getByRole('button',{name:'Pause Microsoft',exact:true});
 if(width===1512)await pause.press('Enter');else await pause.click();
 await assertState(table,'Paused');
 await table.getByRole('button',{name:'Enable Microsoft',exact:true}).click();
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
 await expect(status.getByText('Windows build data (MSRC)',{exact:true})).toBeVisible();
 await expect(status.getByText('Same advisory sync',{exact:true})).toBeVisible();
});
