import {expect,test} from '@playwright/test';

const native=['fortinet','cisco','microsoft'];
const archive=['palo_alto','ubiquiti','juniper'];
const timestamp='2026-12-28T15:00:00Z';

for(const [width,operator] of [[1512,true],[1065,true],[390,true],[320,false]]){
 test('six-vendor module settings at '+width+'px',async({page},testInfo)=>{
  await page.setViewportSize({width,height:900});
  await page.clock.setFixedTime(new Date('2026-12-28T15:10:00Z'));
  let rows=[...native.map((vendor,i)=>({vendor,source_kind:'native',enabled:true,ready:true,available:null,retained:[600,1013,5254][i],deployment_available:true})),
   ...archive.map((vendor,i)=>({vendor,source_kind:'cvelist',enabled:false,ready:false,available:i===0?227:null,retained:i===0?227:0,catalog_state:'paused',deployment_available:true}))];
  const calls=[];
  await page.route(/\/(?:api|auth)\//,route=>{
   const request=route.request(),url=new URL(request.url());
   if(url.pathname==='/auth/session')return route.fulfill({json:{auth_mode:'local',authenticated:true,username:operator?'synthetic.operator':'synthetic.viewer'}});
   if(url.pathname==='/api/context')return route.fulfill({json:{vendor_modules:true,archive_modules:true,source_health_by_vendor:{
    fortinet:{module_enabled:rows[0].enabled,latest_run:{status:'COMPLETE',completed_at:timestamp,discovered:42,attempted:42,imported:42},last_complete_sync:timestamp},
    cisco:{module_enabled:rows[1].enabled,latest_run:{status:'COMPLETE',completed_at:timestamp},last_complete_sync:timestamp},
    cvelist:{enabled_modules:rows.filter(r=>r.source_kind==='cvelist'&&r.enabled).length,pending_modules:rows.filter(r=>r.source_kind==='cvelist'&&r.enabled&&!r.ready).length}
   }}});
   if(url.pathname==='/api/vendor-modules')return route.fulfill({json:{items:rows,can_manage:operator}});
   if(url.pathname.startsWith('/api/vendor-modules/')&&request.method()==='PUT'){
    const [,vendor,state]=url.pathname.match(/vendor-modules\/([^/]+)\/([^/]+)$/);
    calls.push([vendor,state]);
    rows=rows.map(row=>row.vendor===vendor?{...row,enabled:state==='enabled',ready:row.source_kind==='native'&&state==='enabled'}:row);
    return route.fulfill({json:{enabled:state==='enabled'}});
   }
   return route.fulfill({json:{items:[],has_more:false}});
  });
  await page.goto('/#/system');
  await expect(page.locator('html')).toHaveClass('cds--g100');
  await page.getByRole('button',{name:'Vendor modules'}).press('Enter');
  const table=page.getByRole('table',{name:'Vendor modules'});
  await expect(table).toBeVisible();
  for(const name of ['Fortinet','Cisco','Microsoft','Palo Alto Networks','Ubiquiti','Juniper'])await expect(table.getByText(name,{exact:true})).toBeVisible();
  const search=page.getByRole('searchbox',{name:'Search vendor modules'});
  await page.screenshot({path:testInfo.outputPath('six-vendors.png'),animations:'disabled'});
  await search.fill('Fortinet');
  await expect(table.getByText(/600/)).toBeVisible();
  await table.getByRole('button',{name:'Coverage for Fortinet'}).press('Enter');
  await expect(table.getByText(/Fortinet PSIRT current and historical advisories/)).toBeVisible();
  if(operator){
   await table.getByRole('button',{name:'Pause Fortinet'}).click();
   await expect(table.getByRole('button',{name:'Enable Fortinet'})).toBeVisible();
   await expect(table.getByText(/600/)).toBeVisible();
   const sources=page.getByRole('table',{name:'Advisory sources'});
   await expect(sources.getByRole('row').filter({hasText:'Fortinet PSIRT feed'})).toContainText('Paused');
   await page.screenshot({path:testInfo.outputPath('fortinet-paused.png'),animations:'disabled'});
   await table.getByRole('button',{name:'Enable Fortinet'}).press('Enter');
   await expect(table.getByRole('button',{name:'Pause Fortinet'})).toBeVisible();
   await expect(sources.getByRole('row').filter({hasText:'Fortinet PSIRT feed'})).toContainText('OK');
   expect(calls).toEqual([['fortinet','disabled'],['fortinet','enabled']]);
  }else{
   await expect(table.getByRole('button',{name:'Pause Fortinet'})).toHaveCount(0);
  }
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
}

for(const width of [1512,390])test('paused native catalog controls at '+width,async({page},testInfo)=>{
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
 const fortios=page.locator('[aria-label="FortiOS catalog sync"]');
 await expect(fortios.getByText('Paused',{exact:true})).toBeVisible();
 await expect(fortios.getByRole('switch',{name:'Automatic FortiOS sync'})).toBeDisabled();
 await fortios.getByRole('button',{name:'Details for FortiOS catalog sync'}).press('Enter');
 await expect(fortios.getByText('Vendor module paused. Source preferences are retained.')).toBeVisible();
 await expect(fortios.getByRole('button',{name:'Sync now'})).toHaveAttribute('aria-disabled','true');
 const microsoft=page.locator('[aria-label="Microsoft Security Response Center"]');
 await expect(microsoft.getByText('Vendor module paused',{exact:true})).toBeVisible();
 await expect(microsoft.getByRole('switch',{name:'Automatic Microsoft advisory sync'})).toBeDisabled();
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
