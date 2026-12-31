import {expect,test} from '@playwright/test';

const timestamp='2026-12-29T11:00:00Z';
const names={
 fortinet:['FortiOS','FortiSwitchOS','FortiAP','FortiAP-W2','FortiManager','FortiAnalyzer','FortiClient EMS','FortiAuthenticator'],
 cisco:['Cisco ASA','Cisco FTD','Cisco ISE','Cisco IOS XE'],
};
const catalog=(name,index)=>({id:name.toLowerCase().replaceAll(' ','-'),name,selected:index!==3,
 phase:['ready','cooldown','running','excluded','queued','ready','paused','not_configured'][index],release_count:index===1?12345:index===6?0:68+index,model_count:index===2?1234:12+index,
 last_success_at:index%3===0?timestamp:null,last_result:index===1?'failed':index%3===0?'success':null});
const native=vendor=>({vendor,source_kind:'native',enabled:true,deployment_available:true,ready:true,retained:200,product_generation:1,selected_products:null,
 products:names[vendor].map(name=>({id:name.toLowerCase().replaceAll(' ','-'),name,catalog:true,catalog_kind:'firmware'})),
 catalogs:names[vendor].map(catalog)});
const rows=[native('fortinet'),native('cisco'),{vendor:'microsoft',source_kind:'native',enabled:false,ready:true,retained:0,products:[],catalogs:[]},
 ...['juniper','palo_alto','ubiquiti','mikrotik','hpe','netgate'].map(vendor=>({vendor,source_kind:vendor==='hpe'||vendor==='netgate'?'direct':'cvelist',enabled:false,ready:false,retained:0,products:[],catalog_supported:false}))];
for(const [width,theme] of [[1512,'dark'],[1192,'dark'],[1065,'dark'],[390,'dark'],[320,'dark'],[1512,'light'],[320,'light']])test('native catalog layout '+width+' '+theme,async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 await page.route(/\/(?:api|auth)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',can_manage_accounts:true}});
  if(path==='/api/context')return route.fulfill({json:{vendor_modules:true,archive_modules:true,source_details_by_vendor:Object.fromEntries(rows.map(row=>[row.vendor,{...row,module_enabled:row.enabled}]))}});
  if(path==='/api/vendor-modules')return route.fulfill({json:{items:rows,can_manage:true,archive_status:{state:'success'}}});
  if(path==='/api/sources/history')return route.fulfill({json:{years:3,cutoff_year:2024,can_manage:true}});
  return route.fulfill({json:{items:[],has_more:false,total:0}});
 });
 await page.goto('/#/settings/sources');const table=page.getByRole('table',{name:'Vendors',exact:true});await expect(table).toBeVisible();await page.evaluate(()=>document.fonts.ready);
 const result={width,theme};
 for(const [vendor,label] of [['fortinet','Fortinet'],['cisco','Cisco']]){
  const button=table.getByRole('button',{name:'Coverage for '+label});await button.press('Enter');
  const panel=table.locator('#vendor-modules-row-'+vendor);await expect(panel).toBeVisible();
  for(const name of names[vendor])await expect(panel.getByText(name,{exact:true}).first()).toBeVisible();
  await expect(panel.getByRole('table',{name:label+' catalogs',exact:true})).toHaveCount(0);
  await expect(panel.getByRole('heading',{name:'Coverage',exact:true})).toBeVisible();
  await expect(panel.getByRole('button',{name:'Coverage details',exact:true})).toHaveAttribute('aria-expanded','false');
  await panel.getByRole('button',{name:'Coverage details',exact:true}).press('Enter');
  await expect(panel.getByRole('heading',{name:'Catalog coverage',exact:true})).toBeVisible();
  await panel.getByRole('button',{name:'Coverage details',exact:true}).press('Enter');
  result[vendor]=Math.round((await panel.boundingBox()).height);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await panel.screenshot({path:info.outputPath(vendor+'-sources.png'),animations:'disabled'});
  await button.press('Space');await expect(panel).toHaveCount(0);
 }
 const expandAll=table.getByRole('button',{name:'Expand all',exact:true});await expandAll.click();
 await expect(table.locator('[id^="vendor-modules-row-"]')).toHaveCount(9);
 await expect(table.locator('#vendor-modules-row-microsoft').getByRole('table')).toHaveCount(0);
 await expect(table.locator('#vendor-modules-row-hpe').getByRole('table')).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await table.getByRole('button',{name:'Collapse all',exact:true}).press('Enter');
 await expect(table.locator('[id^="vendor-modules-row-"]')).toHaveCount(0);
 const systemLink=page.getByRole('link',{name:'System status',exact:true});
 if(width>=1065)await systemLink.press('Enter');else await systemLink.click();
 const system=page.getByRole('table',{name:'Advisory sources',exact:true});
 for(const [vendor,label] of [['fortinet','Fortinet'],['cisco','Cisco']]){
  await system.getByRole('button',{name:'History details for '+label}).press('Enter');
  await system.locator('#sync-sources-row-'+vendor).getByRole('button',{name:'Coverage and catalog'}).click();
  const catalog=system.getByRole('table',{name:label+' catalogs',exact:true});
  await expect(catalog).toBeVisible();
  for(const name of names[vendor])await expect(catalog.getByText(name,{exact:true})).toBeVisible();
  for(const heading of ['Selected','Sync state','Releases','Model identities','Last successful sync','Last result'])await expect(catalog.getByText(heading,{exact:true}).first()).toBeVisible();
  await expect(catalog.getByText('12,345',{exact:true})).toBeVisible();
  await expect(catalog.getByText('Not recorded',{exact:true}).first()).toBeVisible();
  expect(await catalog.getByRole('rowgroup').last().getByRole('row').count()).toBe(names[vendor].length);
  expect(await catalog.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBeTruthy();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await catalog.screenshot({path:info.outputPath(vendor+'-system.png'),animations:'disabled'});
 }
 console.log('CATALOG-LAYOUT',JSON.stringify(result));
});
