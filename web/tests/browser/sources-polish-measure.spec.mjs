import {expect,test} from '@playwright/test';

const now='2026-12-29T11:00:00Z',complete={status:'COMPLETE',completed_at:now,attempted:12,imported:9,pending_count:0,failure_count:0};
const partial={...complete,status:'PARTIAL',failure_count:1};
const base={enabled:true,deployment_available:true,ready:true,retained:9,product_generation:0,selected_products:null};
const product=(id,name,catalog,catalog_kind='firmware')=>({id,name,catalog,catalog_kind});
const rows=[
 ...['fortinet','cisco','microsoft'].map(vendor=>({...base,vendor,source_kind:'native',enabled:false,products:[]})),
 ...['juniper','palo_alto','ubiquiti'].map(vendor=>({...base,vendor,source_kind:'cvelist',enabled:false,products:[],catalog_state:'paused'})),
 {...base,vendor:'hpe',source_kind:'direct',catalog_supported:false,latest_run:complete,last_complete_sync:now,selected_products:['aos-s'],products:[product('aos-s','AOS-Switch (AOS-S)',false)]},
 {...base,vendor:'mikrotik',source_kind:'cvelist',available:7,products:[product('routeros','RouterOS',true)],catalog_supported:true,catalog_state:'success',release_count:313,model_count:5,compatibility_count:0,lifecycle_count:0,unresolved_groups:1},
 {...base,vendor:'netgate',source_kind:'direct',ready:false,latest_run:partial,products:[product('pfsense ce','pfSense CE',true,'software'),product('pfsense plus','pfSense Plus',true,'software')],catalog_supported:true,catalog_state:'success',release_count:52,model_count:14,compatibility_count:0,lifecycle_count:7,unresolved_groups:0},
];
const archive={state:'success',git_commit:'c'.repeat(40),last_success_at:now,checked_at:now};
const details=row=>({...row,module_enabled:row.enabled,history:{mode:row.source_kind==='direct'?'direct':row.source_kind==='cvelist'?'archive':'combined',years:3,latest:row.latest_run,ready:row.ready,available:row.available}});
const response=items=>({items,has_more:false,total:items.length});

for(const width of [1512,1192,1065,390,320])test('measure '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.clock.setFixedTime(new Date(now));
 await page.route(/\/(?:api|auth)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',can_manage_accounts:true}});
  if(path==='/api/context')return route.fulfill({json:{vendor_modules:true,archive_modules:true,source_details_by_vendor:{...Object.fromEntries(rows.map(row=>[row.vendor,details(row)])),cvelist:{shared_download:true,enabled_modules:1,download:archive}}}});
  if(path==='/api/vendor-modules')return route.fulfill({json:{items:rows,can_manage:true,archive_status:archive}});
  if(path==='/api/sources/history')return route.fulfill({json:{years:3,cutoff_year:2024,can_manage:true}});
  return route.fulfill({json:response([])});
 });
 await page.goto('/#/settings/sources');const table=page.getByRole('table',{name:/^(Vendor modules|Vendors)$/});
 const row=table.locator('tr[data-parent-row=true]').filter({hasText:'MikroTik'});
 await expect(row).toBeVisible();await page.evaluate(()=>document.fonts.ready);
 const heights=await table.locator('tr[data-parent-row=true]').evaluateAll(rows=>rows.map(r=>Math.round(r.getBoundingClientRect().height)));
 await row.scrollIntoViewIfNeeded();await page.screenshot({path:info.outputPath('collapsed.png'),animations:'disabled'});
 await table.getByRole('button',{name:'Coverage for MikroTik'}).press('Enter');
 const panel=table.locator('[id^="vendor-modules-row-"]').first();await expect(panel).toBeVisible();
 const height=Math.round((await panel.boundingBox()).height);console.log('MEASURE',JSON.stringify({width,rowHeights:heights,expanded:height}));
 if(width>=1065){expect(Math.max(...heights)).toBeLessThanOrEqual(64);expect(height).toBeLessThan(500);}
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await panel.scrollIntoViewIfNeeded();await page.screenshot({path:info.outputPath('expanded.png'),animations:'disabled',fullPage:true});
});
