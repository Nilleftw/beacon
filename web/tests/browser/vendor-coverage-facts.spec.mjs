import {expect,test} from '@playwright/test';
import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';

// Optional qualified local scanner; normal CI executes the interaction contract only.
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
const dist=fileURLToPath(new URL('../../dist/',import.meta.url));
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}
const time='2026-12-29T11:00:00Z';
const native={status:'COMPLETE',completed_at:time,attempted:42,imported:42,pending_count:0};
const product=(id,name,catalog,catalog_kind='firmware')=>({id,name,catalog,catalog_kind});
const catalog=(id,name,selected,phase,last_result,release_count,model_count)=>({id,name,selected,phase,last_result,release_count,model_count,last_success_at:last_result==='success'?time:null});
const common={enabled:true,ready:true,deployment_available:true,retained:100,available:100,selected_products:null,product_generation:1,latest_run:native,last_complete_sync:time};
const snapshot={catalog_state:'success',catalog_supported:true,release_count:40,model_count:10,compatibility_count:5,lifecycle_count:3,unresolved_groups:2,catalog_success_at:time};
const rows=[
 {...common,vendor:'fortinet',source_kind:'native',products:[product('fortios','FortiOS',true),product('fortimanager','FortiManager',true),product('forticlient','FortiClient',false)],selected_products:['fortios','forticlient'],catalogs:[catalog('fortios','FortiOS',true,'ready','success',10,5),catalog('fortimanager','FortiManager',false,'excluded','success',9,4)]},
 {...common,vendor:'cisco',source_kind:'native',products:[product('aireos','Cisco AireOS',false),product('ios_xe','Cisco IOS XE',true),product('asa','Cisco ASA',true)],catalogs:[catalog('cisco-iosxe','Cisco IOS XE',true,'cooldown','success',20,8),catalog('cisco-asa','Cisco ASA',true,'running',null,0,0)]},
 {...common,vendor:'microsoft',source_kind:'native',products:[product('11923','Windows Server 2022',false)],catalogs:[]},
 {...common,...snapshot,vendor:'juniper',source_kind:'cvelist',products:[product('junos os','Junos OS',true)],vendor_eol_count:1},
 {...common,...snapshot,vendor:'palo_alto',source_kind:'cvelist',enabled:false,ready:false,available:100,catalog_state:'paused',products:[product('pan-os','PAN-OS',true)]},
 {...common,...snapshot,vendor:'ubiquiti',source_kind:'cvelist',lifecycle_refresh_state:'failed',vendor_eol_count:0,products:[product('unifi os','UniFi OS',true),product('unifi switches','UniFi Switches',true)],selected_products:['unifi os'],product_inventory_counts:{'unifi os':0,'unifi switches':3},excluded_inventory:3,unrecognized_inventory:1},
 {...common,...snapshot,vendor:'mikrotik',source_kind:'cvelist',catalog_state:'failed',lifecycle_count:0,products:[product('routeros','RouterOS',true)]},
 {...common,vendor:'hpe',source_kind:'direct',catalog_supported:false,deployment_available:false,selected_products:['aos-s'],products:[product('aos-s','AOS-Switch (AOS-S)',false)]},
 {...common,...snapshot,vendor:'netgate',source_kind:'direct',products:[product('pfsense ce','pfSense CE',true,'software'),product('pfsense plus','pfSense Plus',true,'software')]},
];
const details=Object.fromEntries(rows.map(({products,selected_products,...row})=>[row.vendor,{...row,module_enabled:row.enabled,history:{mode:row.source_kind==='cvelist'?'archive':row.source_kind==='direct'?'direct':row.vendor==='microsoft'?'msrc':'combined',years:3,latest:native,ready:row.ready,available:row.retained,enabled:row.enabled,...(row.vendor==='microsoft'?{confirmed_months:36,known_months:36}:{})}}]));
details.cvelist={shared_download:true,enabled_modules:3,download:{state:'success',checked_at:time,last_success_at:time,git_commit:'a'.repeat(40),parse_failures:0}};
const definition='Catalog counts include retained releases and models for selected and excluded products.';
const stored='Stored advisories: unique retained vendor bulletins or CVEs, not revisions or device hits. Current history and product selection may cover fewer records.';
async function record(page,label,info,scan){
 await page.evaluate(()=>document.fonts.ready);
 await page.screenshot({path:info.outputPath(label+'.png'),animations:'disabled',fullPage:true});
 if(ace&&scan){const report=await ace.scan(page,label);await fs.writeFile(info.outputPath(label+'.native.json'),JSON.stringify(report));console.log('ACE',label,JSON.stringify(report.summary.counts));}
}
for(const [width,theme,operator] of [[1512,'dark',true],[1065,'light',true],[390,'light',false],[320,'light',false]])test(`retained and selected catalog coverage ${width} ${theme} ${operator?'Operator':'Viewer'}`,async({page},info)=>{
 test.setTimeout(120000);
 await page.setViewportSize({width,height:900});await page.clock.setFixedTime(new Date('2026-12-29T11:10:00Z'));await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 const blocked=[],writes=[];
 const origin=new URL(info.project.use.baseURL).origin;
 await page.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url());
  if(u.origin!==origin){blocked.push(u.origin);return route.abort();}
  if(req.method()!=='GET'){writes.push(req.method()+' '+u.pathname);return route.abort();}
  const ok=json=>route.fulfill({json});
  switch(u.pathname){
   case '/auth/session':return ok({authenticated:true,role:operator?'operator':'viewer',auth_mode:'local',can_manage_accounts:operator});
   case '/api/context':return ok({vendor_modules:true,archive_modules:true,source_details_by_vendor:details,source_health_by_vendor:{fortinet:{latest_run:native,last_complete_sync:time},cisco:{latest_run:native,last_complete_sync:time}}});
   case '/api/vendor-modules':return ok({items:operator?rows:rows.map(({product_inventory_counts,...r})=>({...r,excluded_inventory:0,unrecognized_inventory:0})),can_manage:operator,archive_status:details.cvelist.download});
   case '/api/sources/history':return ok({years:3,cutoff_year:2024,can_manage:operator});
   case '/api/sources/msrc':return ok({available:true,can_manage:operator,automatic_enabled:true,module_paused:false,queued:null,running:false,status:'COMPLETE',month:'2026-Dec',finished:time,success:time,index_status:'COMPLETE',index_checked:time,confirmed_months:36,known_months:36});
   case '/api/kev/sync':return ok({phase:'ready',enabled:true,can_manage:operator,last_result:'success',last_finished_at:time,last_success_at:time,catalog_released_at:time});
   case '/api/cisco-checker':return ok({phase:'not_configured',can_manage:operator});
  }
  if(/^\/(api|auth)\//.test(u.pathname))return ok({items:[],total:0,has_more:false});
  if(!process.env.COVERAGE_OFFLINE)return route.continue();
  const relative=u.pathname==='/'?'index.html':decodeURIComponent(u.pathname.slice(1));
  const file=path.resolve(dist,relative);
  if(!file.startsWith(dist)||!await fs.stat(file).then(x=>x.isFile(),()=>false))return route.fulfill({status:404,body:''});
  return route.fulfill({path:file,headers:{'Content-Security-Policy':"frame-ancestors 'none'"}});
 });
 for(const source of [true,false]){
  const name=source?'Vendors':'Advisory sources';
  await page.goto(source?'/#/settings/sources':'/#/system');
  const table=page.getByRole('table',{name,exact:true});await expect(table).toBeVisible();
  const definitions=page.getByRole('button',{name:'Count definitions',exact:true});await definitions.press('Enter');
  await expect(page.getByText(definition,{exact:true})).toBeVisible();
  await expect(page.getByText(stored,{exact:true})).toBeVisible();
  await definitions.press('Escape');
  if(source){
   await expect(table.getByRole('switch')).toHaveCount(operator?9:0);
   const search=page.getByRole('searchbox',{name:'Search vendors'});
   await search.fill('MikroTik');await expect(table.locator('tr[data-parent-row=true]')).toHaveCount(1);
   await search.fill('does-not-exist');await expect(page.getByText('No matching vendors')).toBeVisible();
   await search.fill('');await expect(table.locator('tr[data-parent-row=true]')).toHaveCount(9);
  }
  const expand=table.getByRole('button',{name:'Expand all',exact:true});
  if(width===1512)await expand.click();else await expand.press('Enter');
  const expanded=table.locator(source?'[id^="vendor-modules-row-"]':'[id^="sync-sources-row-"]');
  await expect(expanded).toHaveCount(source?9:10);
  if(source)for(const detail of await expanded.getByRole('button',{name:'Coverage details',exact:true}).all())await detail.press('Enter');
  else for(const button of await expanded.getByRole('button',{name:'Coverage and catalog'}).all())await button.click();
  const coverage=expanded.locator('.source-history-details').filter({has:page.getByRole('heading',{name:'Catalog coverage',exact:true})});
  await expect(coverage).toHaveCount(source?8:9);
  await expect(coverage.locator('p')).toHaveCount(0);
  await expect(coverage.locator('dl.record-facts')).toHaveCount(source?8:9);
  const eol=coverage.getByText('Marked EOL by vendor',{exact:true});
  await expect(eol).toHaveCount(1);await expect(eol.locator('..').locator('dd')).toHaveText('1');
  for(const copy of ['1 of 1 selected catalogs synced','Same advisory sync','Advisories only; no verified firmware catalog.','Catalyst 2960-S, 2960-X/XR, 3560-X and 3750-X: documented 15.2E releases.','Catalyst 9200, 9300, 9500 and 9800: 17.15 and 17.18.','Other models and upgrade paths are unverified.','Software releases only','Software releases and hardware identities','Model compatibility and upgrade paths are not verified.','Hardware lifecycle dates do not establish software support dates.','Model-to-release compatibility is not verified.','No verified model lifecycle evidence.','Source unavailable; setting retained.','Last verified catalog retained if available.','Unavailable; prior verified statuses retained if available.'])await expect(coverage.getByText(copy,{exact:true})).toHaveCount(source&&copy==='Same advisory sync'?0:1);
  if(source){
   await expect(table.getByRole('table',{name:'Fortinet catalogs'})).toHaveCount(0);
   for(const vendor of ['fortinet','cisco']){
    const field=table.locator('#vendor-modules-row-'+vendor+' .source-history-details').locator('dt').filter({hasText:/^Selected products without a verified catalog$/});
    await expect(field).toHaveCount(0);
   }
   await expect(expanded.getByText('FortiClient',{exact:true})).toBeVisible();
  }else await expect(table.getByRole('table',{name:'Fortinet catalogs'}).getByText('Excluded',{exact:true})).toBeVisible();
  await expect(table.getByText('19 releases, 9 models',{exact:true})).toBeVisible();
  if(source){await expect(table.getByText('3 active devices use excluded products')).toHaveCount(operator?1:0);await expect(table.getByText('1 active device has an unrecognized product identity')).toHaveCount(operator?1:0);}
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await record(page,(source?'sources':'status')+'-expanded-'+width,info,width===1512||width===320);
  const collapse=table.getByRole('button',{name:'Collapse all',exact:true});await collapse.press('Space');await expect(expanded).toHaveCount(0);await expect(expand).toBeFocused();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 }
 expect(blocked).toEqual([]);expect(writes).toEqual([]);
});

for(const [width,theme,operator] of [[1512,'dark',true],[1065,'light',false],[390,'dark',true],[320,'light',false]])test(`authoritative catalog status distinctions ${width} ${theme} ${operator?'Operator':'Viewer'}`,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 const vendor=(vendor,updates)=>({...rows.find(row=>row.vendor===vendor),...updates});
 const makeRows=(variant)=>[
  vendor('fortinet',{catalogs:[catalog('fortios','FortiOS',true,variant===3?'ready':'disabled','success',10,5),catalog('fortimanager','FortiManager',variant===3?undefined:false,'excluded','success',9,4)]}),
  vendor('cisco',variant===0?{selected_products:['aireos'],catalogs:[catalog('cisco-iosxe','Cisco IOS XE',false,'excluded','success',20,8),catalog('cisco-asa','Cisco ASA',false,'excluded',null,0,0)]}:variant===1?{selected_products:['ios_xe'],enabled:false,catalogs:[catalog('cisco-iosxe','Cisco IOS XE',true,'paused','success',20,8),catalog('cisco-asa','Cisco ASA',false,'excluded',null,0,0)]}:variant===2?{catalogs:[catalog('cisco-iosxe','Cisco IOS XE',true,'ready','success',20,8),catalog('cisco-asa','Cisco ASA',true,'disabled',null,0,0)]}:{catalogs:[],release_count:20,model_count:8}),
  vendor('microsoft',{deployment_available:false}),
  vendor('juniper',{catalog_state:variant===2?'unknown':'success',vendor_eol_count:variant===0?0:variant===1?null:1}),
  vendor('palo_alto',{deployment_available:false}),vendor('ubiquiti',{catalog_state:'pending',...(variant===3?{catalog_supported:false,selected_products:['unifi network application'],products:[product('unifi os','UniFi OS',true),product('unifi network application','UniFi Network Application',false)]}:{})}),
  vendor('mikrotik',{}),
  vendor('hpe',{deployment_available:variant!==2,...(variant===3?{catalogs:[]}:{})}),
  vendor('netgate',{catalog_state:undefined,release_count:undefined,model_count:undefined,catalog_supported:undefined}),
 ];
 for(let variant=0;variant<4;variant++){
  await page.unrouteAll({behavior:'wait'});
  const data=makeRows(variant), detail=Object.fromEntries(data.map(row=>[row.vendor,{...details[row.vendor],...row,module_enabled:row.enabled}]));
  Object.assign(detail,{cvelist:details.cvelist});
  const writes=[],external=[],origin=new URL(info.project.use.baseURL).origin;
  await page.route('**/*',route=>{
   const req=route.request(),u=new URL(req.url());
   if(u.origin!==origin){external.push(u.origin);return route.abort();}
   if(req.method()!=='GET'){writes.push(req.method()+' '+u.pathname);return route.abort();}
   const ok=json=>route.fulfill({json});
   switch(u.pathname){
    case '/auth/session':return ok({authenticated:true,role:operator?'operator':'viewer',auth_mode:'local',can_manage_accounts:operator});
    case '/api/context':return ok({vendor_modules:true,archive_modules:true,source_details_by_vendor:detail,source_health_by_vendor:{fortinet:{latest_run:native,last_complete_sync:time},cisco:{latest_run:native,last_complete_sync:time}}});
    case '/api/vendor-modules':return ok({items:data,can_manage:operator});
    case '/api/sources/history':return ok({years:3,cutoff_year:2024,can_manage:operator});
    case '/api/sources/msrc':return ok({available:false,can_manage:operator});
    case '/api/kev/sync':return ok({phase:'ready',enabled:true,can_manage:operator,last_result:'success'});
   }
   if(/^\/(api|auth)\//.test(u.pathname))return ok({items:[],total:0,has_more:false});
   return route.continue();
  });
  for(const source of [true,false]){
   await page.goto(source?'/#/settings/sources':'/#/system');
   const table=page.getByRole('table',{name:source?'Vendors':'Advisory sources',exact:true});
   if(!source){
    await table.getByRole('button',{name:'Expand all',exact:true}).press('Enter');
    for(const button of await table.getByRole('button',{name:'Coverage and catalog'}).all())await button.click();
   }
   const aliases={'Fortinet':'fortinet','Cisco':'cisco','Palo Alto Networks':'palo_alto','HPE Aruba':'hpe','Microsoft':'microsoft','MikroTik':'mikrotik','Netgate':'netgate','Juniper':'juniper','Ubiquiti':'ubiquiti'};
   const cell=name=>source?table.locator('tr[data-parent-row=true]').filter({hasText:name}).locator('[data-table-column="catalog"], dl.record-facts > div:has(>dt:text-is("Catalog")) dd'):
    table.locator('#sync-sources-row-'+aliases[name]).locator('dl.record-facts > div:has(>dt:text-is("Catalog")) dd');
   await expect(cell('Fortinet')).toContainText(variant===3?'Unavailable':'Off');await expect(cell('Fortinet')).toContainText('19 releases, 9 models');
   await expect(cell('Cisco')).toContainText(['No selected catalogs','Paused','Partial','Unavailable'][variant]);
   await expect(cell('Cisco')).toContainText('20 releases, 8 models');
   await expect(cell('Palo Alto Networks')).toContainText('Unavailable');
   await expect(cell('HPE Aruba')).toContainText(variant===2?'Unavailable':'No verified catalog');
   await expect(cell('Microsoft')).toContainText('Windows build data (MSRC)');
   await expect(cell('MikroTik')).toContainText('Refresh failed');
   await expect(cell('Netgate')).toContainText('No catalog status recorded');
   await expect(cell('Juniper')).toContainText(variant===2?'Unavailable':source?'1 product':'Synced');
   await expect(cell('Ubiquiti')).toContainText(variant===3?'No catalog in selection':'Pending');
   await expect(cell('Ubiquiti')).toContainText('40 releases, 10 models');
   const all=table.getByRole('button',{name:'Expand all',exact:true});
   if(source){
    if(width===1512)await all.click();else await all.press('Enter');
    for(const detail of await table.getByRole('button',{name:'Coverage details',exact:true}).all())await detail.press('Enter');
   }
   await expect(table.getByText('Last verified catalog retained if available.',{exact:true})).toBeVisible();
   const eol=table.getByText('Marked EOL by vendor',{exact:true});
   await expect(eol).toHaveCount(1);
   const eolValue=eol.locator('..').locator('dd');
   if(variant===0)await expect(eolValue).toHaveText('0');
   if(variant===1){await expect(eolValue.getByText('—',{exact:true})).toBeVisible();await expect(eolValue).toContainText('Not recorded');}
   if(variant===3&&!source){
    const unknown=table.getByRole('table',{name:'Fortinet catalogs'}).getByRole('row').filter({hasText:'FortiManager'});
    await expect(unknown).toContainText('Not recorded');
   }
   expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
   await record(page,(source?'catalog-sources':'catalog-system')+'-'+variant,info,variant===0&&(width===1512||width===320));
  }
  expect(writes).toEqual([]);expect(external).toEqual([]);
 }
});
