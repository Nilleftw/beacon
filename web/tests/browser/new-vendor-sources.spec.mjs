import {chooseDeviceProduct,chooseDeviceSite} from './device-form-helpers.mjs';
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

for(const [width,light,viewer] of [[1512,false,false],[1192,false,false],[1065,false,false],[390,false,false],[320,false,false],[1512,true,false],[320,false,true]])test('new vendor Sources and System statuses '+width+(viewer?' Viewer':light?' Light':''),async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.clock.setFixedTime(new Date(now));
 let modules=structuredClone(rows),calls=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  const json=value=>route.fulfill({json:value});
  if(path==='/auth/session')return json({authenticated:true,auth_mode:'local',can_manage_accounts:!viewer});
  if(path==='/api/context')return json({vendor_modules:true,archive_modules:true,source_details_by_vendor:{...Object.fromEntries(modules.map(row=>[row.vendor,details(row)])),cvelist:{shared_download:true,enabled_modules:1,download:archive}}});
  if(path==='/api/vendor-modules')return json({items:modules,can_manage:!viewer,archive_status:archive});
  if(path==='/api/sources/sync-history')return json(response(modules.filter(row=>row.latest_run).map(row=>({...row.latest_run,id:row.vendor,vendor:row.vendor,kind:'current'}))));
  if(path==='/api/sources/history')return json({years:3,cutoff_year:2024,can_manage:!viewer});
  if(path.startsWith('/api/vendor-modules/hpe/')&&request.method()==='PUT'){
   const enabled=path.endsWith('/enabled');calls.push(enabled);
   modules=modules.map(row=>row.vendor==='hpe'?{...row,enabled}:row);return json({enabled});
  }
  return json(response([]));
 });
 const shot=async(name)=>{await page.evaluate(()=>document.fonts.ready);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);await page.screenshot({path:info.outputPath(name+'.png'),animations:'disabled'});};
 await page.goto('/#/settings/sources');const table=page.getByRole('table',{name:'Vendors'});
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(table.getByText('HPE Aruba',{exact:true})).toBeVisible();
 const row=name=>table.locator('tr[data-parent-row=true]').filter({hasText:name});
 await expect(row('HPE Aruba')).toContainText('No verified catalog');
 await expect(row('HPE Aruba')).toContainText('OK');
 await expect(row('Netgate')).toContainText('Partial');
 await expect(row('Netgate')).not.toContainText('Limited coverage');
 await expect(row('Netgate')).toContainText('2 products');
 await expect(row('MikroTik')).toContainText('Indexed');
 await expect(row('MikroTik')).not.toContainText('Limited coverage');
 await expect(table.getByRole('columnheader',{name:'Module',exact:true})).toHaveCount(0);
 await expect(table.locator('.cds--icon-indicator--informative')).toHaveCount(0);
 await row('HPE Aruba').scrollIntoViewIfNeeded();await shot('new-vendor-modules');
 await table.getByRole('button',{name:'Coverage for Netgate'}).press('Enter');
 const netgateDetails=table.locator('#vendor-modules-row-netgate');
 await netgateDetails.getByRole('button',{name:'Coverage details',exact:true}).press('Enter');
 await expect(netgateDetails.getByText('Signed security advisories',{exact:true})).toBeVisible();
 await expect(netgateDetails.getByText('52 releases, 14 models',{exact:true})).toBeVisible();
 await expect(table.getByText('Model compatibility and upgrade paths are not verified.',{exact:true})).toBeVisible();
 await expect(table.getByText('With hardware lifecycle dates',{exact:true}).locator('..')).toContainText('7');
 for(const name of ['pfSense CE','pfSense Plus']){
  if(viewer)await expect(table.locator('span').and(page.getByText(name,{exact:true}))).toBeVisible();
  else await expect(table.getByRole('checkbox',{name:name+', Catalog supported',exact:true})).toBeChecked();
 }
 await expect(table.getByText('* Advisories only',{exact:true})).toHaveCount(0);
 await shot('new-product-coverage');
 await table.getByRole('button',{name:'Coverage for Netgate'}).click();
 if(!viewer){await table.getByRole('switch',{name:'Automatic sync for HPE Aruba'}).press('Space');await expect(table.getByRole('switch',{name:'Automatic sync for HPE Aruba'})).not.toBeChecked();await table.getByRole('switch',{name:'Automatic sync for HPE Aruba'}).locator('..').locator('.cds--toggle__appearance').click();await expect(table.getByRole('switch',{name:'Automatic sync for HPE Aruba'})).toBeChecked();expect(calls).toEqual([false,true]);}
 else await expect(table.getByRole('switch',{name:'Automatic sync for HPE Aruba'})).toHaveCount(0);
 await page.goto('/#/system');
 const sources=page.getByRole('table',{name:'Advisory sources'});
 await expect(sources.getByRole('row').filter({hasText:'HPE / Aruba'})).toContainText('OK');
 await expect(sources.getByRole('row').filter({hasText:'Netgate'})).toContainText('Partial');
 await expect(sources.getByRole('row').filter({hasText:'MikroTik'})).toContainText('Indexed');
 await sources.getByRole('button',{name:'History details for HPE Aruba'}).press('Enter');
 await sources.getByRole('button',{name:'Coverage and catalog'}).click();
 await expect(sources.getByText('The official vendor source is checked',{exact:false})).toBeVisible();
 await sources.getByRole('button',{name:'History details for HPE Aruba'}).scrollIntoViewIfNeeded();await shot('new-source-history');
 await page.getByRole('tab',{name:'Sync history',exact:true}).click();
 const history=page.getByRole('table',{name:'Sync history'});
 await expect(history.getByRole('row').filter({hasText:'Netgate'})).toContainText('12');
 await expect(history.getByRole('row').filter({hasText:'Netgate'})).not.toContainText('scanned');
});

for(const width of [1512,1065,390,320])test('manually recording supported software families at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  const json=value=>route.fulfill({json:value});
  if(path==='/auth/session')return json({authenticated:true,auth_mode:'local',can_manage_accounts:true});
  if(path==='/api/msp/workspaces')return json(response([{id:'lab',name:'Synthetic customer',can_manage:true,can_record:true}]));
  if(path==='/api/sites')return json(response([{id:'site',name:'Synthetic site'}]));
  if(path==='/api/assets'&&request.method()==='POST'){writes.push(request.postDataJSON());return json({id:'synthetic-'+writes.length});}
  return json(response([]));
 });
 for(const [product,vendor,key,version] of [
  ['AOS-CX','hpe','aos-cx','10.13.1000'],['AOS-Switch (AOS-S)','hpe','aos-s','16.11.0032'],['RouterOS','mikrotik','routeros','7.24.2'],
  ['pfSense CE','netgate','pfsense ce','2.8.1'],['pfSense Plus','netgate','pfsense plus','26.03'],
  ['Meraki MX','cisco','meraki_mx','19.1.1'],['Meraki Z','cisco','meraki_z','19.1.1'],
  ['Meraki MR','cisco','meraki_mr','31.1.1'],['Meraki MS','cisco','meraki_ms','17.1.1'],
 ]){
  await page.goto('/#/assets/new');
  await chooseDeviceSite(page);
  await page.getByLabel('Hostname',{exact:true}).fill('synthetic-'+writes.length);
  await chooseDeviceProduct(page,({hpe:'HPE Aruba',mikrotik:'MikroTik',netgate:'Netgate',cisco:'Cisco'})[vendor],product);
  await expect(page.getByText('No documented releases for this selection.')).toBeVisible();
  const firmware=page.getByRole('combobox',{name:'Installed firmware version'});
  await firmware.fill(version);await firmware.press('Enter');
  await expect(page.getByRole('button',{name:'Add device',exact:true})).toBeEnabled();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:info.outputPath(key.replaceAll(' ','-')+'.png'),animations:'disabled'});
  await page.getByRole('button',{name:'Add device',exact:true}).click();
  await expect.poll(()=>writes.length).toBe(['AOS-CX','AOS-Switch (AOS-S)','RouterOS','pfSense CE','pfSense Plus','Meraki MX','Meraki Z','Meraki MR','Meraki MS'].indexOf(product)+1);
  expect(writes.at(-1)).toMatchObject({vendor,product:key,version,site_id:'site'});
  await expect(page).toHaveURL(new RegExp('/device/synthetic-'+writes.length+'$'));
 }
});
