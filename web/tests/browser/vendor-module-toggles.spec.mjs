import {expect,test} from '@playwright/test';

const now='2026-12-29T11:00:00Z';
const definitions=[
 ['fortinet','Fortinet','native',true],['cisco','Cisco','native',true],['microsoft','Microsoft','native',false],
 ['hpe','HPE Aruba','direct',true],['netgate','Netgate','direct',false],['juniper','Juniper','cvelist',true],
 ['palo_alto','Palo Alto Networks','cvelist',false],['ubiquiti','Ubiquiti','cvelist',true],['mikrotik','MikroTik','cvelist',false],
];
const complete={status:'COMPLETE',completed_at:now,attempted:100,imported:90,failure_count:0,pending_count:0};
const path='/api/vendor-modules';
const initialRows=()=>definitions.map(([vendor,,source_kind,enabled],index)=>({
 vendor,source_kind,enabled,ready:enabled,deployment_available:true,retained:100+index,available:100+index,
 product_generation:0,selected_products:null,products:[{id:'synthetic-'+vendor,name:'Synthetic firmware and software product '+vendor,catalog:true,catalog_kind:'firmware'}],
 latest_run:complete,last_complete_sync:now,catalog_state:enabled?'success':'paused',
 release_count:20,model_count:10,compatibility_count:0,lifecycle_count:0,unresolved_groups:0,
}));
function switchFor(table,name){return table.getByRole('switch',{name:'Automatic sync for '+name,exact:true});}
const face=control=>control.locator('..').locator('.cds--toggle__appearance');
async function fixture(page,{operator=true,offline=false}={}){
 let rows=initialRows(),blockPut=null,blockGet=null,fail=false;
 if(offline)rows=rows.map(row=>['fortinet','mikrotik'].includes(row.vendor)?{...row,deployment_available:false}:row);
 const writes=[],external=[];
 await page.route('**/*',async route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==new URL(page.url().startsWith('http')?page.url():request.url()).origin){external.push(url.href);return route.abort();}
  const json=value=>route.fulfill({json:value});
  if(url.pathname==='/auth/session')return json({authenticated:true,auth_mode:'local',username:operator?'synthetic-operator':'synthetic-viewer',can_manage_accounts:operator});
  if(url.pathname==='/api/context')return json({vendor_modules:true,archive_modules:true,source_health_by_vendor:{}});
  if(url.pathname==='/api/sources/history')return json({years:3,cutoff_year:2024,can_manage:operator});
  if(url.pathname==='/api/sources/msrc')return json({available:true,module_paused:!rows.find(row=>row.vendor==='microsoft').enabled});
  if(url.pathname===path){
   if(blockGet)await blockGet;
   return json({items:rows,can_manage:operator,archive_status:{state:'success',git_commit:'c'.repeat(40),last_success_at:now}});
  }
  if(url.pathname.startsWith(path+'/')&&request.method()==='PUT'){
   const [vendor,state]=url.pathname.slice(path.length+1).split('/');
   writes.push([vendor,state]);
   if(blockPut)await blockPut;
   if(fail)return route.fulfill({status:503,json:{error:{code:'SYNTHETIC_FAILED'}}});
   rows=rows.map(row=>row.vendor===vendor?{...row,enabled:state==='enabled',ready:state==='enabled',catalog_state:state==='enabled'?'success':'paused'}:row);
   return json({enabled:state==='enabled'});
  }
  if(/^\/(api|auth)\//.test(url.pathname))return json({items:[],total:0,has_more:false});
  return route.continue();
 });
 return {writes,external,setFailure:value=>fail=value,
  holdPut(){let release;blockPut=new Promise(resolve=>release=resolve);return ()=>{blockPut=null;release();};},
  holdGet(){let release;blockGet=new Promise(resolve=>release=resolve);return ()=>{blockGet=null;release();};}};
}
async function assertBlankRowArea(page,table,control,name,writes){
 const wrapper=control.locator('..');
 await wrapper.scrollIntoViewIfNeeded();
 const point=await wrapper.evaluate(el=>{
  const box=el.getBoundingClientRect(),parent=el.parentElement.getBoundingClientRect();
  const x=parent.right-5,y=box.top+box.height/2;
  return {x,y,blank:x>box.right+3,inside:el.contains(document.elementFromPoint(x,y)),width:box.width,parent:parent.width};
 });
 expect(point.width).toBeLessThanOrEqual(point.parent+1);
 if(!point.blank)return;
 expect(point.inside).toBe(false);
 const before=writes.length,checked=await control.getAttribute('aria-checked');
 const expand=table.getByRole('button',{name:'Coverage for '+name,exact:true});
 await expect(expand).toHaveAttribute('aria-expanded','false');
 await page.mouse.click(point.x,point.y);
 await expect(control).toHaveAttribute('aria-checked',checked);
 expect(writes).toHaveLength(before);
 // The existing row-click disclosure shortcut remains functional outside the switch.
 await expect(expand).toHaveAttribute('aria-expanded','true');
 await expand.press('Enter');
 await expect(expand).toHaveAttribute('aria-expanded','false');
}

for(const [width,light] of [[1512,false],[1065,false],[390,false],[320,false],[1512,true]])test('all nine vendor switches preserve verified state and disclosure at '+width+(light?' light':' dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const f=await fixture(page);await page.goto('/#/settings/sources');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const table=page.getByRole('table',{name:'Vendors'});
 await expect(table.getByRole('switch')).toHaveCount(9);
 if(width===1512)await expect(table.getByRole('columnheader',{name:'Enabled',exact:true})).toBeVisible();
 await expect(table.getByRole('columnheader',{name:'Actions',exact:true})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('vendor-toggles.png'),fullPage:true,animations:'disabled'});
 await table.getByRole('button',{name:'Expand all',exact:true}).press('Enter');
 await expect(table.locator('[id^="vendor-modules-row-"]')).toHaveCount(9);
 await expect(table.getByText('Synthetic firmware and software product fortinet',{exact:true})).toBeVisible();
 await table.getByRole('button',{name:'Collapse all',exact:true}).press('Space');
 await expect(table.locator('[id^="vendor-modules-row-"]')).toHaveCount(0);
 for(const [vendor,name,,enabled] of definitions){
  const control=switchFor(table,name);
  await expect(control).toHaveAttribute('aria-checked',String(enabled));
  if(vendor==='palo_alto'||vendor==='fortinet')await assertBlankRowArea(page,table,control,name,f.writes);
  const before=f.writes.length;
  await expect(control).toBeEnabled();
  await face(control).click();await expect(control).toHaveAttribute('aria-checked',String(!enabled));
  await expect(control).toBeEnabled();
  await expect(table.getByRole('button',{name:'Coverage for '+name,exact:true})).toHaveAttribute('aria-expanded','false');
  await control.press('Space');await expect(control).toHaveAttribute('aria-checked',String(enabled));
  await expect(control).toBeFocused();
  await expect(control).toBeEnabled();
  expect(f.writes.slice(before)).toEqual([[vendor,enabled?'disabled':'enabled'],[vendor,enabled?'enabled':'disabled']]);
  await expect(table.getByRole('button',{name:'Coverage for '+name,exact:true})).toHaveAttribute('aria-expanded','false');
 }
 const search=page.getByRole('searchbox',{name:'Search vendors'});
 await search.fill('not-a-vendor');
 await expect(page.getByText('No matching vendors')).toBeVisible();
 await expect(table.getByRole('switch')).toHaveCount(0);
 await search.fill('Palo Alto');
 await expect(table.getByRole('switch')).toHaveCount(1);
 await table.screenshot({path:info.outputPath('filtered-vendor.png'),animations:'disabled'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(f.external).toEqual([]);
});

test('operator offline controls are disabled and Viewer has no switch controls',async({page},info)=>{
 await page.setViewportSize({width:1512,height:900});
 const f=await fixture(page,{offline:true});await page.goto('/#/settings/sources');
 const table=page.getByRole('table',{name:'Vendors'});
 for(const [name,enabled] of [['Fortinet',true],['MikroTik',false]]){
  const control=switchFor(table,name);
  await expect(control).toBeDisabled();
  await expect(control).toHaveAttribute('aria-checked',String(enabled));
  await expect(control.locator('xpath=ancestor::tr[1]')).toContainText('Unavailable');
  await face(control).click({force:true});expect(f.writes).toEqual([]);
 }
 await table.screenshot({path:info.outputPath('offline.png'),animations:'disabled'});
 await page.unrouteAll();
 const viewer=await fixture(page,{operator:false,offline:true});await page.reload();
 await expect(table.getByRole('switch')).toHaveCount(0);
 await expect(table.getByRole('columnheader',{name:'Enabled'})).toHaveCount(1)
 await expect(table.locator('tr[data-parent-row=true]').filter({hasText:'Fortinet'}).getByText('On',{exact:true})).toBeVisible();
 await expect(table.locator('tr[data-parent-row=true]').filter({hasText:'MikroTik'}).getByText('Off',{exact:true})).toBeVisible();
 await expect(table.getByText('Fortinet',{exact:true})).toBeVisible();
 await expect(table.getByText('Unavailable',{exact:true}).first()).toBeVisible();
 expect(viewer.writes).toEqual([]);
});

test('switch stays last verified and single-flight through PUT and GET; failed mutation can retry',async({page},info)=>{
 const f=await fixture(page);await page.goto('/#/settings/sources');
 const table=page.getByRole('table',{name:'Vendors'}),control=switchFor(table,'Palo Alto Networks');
 await expect(control).not.toBeChecked();
 const releasePut=f.holdPut();await control.press('Space');
 await expect.poll(()=>f.writes.length).toBe(1);
 await expect(control).toBeDisabled();await expect(control).not.toBeChecked();
 // A rapid second pointer input and another vendor keyboard action cannot enqueue new requests.
 await face(control).click({force:true});await switchFor(table,'Fortinet').press('Space');
 expect(f.writes).toEqual([['palo_alto','enabled']]);
 const releaseGet=f.holdGet();releasePut();
 await expect(control).toBeDisabled();await expect(control).not.toBeChecked();
 await page.screenshot({path:info.outputPath('pending-verified-off.png'),animations:'disabled'});
 releaseGet();await expect(control).toBeChecked();await expect(control).toBeEnabled();
 f.setFailure(true);await control.press('Space');
 await expect(page.getByText('Could not change the vendor selection.',{exact:true})).toBeVisible();
 await expect(control).toBeChecked();await expect(control).toBeEnabled();
 await page.screenshot({path:info.outputPath('failed-retained-on.png'),animations:'disabled'});
 f.setFailure(false);await control.press('Space');await expect(control).not.toBeChecked();await expect(control).toBeEnabled();
 await expect(page.getByText('Could not change the vendor selection.',{exact:true})).toHaveCount(0);
 expect(f.writes).toEqual([['palo_alto','enabled'],['palo_alto','disabled'],['palo_alto','disabled']]);
});
