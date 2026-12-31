import {expect,test} from '@playwright/test';

const origin='https://netbox.example.test';
const importHash='a'.repeat(64),writeHash='b'.repeat(64);
const customer='00000000-0000-4000-8000-000000000001',site='00000000-0000-4000-8000-000000000002',asset='00000000-0000-4000-8000-000000000003';
test.describe.configure({mode:'parallel'});
const initial={available:true,allowed_origin:origin,configured:false,origin:null,firmware_field:null,read_token_set:false,write_token_set:false,tested:false,enabled:false,writeback_enabled:false,generation:0,connection_id:null,netbox_version:null};
const networkProducts=[{vendor:'fortinet',products:[{id:'fortios',name:'FortiOS'}]},{vendor:'cisco',products:[{id:'ios_xe',name:'Cisco IOS XE'}]},{vendor:'microsoft',products:[{id:'windows server',name:'Windows Server'}]}];
const devices=Array.from({length:30},(_,index)=>({id:11+index,name:index===0?'router-alpha':index===1?'router-beta':'device-'+(11+index),tenant_id:3,tenant_name:'Synthetic NetBox tenant',site_id:4,site_name:'Synthetic remote site',device_type_id:5,model:index===0?'Synthetic very long model identifier with a detailed hardware suffix for layout verification':'Synthetic model',manufacturer:'Synthetic manufacturer',manufacturer_id:6,platform:'Synthetic platform',platform_id:7,firmware:'7.4.13',firmware_field:'firmware_version',last_updated:'2026-12-29T12:00:00Z',status:'active',etag:'"synthetic"'}));

async function setup(page,{operator=true,available=true,enabled=false,conflict=false,testFailure=false,version='4.7.8',empty=false}={}){
 let state={...initial,available,...(enabled?{configured:true,origin,firmware_field:'firmware_version',read_token_set:true,write_token_set:true,tested:true,enabled:true,writeback_enabled:true,netbox_version:version}:{})};
 const calls=[],external=[];
 page.on('request',req=>{if(new URL(req.url()).origin!==new URL(page.url()).origin&&page.url()!=='about:blank')external.push(req.url());});
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),url=new URL(request.url()),p=url.pathname,m=request.method();
  const body=request.postDataJSON();if(p.startsWith('/api/settings/netbox'))calls.push({p,m,body,workspace:url.searchParams.get('workspace_id')});
  const result=json=>route.fulfill({json});
  const items=rows=>result({items:rows,has_more:false,total:rows.length});
  if(p==='/auth/session')return result({authenticated:true,auth_mode:'local',can_manage_accounts:operator,can_manage_sso:operator,role:operator?'operator':'viewer'});
  if(p==='/api/context')return result({tenant_id:customer,name:'Synthetic Beacon customer',can_assign_team:operator});
  if(p==='/api/msp/workspaces')return items([{id:customer,name:'Synthetic Beacon customer',can_write_devices:operator,can_manage:operator,can_record:operator},{id:'other',name:'Read-only customer',can_write_devices:false}]);
  if(p==='/api/sites')return items([{id:site,name:'Synthetic Beacon site',retired_at:null},{id:'retired',name:'Retired site',retired_at:'2026-12-29'}]);
  if(p==='/api/vendor-modules')return items(networkProducts);
  if(p==='/api/settings/netbox'){
   if(!operator)return route.fulfill({status:403,json:{}});
   if(m==='GET')return result(state);
   state={...state,origin,configured:true,firmware_field:body.firmware_field,read_token_set:true,write_token_set:body.write_token!==undefined?Boolean(body.write_token):state.write_token_set,tested:false,enabled:false,writeback_enabled:false,generation:state.generation+1,connection_id:'synthetic-connection'};
   return result(state);
  }
  if(p==='/api/settings/netbox/test'){if(testFailure){state={...state,tested:false,enabled:false,writeback_enabled:false,netbox_version:null};return route.fulfill({status:502,json:{detail:{code:'NETBOX_SOURCE_ERROR'}}});}state={...state,tested:true,netbox_version:version};return result(state);}
  if(p==='/api/settings/netbox/enabled'){state={...state,...body};return result(state);}
  if(p==='/api/settings/netbox/devices')return items(empty?[]:devices);
  if(p==='/api/settings/netbox/import/preview')return result({rows:body.devices.map(row=>({device_id:row.device_id,name:devices.find(device=>device.id===row.device_id).name,manufacturer:'Synthetic manufacturer',model:'Synthetic model',platform:'Synthetic platform',source_version:'7.4.13',current_version:row.device_id===11?null:'7.4.12',action:conflict?'conflict':row.device_id===11?'create':'update',reason:conflict?'Remote device changed':'Reviewed source observation',asset_id:row.device_id===11?null:asset,vendor:row.vendor,product:row.product})),approval_hash:importHash,can_commit:!conflict});
  if(p==='/api/settings/netbox/import/commit')return result({counts:{created:1,updated:1,unchanged:0}});
  if(p==='/api/settings/netbox/links')return items([{asset_id:asset,device_id:12,hostname:'router-beta',site_id:site,version:'7.4.13',vendor:'fortinet',product:'fortios'}]);
  if(p==='/api/settings/netbox/writeback/preview')return result({approval_hash:writeHash,can_write:!conflict,device_id:12,old_firmware:'7.4.12',new_firmware:'7.4.13',firmware_field:'firmware_version',last_updated:'2026-12-29T12:00:00Z',etag:'"synthetic"',reason:conflict?'Remote device changed':'Ready'});
  if(p==='/api/settings/netbox/writeback/commit')return result({status:'verified'});
  if(m!=='GET')return route.abort();
  return items([]);
 });
 return {calls,external};
}
const n=(calls,tail,method='POST')=>calls.filter(call=>call.p==='/api/settings/netbox'+tail&&call.m===method).length;
const shot=async(page,info,name,width)=>{await page.evaluate(()=>document.fonts.ready);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);await page.screenshot({path:info.outputPath(name+'.png'),animations:'disabled'});};
for(const [width,light] of [[1512,false],[1065,false],[390,false],[320,false],[1512,true],[320,true]])test('NetBox reviewed import and firmware writeback '+width+' '+(light?'light':'dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const {calls,external}=await setup(page);
 await page.goto('/#/settings');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const main=page.getByRole('main');
 const link=main.locator('.settings-directory').getByRole('link',{name:'NetBox',exact:true});
 const activate=async node=>width>=1065?node.press('Enter'):node.click();
 await activate(link);
 await expect(main.getByRole('heading',{name:'NetBox',exact:true,level:1})).toBeVisible();
 const docsGuide=page.getByRole('link',{name:'NetBox integration guide',exact:true});
 await expect(docsGuide).toHaveAccessibleDescription('Opens in a new tab');
 await expect(docsGuide).toHaveAttribute('target','_blank');
 await expect(docsGuide).toHaveAttribute('href','https://github.com/Nilleftw/beacon/blob/main/docs/NETBOX.md');
 await expect(docsGuide.locator('svg')).toHaveCount(1);
 if(width===1512&&!light){
  await page.context().route('https://github.com/Nilleftw/beacon/blob/main/docs/NETBOX.md',route=>route.fulfill({body:'Synthetic documentation target'}));
  await docsGuide.focus();await expect(docsGuide).toBeFocused();
  const [popup]=await Promise.all([page.context().waitForEvent('page'),docsGuide.press('Enter')]);
  await popup.waitForLoadState();expect(popup.url()).toBe('https://github.com/Nilleftw/beacon/blob/main/docs/NETBOX.md');await popup.close();
  await expect(page).toHaveURL(/#\/settings\//);
 }

 await expect(main.getByRole('navigation',{name:'Settings navigation: Integrations'}).locator('[aria-current=page]')).toHaveText('NetBox');
 await expect(main.getByRole('button',{name:'Test connection'})).toBeDisabled();
 await expect(main.getByRole('switch',{name:'Enable manual NetBox operations',exact:true})).toBeDisabled();
 await expect(main.getByText('A read test does not verify write permission. Writeback requires a separate token and review. No automatic import or writeback.')).toBeVisible();
 expect(n(calls,'/devices')).toBe(0);
 await main.getByLabel('Firmware custom field').fill('firmware_version');
 await main.getByLabel('Read API token',{exact:true}).fill('synthetic-read-token');
 await main.getByLabel('Write API token (optional)',{exact:true}).fill('synthetic-write-token');
 await activate(main.getByRole('button',{name:'Save draft'}));
 await expect(main.getByText('Draft saved.',{exact:false}).first()).toBeVisible();
 await expect(main.getByLabel('Read API token',{exact:true})).toHaveValue('');
 await expect(main.getByLabel('Write API token (optional)',{exact:true})).toHaveValue('');
 await expect(main.getByRole('button',{name:'Test connection'})).toBeEnabled();
 expect(calls.find(call=>call.m==='PUT'&&call.p==='/api/settings/netbox').body).toEqual({firmware_field:'firmware_version',read_token:'synthetic-read-token',write_token:'synthetic-write-token'});
 await activate(main.getByRole('button',{name:'Test connection'}));
 await expect(main.getByRole('switch',{name:'Enable manual NetBox operations',exact:true})).toBeEnabled();
 if(width>=1065)await main.getByRole('switch',{name:'Enable manual NetBox operations',exact:true}).press('Space');else await main.locator('label[for=netbox-enabled]').click();
 await expect(main.getByRole('switch',{name:'Allow reviewed firmware writeback',exact:true})).toBeEnabled();
 if(width>=1065)await main.getByRole('switch',{name:'Allow reviewed firmware writeback',exact:true}).press('Space');else await main.locator('label[for=netbox-writeback-enabled]').click();
 await expect(main.getByRole('button',{name:'Load NetBox devices'})).toBeEnabled();
 expect(n(calls,'/devices')).toBe(0);
 await shot(page,info,'netbox-connection',width);
 await main.getByLabel('Beacon customer',{exact:true}).selectOption(customer);
 await expect(main.getByLabel('Beacon customer',{exact:true}).locator('option').filter({hasText:'Read-only customer'})).toHaveCount(0);
 await main.getByLabel('Beacon site (for import)').selectOption(site);
 await activate(main.getByRole('button',{name:'Load NetBox devices'}));
 const alpha=main.getByRole('checkbox',{name:'Select router-alpha (ID 11)',exact:true});
 if(width>=1065)await alpha.press('Space');else await main.locator('label[for=netbox-device-11]').click();
 await main.getByLabel('Software family for router-alpha (ID 11)').selectOption(JSON.stringify(['fortinet','fortios']));
 await expect(main.getByLabel('Software family for router-alpha (ID 11)').locator('option').filter({hasText:'Windows Server'})).toHaveCount(0);
 if(width>=1065)await main.getByRole('checkbox',{name:'Select router-beta (ID 12)',exact:true}).press('Space');else await main.locator('label[for=netbox-device-12]').click();
 await main.getByLabel('Software family for router-beta (ID 12)').selectOption(JSON.stringify(['fortinet','fortios']));
 await expect(main.getByText('2 of 25 maximum selected')).toBeVisible();
 await shot(page,info,'netbox-selection',width);
 await activate(main.getByRole('button',{name:'Preview import'}));
 await expect(main.getByRole('heading',{name:'Import preview'})).toBeVisible();
 await activate(main.getByRole('button',{name:'Review and import'}));
 let modal=page.getByRole('dialog',{name:'Confirm NetBox import'});
 await expect(modal).toBeVisible();
 await expect(modal).toContainText('Synthetic Beacon customer');
 await expect(modal).toContainText('Synthetic Beacon site');
 await shot(page,info,'netbox-import-confirm',width);
 await activate(modal.getByRole('button',{name:'Cancel',exact:true}));
 await expect(modal).toHaveCount(0);
 await expect(main.getByRole('button',{name:'Review and import'})).toBeFocused();
 expect(n(calls,'/import/commit')).toBe(0);
 await activate(main.getByRole('button',{name:'Review and import'}));
 modal=page.getByRole('dialog',{name:'Confirm NetBox import'});
 await activate(modal.getByRole('button',{name:'Import devices',exact:true}));
 await expect(main.getByText('Import completed.',{exact:true})).toBeVisible();
 expect(calls.find(call=>call.p.endsWith('/import/commit'))).toMatchObject({workspace:customer,body:{site_id:site,devices:[{device_id:11,vendor:'fortinet',product:'fortios'},{device_id:12,vendor:'fortinet',product:'fortios'}],approval_hash:importHash}});
 await activate(main.getByRole('button',{name:'Load linked Beacon devices'}));
 await main.getByLabel('Linked Beacon device',{exact:true}).selectOption(asset);
 await activate(main.getByRole('button',{name:'Preview firmware writeback'}));
 await expect(main.getByRole('heading',{name:'Firmware writeback preview'})).toBeVisible();
 await activate(main.getByRole('button',{name:'Review firmware writeback',exact:true}));
 modal=page.getByRole('dialog',{name:'Confirm firmware writeback'});
 await expect(modal).toContainText(origin);await expect(modal).toContainText('7.4.12');await expect(modal).toContainText('7.4.13');
 await shot(page,info,'netbox-write-confirm',width);
 await modal.getByRole('button',{name:'Cancel',exact:true}).click();await expect(modal).toHaveCount(0);
 await expect(main.getByRole('button',{name:'Review firmware writeback',exact:true})).toBeFocused();
 expect(n(calls,'/writeback/commit')).toBe(0);
 await activate(main.getByRole('button',{name:'Review firmware writeback',exact:true}));
 await activate(page.getByRole('dialog',{name:'Confirm firmware writeback'}).getByRole('button',{name:'Write firmware',exact:true}));
 await expect(main.getByText('Firmware writeback verified.',{exact:true})).toBeVisible();
 expect(calls.find(call=>call.p.endsWith('/writeback/commit'))).toMatchObject({workspace:customer,body:{asset_id:asset,approval_hash:writeHash}});
 expect(external).toEqual([]);
});

test('NetBox unavailable, direct viewer route and inventory Operator shortcut',async({page})=>{
 const {calls}=await setup(page,{available:false});
 await page.goto('/#/assets');const main=page.getByRole('main');
 await main.getByRole('link',{name:'Settings → NetBox',exact:true}).click();
 await expect(main.getByRole('heading',{name:'NetBox unavailable'})).toBeVisible();
 await expect(main.getByRole('button',{name:'Test connection'})).toHaveCount(0);
 expect(calls.every(call=>call.m==='GET')).toBe(true);
});
test('Viewer cannot open or request NetBox settings',async({page})=>{
 const {calls}=await setup(page,{operator:false});
 await page.goto('/#/settings');const main=page.getByRole('main');
 await expect(main.locator('.settings-directory').getByRole('link',{name:'NetBox',exact:true})).toHaveCount(0);
 await page.goto('/#/assets');await expect(main.getByRole('link',{name:'Settings → NetBox',exact:true})).toHaveCount(0);
 await page.goto('/#/settings/netbox');
 await expect(main.getByText('Only Operators can manage NetBox.',{exact:true})).toBeVisible();
 expect(calls).toEqual([]);
});
test('Conflict and changed selection invalidate previews, never commit',async({page})=>{
 const {calls}=await setup(page,{enabled:true,conflict:true});
 await page.goto('/#/settings/netbox');const main=page.getByRole('main');
 await main.getByLabel('Beacon customer',{exact:true}).selectOption(customer);
 await main.getByLabel('Beacon site (for import)').selectOption(site);
 await main.getByRole('button',{name:'Load NetBox devices'}).click();
 const select=main.getByRole('checkbox',{name:'Select router-alpha (ID 11)',exact:true});
 await select.press('Space');await main.getByLabel('Software family for router-alpha (ID 11)').selectOption(JSON.stringify(['fortinet','fortios']));
 await main.getByRole('button',{name:'Preview import'}).click();
 await expect(main.getByRole('button',{name:'Review and import'})).toBeDisabled();
 await select.press('Space');await expect(main.getByRole('heading',{name:'Import preview'})).toHaveCount(0);
 await main.getByRole('button',{name:'Load linked Beacon devices'}).click();
 await main.getByLabel('Linked Beacon device',{exact:true}).selectOption(asset);
 await main.getByRole('button',{name:'Preview firmware writeback'}).click();
 await expect(main.getByRole('button',{name:'Review firmware writeback',exact:true})).toBeDisabled();
 await main.getByLabel('Linked Beacon device',{exact:true}).selectOption('');
 await expect(main.getByRole('heading',{name:'Firmware writeback preview'})).toHaveCount(0);
 expect(n(calls,'/import/commit')+n(calls,'/writeback/commit')).toBe(0);
});

test('Retest failure removes previously enabled controls and does not retry',async({page})=>{
 const {calls}=await setup(page,{enabled:true,testFailure:true});
 await page.goto('/#/settings/netbox');const main=page.getByRole('main');
 await expect(main.getByRole('switch',{name:'Enable manual NetBox operations'})).toBeChecked();
 await main.getByRole('button',{name:'Connection settings',exact:true}).press('Enter');
 await main.getByRole('button',{name:'Test connection'}).click();
 await expect(main.getByRole('switch',{name:'Enable manual NetBox operations'})).toBeDisabled();
 await expect(main.getByRole('switch',{name:'Enable manual NetBox operations'})).not.toBeChecked();
 await expect(main.getByRole('button',{name:'Load NetBox devices'})).toHaveCount(0);
 await expect(main.getByText('Could not verify the NetBox read connection.',{exact:false})).toBeVisible();
 expect(n(calls,'/test')).toBe(1);expect(n(calls,'/devices')).toBe(0);
});
test('Older verified NetBox version allows manual import, not conditional writeback; empty list',async({page})=>{
 const {calls}=await setup(page,{enabled:true,version:'4.6.1',empty:true});
 await page.goto('/#/settings/netbox');const main=page.getByRole('main');
 await expect(main.getByRole('switch',{name:'Allow reviewed firmware writeback'})).toBeDisabled();
 await expect(main.getByText('Firmware writeback is unavailable for this NetBox version.',{exact:true})).toBeVisible();
 await expect(main.getByRole('button',{name:'Load linked Beacon devices'})).toHaveCount(0);
 await main.getByRole('button',{name:'Load NetBox devices'}).click();
 await expect(main.getByText('No NetBox devices match this view.',{exact:true})).toBeVisible();
 await expect(main.getByRole('button',{name:'Preview import'})).toBeDisabled();
 expect(n(calls,'/devices')).toBe(1);
});
test('Selection remains scoped through search and enforces 25-device cap',async({page})=>{
 const {calls}=await setup(page,{enabled:true});
 await page.goto('/#/settings/netbox');const main=page.getByRole('main');
 await main.getByRole('button',{name:'Load NetBox devices'}).click();
 const search=main.getByRole('searchbox',{name:'Search netbox devices',exact:true});
 for(const device of devices.slice(0,25)){
  await search.fill(device.name);
  await main.getByRole('checkbox',{name:'Select '+device.name+' (ID '+device.id+')',exact:true}).press('Space');
 }
 await search.fill(devices[25].name);
 await expect(main.getByRole('checkbox',{name:'Select '+devices[25].name+' (ID '+devices[25].id+')',exact:true})).toBeDisabled();
 await expect(main.getByText('25 of 25 maximum selected')).toBeVisible();
 await search.fill(devices[0].name);
 await main.getByRole('checkbox',{name:'Select router-alpha (ID 11)',exact:true}).press('Space');
 await search.fill(devices[25].name);
 await expect(main.getByRole('checkbox',{name:'Select '+devices[25].name+' (ID '+devices[25].id+')',exact:true})).toBeEnabled();
 expect(n(calls,'/import/commit')).toBe(0);
});

for(const [width,light] of [[1512,false],[1512,true],[1065,false],[390,true],[320,true]])test('Verified connection disclosure preserves draft and reviewed operation at '+width+(light?' light':' dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const {calls,external}=await setup(page,{enabled:true});
 const related=[];page.on('request',req=>{const p=new URL(req.url()).pathname;if(p.startsWith('/api/settings/netbox')||['/api/msp/workspaces','/api/sites','/api/vendor-modules'].includes(p))related.push(p);});
 await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),light?'light':'dark');
 await page.goto('/#/settings/netbox');const main=page.getByRole('main');
 const disclosure=main.getByRole('button',{name:'Connection settings',exact:true});
 const field=main.getByLabel('Firmware custom field',{exact:true});
 await expect(disclosure).toHaveAttribute('aria-expanded','false');
 await expect(field).toBeHidden();
 await expect(main.getByText('Saved firmware custom field',{exact:true})).toBeVisible();
 await expect(main.getByText('firmware_version',{exact:true})).toBeVisible();
 await expect(main.getByText(origin,{exact:true})).toBeVisible();
 await expect(main.getByText('4.7.8',{exact:true})).toBeVisible();
 await expect(main.getByRole('switch',{name:'Enable manual NetBox operations'})).toBeChecked();
 await expect(main.getByRole('switch',{name:'Allow reviewed firmware writeback'})).toBeChecked();
 await shot(page,info,'verified-connection-collapsed',width);
 await expect(main.getByLabel('Beacon customer',{exact:true}).locator('option').filter({hasText:'Synthetic Beacon customer'})).toHaveCount(1);
 const baseline=calls.length,relatedBaseline=related.length;
 await disclosure.press('Enter');await expect(disclosure).toHaveAttribute('aria-expanded','true');
 await expect(disclosure).toBeFocused();
 await expect(field).toBeVisible();
 await page.keyboard.press('Tab');await expect(field).toBeFocused();
 await shot(page,info,'verified-connection-expanded',width);
 await disclosure.click();await expect(disclosure).toHaveAttribute('aria-expanded','false');await expect(field).toBeHidden();
 expect(calls.length).toBe(baseline);expect(related.length).toBe(relatedBaseline);
 // Load and review a specific selection. Opening and closing settings is not
 // a connection change and must not invalidate an existing reviewed preview.
 await main.getByLabel('Beacon customer',{exact:true}).selectOption(customer);
 await main.getByLabel('Beacon site (for import)').selectOption(site);
 await main.getByRole('button',{name:'Load NetBox devices'}).press('Enter');
 await main.getByRole('checkbox',{name:'Select router-alpha (ID 11)',exact:true}).press('Space');
 await main.getByLabel('Software family for router-alpha (ID 11)').selectOption(JSON.stringify(['fortinet','fortios']));
 // Hold a synthetic preview response to verify busy disclosure behaviour
 // without invoking a real NetBox endpoint or changing the review lifecycle.
 let releasePreview;const pendingPreview=new Promise(resolve=>{releasePreview=resolve;});
 await page.route('**/api/settings/netbox/import/preview**',async route=>{await pendingPreview;return route.fallback();});
 await disclosure.press('Enter');await expect(field).toBeVisible();
 try{
  await main.getByRole('button',{name:'Preview import'}).press('Enter');
  await expect(disclosure).toBeDisabled();await expect(disclosure).toHaveAttribute('aria-expanded','true');
  await expect(field).toBeVisible();await expect(field).toBeDisabled();
  await shot(page,info,'pending-preview-keeps-disclosure-open',width);
 }finally{releasePreview();}
 const review=main.getByRole('button',{name:'Review and import'});
 await expect(review).toBeEnabled();await expect(disclosure).toBeEnabled();
 const previewCalls=calls.length,relatedPreview=related.length;
 await disclosure.press('Space');await expect(field).toBeHidden();await expect(review).toBeEnabled();
 await disclosure.press('Enter');await expect(field).toBeVisible();await expect(review).toBeEnabled();
 await disclosure.press('Space');await expect(field).toBeHidden();await expect(review).toBeEnabled();
 expect(calls.length).toBe(previewCalls);expect(related.length).toBe(relatedPreview);
 await disclosure.press('Enter');await field.fill('firmware_version_draft');
 await expect(disclosure).toHaveAttribute('aria-expanded','true');await expect(disclosure).toBeDisabled();
 await expect(field).toHaveValue('firmware_version_draft');await expect(field).toBeFocused();
 await expect(main.getByRole('switch',{name:'Enable manual NetBox operations'})).toBeDisabled();
 await expect(review).toHaveCount(0); // existing dirty-draft invalidation is preserved
 expect(calls.length).toBe(previewCalls);
 await shot(page,info,'dirty-connection-forced-open',width);
 await field.fill('firmware_version');
 await expect(disclosure).toBeEnabled();await expect(disclosure).toHaveAttribute('aria-expanded','true');
 await expect(field).toBeVisible();
 await disclosure.press('Space');await expect(field).toBeHidden();
 // Explicitly disabling from outside the disclosure reopens configuration
 // without losing the previous stored value or generating implicit API calls.
 const enable=main.getByRole('switch',{name:'Enable manual NetBox operations'});
 await enable.press('Space');await expect(enable).not.toBeChecked();
 await expect(disclosure).toHaveAttribute('aria-expanded','true');await expect(disclosure).toBeDisabled();
 await expect(field).toHaveValue('firmware_version');
 await enable.press('Space');await expect(enable).toBeChecked();
 await expect(disclosure).toHaveAttribute('aria-expanded','true');await expect(disclosure).toBeEnabled();
 expect(n(calls,'/enabled','PUT')).toBe(2);
 expect(n(calls,'/test')+n(calls,'/import/commit')+n(calls,'/writeback/commit')).toBe(0);
 expect(external).toEqual([]);
 await shot(page,info,'verified-reenabled-stays-open',width);
});
