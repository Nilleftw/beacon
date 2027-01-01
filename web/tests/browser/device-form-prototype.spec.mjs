import {expect,test} from '@playwright/test';
import {notes} from './fortios-fixture.mjs';
import {chooseDeviceProduct,chooseDeviceSite,chooseFormOption} from './device-form-helpers.mjs';
import {createRequire} from 'node:module';
import {writeFile} from 'node:fs/promises';

const owner='Network Operations';
const workspaces=[
 {id:'north',name:'Northwind',can_manage:true,can_record:true},
 {id:'long',name:'Synthetic customer with an unusually long identifying name for network operations',can_manage:true,can_record:true},
 {id:'empty',name:'Empty customer',can_manage:true,can_record:true},
 {id:'denied',name:'Read-only customer',can_manage:false,can_record:false},
];
const sites=[
 {id:'stockholm',name:'Stockholm'},
 {id:'second',name:'A second site with a long identifying name in the inventory'},
 {id:'retired',name:'Retired',retired_at:'2026-01-01'},
];
const raw={id:'a',tenant_id:'north',site_id:'stockholm',hostname:'fw-stockholm-02',vendor:'fortinet',product:'fortios',model:'FortiGate 100F',version:'7.4.13',external_id:'NET-00422',responsible_team:null,customer_team:owner,effective_team:owner};
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}
async function scan(page,info,label){if(!ace)return;const report=await ace.scan(page,label);await writeFile(info.outputPath(label+'.native.json'),JSON.stringify(report));console.log('ACE',label,JSON.stringify(report.summary.counts));}
async function fixture(page,{duplicate=false,record=raw}={}){
 const writes=[],reads=[];
 let device={...record};let reject=duplicate;
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),u=new URL(request.url()),scope=u.searchParams.get('workspace_id')??'north';
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(request.method()!=='GET'){
   const body=request.postDataJSON();writes.push({method:request.method(),path:u.pathname,scope,body});
   if(reject&&body.external_id){reject=false;return route.fulfill({status:409,json:{detail:{code:'DUPLICATE_EXTERNAL_ID'}}});}
   if(u.pathname==='/api/assets/a/identity'){
    device={...device,hostname:body.hostname,site_id:body.site_id,version:body.software_version?.name??device.version};
    return route.fulfill({status:204});
   }
   if(u.pathname==='/api/assets')return route.fulfill({json:{id:'new-a'}});
   if(u.pathname==='/api/device-models')return route.fulfill({json:{id:'registered-model',name:body.name}});
   return route.abort();
  }
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'north',name:'Northwind',can_assign_team:true}});
   case '/api/msp/workspaces':return items(workspaces);
   case '/api/msp/overview':return items(workspaces.flatMap(w=>(w.id==='empty'?[]:sites.map(site=>({workspace_id:w.id,workspace:w.name,site_id:site.id,site:site.name,retired_at:site.retired_at,assets:w.id==='north'?1:0,can_manage:w.can_manage,responsible_team:owner})))));
   case '/api/sites':
    reads.push(scope);
    return items(scope==='empty'?[]:sites);
   case '/api/teams':return items([owner,'Security']);
   case '/api/assets':return items(scope==='north'?[device]:[]);
   case '/api/fortios-releases':return items(notes.map(note=>({...note,models:[...note.models,'FG-100F']})));
   case '/api/vendor-catalogs':return items([{vendor:'palo_alto',payload:{models:[{name:'PA-440'}],releases:['10.2.7-h42','10.2.8-h1'].map(version=>({version,models:['PA-440'],source:'https://example.invalid/synthetic-pan'}))}}]);
   case '/api/device-models':return route.fulfill({json:{items:u.searchParams.get('family')==='fortios'?[{id:'m1',name:'FortiGate 100F'}]:[],can_edit:scope!=='denied'}});
   default:return items([]);
  }
 });
 return {writes,reads};
}
async function snapshot(page,info,label,width){
 await page.evaluate(()=>document.fonts.ready);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath(label+'.png'),animations:'disabled',fullPage:true});
}
for(const width of [1440,1065,1055,992,672,671,390,320])test('grouped new device form has scoped native selectors and one customer field '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const {writes}=await fixture(page,{duplicate:true});
 await page.goto('/#/assets/new');
 const form=page.locator('form.device-form');
 const field=name=>form.getByRole('combobox',{name,exact:true});
 const add=form.getByRole('button',{name:'Add device',exact:true});
 await expect(form.getByRole('heading')).toHaveText(['Location','Device','Hardware and software']);
 await expect(field('Customer')).toHaveCount(1);
 await expect(field('Site')).toBeDisabled();
 await expect(field('Software family')).toBeDisabled();
 await expect(field('Model (optional)')).toBeDisabled();
 await expect(field('Installed firmware version')).toBeDisabled();
 await expect(add).toBeDisabled();
 await snapshot(page,info,'new-initial',width);
 if(width===1440)await scan(page,info,'new-initial');
 await field('Customer').fill('Read-only');
 await expect(page.getByRole('option',{name:'Read-only customer',exact:true})).toHaveCount(0);
 await chooseFormOption(page,'Customer','Empty customer');
 await expect(field('Site')).toBeDisabled();
 await expect(page.getByText('Create a site under this customer before adding a device.')).toBeVisible();
 await chooseFormOption(page,'Customer','Northwind');
 if(width===1440){await field('Site').fill('Stockholm');await field('Site').press('ArrowDown');await field('Site').press('Enter');await expect(field('Site')).toHaveValue('Stockholm');}
 else await chooseDeviceSite(page,'Stockholm');
 await field('Site').fill('Retired');
 await expect(page.getByRole('option',{name:'Retired',exact:true})).toHaveCount(0);
 await field('Site').press('Escape');
 await expect(field('Site')).toHaveValue('Stockholm');
 await expect(field('Site')).toHaveAttribute('aria-expanded','false');
 await form.getByLabel('Hostname',{exact:true}).fill('fw-stockholm-01');
 const cmdb=form.getByLabel('CMDB ID (optional)',{exact:true});
 await cmdb.fill('NET-00421');
 await chooseDeviceProduct(page,'Fortinet','FortiOS');
 await field('Model (optional)').fill('FortiGate 100F');
 await page.getByRole('option',{name:'FortiGate 100F',exact:true}).click();
 const firmware=field('Installed firmware version');
 await firmware.fill('7.4.13');
 const release=page.getByRole('option',{name:'7.4.13 build 2933',exact:true});
 await expect(release).toBeVisible();
 await release.click();
 await expect(add).toBeEnabled();
 // Native inputs and all actions align horizontally on desktop;
 // on narrow screens they stack with the same reading order.
 const customer=await field('Customer').boundingBox(),site=await field('Site').boundingBox(),
  hostname=await form.getByLabel('Hostname').boundingBox(),id=await cmdb.boundingBox();
 expect(Math.abs(customer.x-hostname.x)).toBeLessThan(1);
 expect(Math.abs(site.x-id.x)).toBeLessThan(1);
 if(width>=672){expect(Math.abs(site.y-customer.y)).toBeLessThan(1);expect(site.x).toBeGreaterThan(customer.x+customer.width);}
 else expect(site.y).toBeGreaterThan(customer.y+customer.height);
 await snapshot(page,info,'new-ready',width);
 if(width===1440)await scan(page,info,'new-ready');
 await chooseFormOption(page,'Customer',workspaces[1].name);
 await expect(field('Site')).toHaveValue('');
 await expect(add).toBeDisabled();
 await chooseDeviceSite(page,sites[1].name);
 await snapshot(page,info,'long-scope',width);
 await chooseFormOption(page,'Customer','Northwind');
 await chooseDeviceSite(page,'Stockholm');
 await chooseDeviceProduct(page,'Cisco','Cisco IOS');
 await expect(firmware).toHaveValue('');
 await expect(field('Model (optional)')).toHaveValue('');
 await expect(add).toBeDisabled();
 await chooseDeviceProduct(page,'Fortinet','FortiOS');
 await firmware.fill('7.0.2');await firmware.press('Enter');
 await expect(add).toBeEnabled();
 expect(writes).toHaveLength(0);
 if(width>=672)await add.press('Enter');else await add.click();
 await expect(cmdb).toHaveAttribute('aria-invalid','true');
 await expect(page.getByText('That CMDB ID is already in use for this customer.')).toBeVisible();
 await snapshot(page,info,'duplicate-cmdb',width);
 await cmdb.fill('NET-00423');
 await add.click();
 await expect.poll(()=>writes.length).toBe(2);
 expect(writes[1]).toMatchObject({method:'POST',path:'/api/assets',scope:'north',body:{site_id:'stockholm',hostname:'fw-stockholm-01',external_id:'NET-00423',vendor:'fortinet',product:'fortios',version:'7.0.2',model:null}});
});

for(const width of [1440,390,320])test('grouped edit retains read-only scope and saves typed observation only on explicit action '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const {writes}=await fixture(page);
 await page.goto('/#/assets/edit/a');
 const form=page.locator('form.device-form');
 await expect(form.getByRole('heading')).toHaveText(['Location','Device','Hardware and software']);
 for(const label of ['Customer','Vendor','Software family'])await expect(form.getByLabel(label,{exact:true})).toHaveAttribute('readonly','');
 const save=form.getByRole('button',{name:'Save changes',exact:true});
 await expect(save).toBeDisabled();
 const team=form.getByRole('combobox',{name:'Responsible team',exact:true});
 await expect(team.locator('option:checked')).toHaveText('Use customer team (Network Operations)');
 await snapshot(page,info,'edit-initial',width);
 if(width===1440)await scan(page,info,'edit-initial');
 await chooseDeviceSite(page,sites[1].name);
 const firmware=form.getByRole('combobox',{name:'Installed firmware version',exact:true});
 await firmware.fill('7.0.2');await firmware.press('Enter');
 await expect(save).toBeEnabled();
 expect(writes).toHaveLength(0);
 const bounds=await form.getByLabel('CMDB ID (optional)').boundingBox(),cancel=await form.getByRole('button',{name:'Cancel',exact:true}).boundingBox();
 expect(cancel.x+cancel.width).toBeLessThanOrEqual((width<672?bounds.x+bounds.width:width)+1);
 await snapshot(page,info,'edit-draft',width);
 await save.click();
 await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0]).toMatchObject({method:'PATCH',path:'/api/assets/a/identity',scope:'north',body:{
  expected_hostname:raw.hostname,expected_site_id:raw.site_id,site_id:'second',hostname:raw.hostname,software_version:{expected:raw.version,name:'7.0.2'}
 }});
 expect(writes[0].body).not.toHaveProperty('team');
 expect(writes[0].body).not.toHaveProperty('model');
});

test('site-route creation keeps customer fixed and opens the actual selected destination',async({page})=>{
 const {writes}=await fixture(page);
 await page.goto('/#/customers/north/stockholm/new-device');
 const form=page.locator('form.device-form');
 await expect(form.getByLabel('Customer',{exact:true})).toHaveAttribute('readonly','');
 const site=form.getByRole('combobox',{name:'Site',exact:true});
 await expect(site).toHaveValue('Stockholm');
 await site.fill(sites[1].name);
 await site.press('ArrowDown');await site.press('Enter');
 await expect(site).toHaveValue(sites[1].name);
 await form.getByLabel('Hostname',{exact:true}).fill('synthetic-site-destination');
 await chooseDeviceProduct(page,'Juniper','Junos Space');
 await expect(form.getByRole('combobox',{name:'Model (optional)',exact:true})).toHaveCount(0);
 const version=form.getByRole('combobox',{name:'Installed firmware version',exact:true});
 await version.fill('24.1R3');await version.press('Enter');
 await form.getByRole('button',{name:'Add device',exact:true}).click();
 await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0]).toMatchObject({method:'POST',scope:'north',body:{site_id:'second',product:'junos space',vendor:'juniper',version:'24.1R3',model:null}});
 await expect(page).toHaveURL(/#\/customers\/north\/second\/device\/new-a$/);
});

test('PAN-OS edit matches the prototype and retains distinct model catalog action',async({page},info)=>{
 await page.setViewportSize({width:992,height:900});
 const pan={...raw,vendor:'palo_alto',product:'pan-os',model:'PA-440',version:'10.2.7-h42'};
 const {writes}=await fixture(page,{record:pan});
 await page.goto('/#/assets/edit/a');
 const form=page.locator('form.device-form');
 await expect(form.getByLabel('Vendor',{exact:true})).toHaveValue('Palo Alto Networks');
 await expect(form.getByLabel('Software family',{exact:true})).toHaveValue('PAN-OS');
 const model=form.getByRole('combobox',{name:'Model (optional)',exact:true});
 await expect(model).toHaveValue('PA-440');
 const firmware=form.getByRole('combobox',{name:'Installed firmware version',exact:true});
 await expect(firmware).toHaveValue('10.2.7-h42');
 await expect(page.getByText('Documented releases in compatible trains. Upgrade path unverified.')).toBeVisible();
 await snapshot(page,info,'pan-edit-ready',992);
 const addModel=form.getByRole('button',{name:'Add model to catalog',exact:true});
 await addModel.press('Enter');
 const dialog=page.getByRole('dialog',{name:'Add model to catalog',exact:true});
 await expect(dialog.getByLabel('Model name')).toHaveValue('PA-440');
 await snapshot(page,info,'pan-catalog-action',992);
 await dialog.getByRole('button',{name:'Cancel',exact:true}).press('Enter');
 await expect(addModel).toBeFocused();
 expect(writes).toHaveLength(0);
 await firmware.click();
 await firmware.fill('10.2.8-h1');
 await page.getByRole('option',{name:'10.2.8-h1',exact:true}).click();
 await expect(firmware).toHaveValue('10.2.8-h1');
 const save=form.getByRole('button',{name:'Save changes',exact:true});
 await expect(save).toBeEnabled();
 expect(writes).toHaveLength(0);
 await save.click();
 await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0].body).toMatchObject({software_version:{expected:'10.2.7-h42',name:'10.2.8-h1'}});
 expect(writes[0].body).not.toHaveProperty('model');
});

test('recorded model registration remains optional and does not submit a device',async({page},info)=>{
 const {writes}=await fixture(page);
 await page.goto('/#/assets/new');
 await chooseFormOption(page,'Customer','Northwind');
 await chooseDeviceSite(page,'Stockholm');
 await chooseDeviceProduct(page,'Palo Alto Networks','PAN-OS');
 const form=page.locator('form.device-form');
 const model=form.getByRole('combobox',{name:'Model (optional)',exact:true});
 await model.fill('Synthetic PA model');
 const add=form.getByRole('button',{name:'Add model to catalog',exact:true});
 await add.click();
 const dialog=page.getByRole('dialog',{name:'Add model to catalog',exact:true});
 await expect(dialog.getByLabel('Model name')).toHaveValue('Synthetic PA model');
 await dialog.getByRole('button',{name:'Add model',exact:true}).click();
 await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0]).toMatchObject({method:'POST',path:'/api/device-models',scope:'north',body:{vendor:'palo_alto',family:'pan-os',name:'Synthetic PA model'}});
 await expect(model).toHaveValue('Synthetic PA model');
 await expect(form.getByRole('button',{name:'Add device',exact:true})).toBeDisabled();
 await snapshot(page,info,'registration-no-device-write',1280);
});
