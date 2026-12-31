import {chooseDeviceProduct,chooseDeviceSite} from './device-form-helpers.mjs';
import {expect,test} from '@playwright/test';
import fs from 'node:fs/promises';
import {createRequire} from 'node:module';
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}
async function scan(page,info,label){if(!ace)return;const report=await ace.scan(page,label);await fs.writeFile(info.outputPath(label+'.native.json'),JSON.stringify(report));console.log('ACE',label,JSON.stringify(report.summary.counts));}

const source='https://documentation.meraki.com/Platform_Management/Product_Information/Compatibility_and_Firmware/Firmware_Upgrades/Product_Firmware_Version_Restrictions';
const row=(product,version,models)=>({vendor:'Cisco',product,version,build:'',models,kind:models.length?'standard':'family',source});
const releases=[
 row('Meraki MX','12.1.2',['MX84']),row('Meraki MX','18.107.13',['MX84','MX100']),
 row('Meraki Z','18.107.2',['Z4']),
 row('Meraki MR','28.6.1',['MR57']),row('Meraki MR','32.2.6',[]),
 row('Meraki MS','17.1.4',[]),row('Meraki MS','17.2.2',[]),
];
const cases=[
 {family:'Meraki MX',product:'meraki_mx',model:'MX84',version:'18.107.13'},
 {family:'Meraki Z',product:'meraki_z',model:'Z4',version:'18.107.2'},
 {family:'Meraki MR',product:'meraki_mr',model:'MR57',version:'32.2.6'},
 {family:'Meraki MS',product:'meraki_ms',model:'MS150-48P',version:'17.1.4'},
];

for(const [width,theme] of [[1512,'dark'],[320,'light']])test('Meraki documented observations '+width+' '+theme,async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 const writes=[],external=[];const origin=new URL(info.project.use.baseURL).origin;
 await page.route('**/*',route=>{
  const request=route.request(),u=new URL(request.url());
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(u.origin!==origin){external.push(u.origin);return route.abort();}
  if(request.method()!=='GET'){
   if(u.pathname==='/api/assets'&&request.method()==='POST'){
    writes.push(request.postDataJSON());return route.fulfill({json:{id:'synthetic-added-'+writes.length}});
   }
   return route.abort();
  }
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'a',name:'Synthetic customer',can_assign_team:false}});
   case '/api/msp/workspaces':return items([{id:'a',name:'Synthetic customer',can_manage:true,can_record:true}]);
   case '/api/sites':return items([{id:'site-a',name:'Synthetic site',site_code:'SITE1'}]);
   case '/api/product-releases':return items(releases);
   case '/api/device-models':return route.fulfill({json:{items:u.searchParams.get('family')==='meraki_ms'?[{id:'synthetic-ms',name:'MS150-48P'}]:[],can_edit:false}});
  }
  return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
 });
 for(const c of cases){
  await page.goto('/#/assets/new');
  await expect(page.getByRole('heading',{name:'New device',exact:true})).toBeVisible();
  await chooseDeviceSite(page);
  await page.getByLabel('Hostname',{exact:true}).fill('synthetic-'+c.product);
  await chooseDeviceProduct(page,'Cisco',c.family);
  const model=page.getByRole('combobox',{name:'Model (optional)',exact:true});
  await model.fill(c.model);
  const modelOption=page.getByRole('option',{name:c.model,exact:true});
  await expect(modelOption).toBeVisible();
  if(width===1512){await model.press('ArrowDown');await model.press('Enter');}else await modelOption.click();
  await expect(model).toHaveValue(c.model);
  const firmware=page.getByRole('combobox',{name:'Installed firmware version'});
  await expect(page.getByText('Documented vendor releases; model compatibility and upgrade path not verified.',{exact:true})).toBeVisible();
  await firmware.fill(c.version);
  const option=page.getByRole('option',{name:c.version,exact:true});await expect(option).toBeVisible();
  await expect(page.getByRole('option',{name:'18.211.2',exact:true})).toHaveCount(0);
  await expect(page.getByRole('option',{name:'99.0.0',exact:true})).toHaveCount(0);
  await page.screenshot({path:info.outputPath(c.product+'.png'),animations:'disabled'});
  if(width===1512&&c.product==='meraki_ms')await scan(page,info,'meraki-picker-expanded');
  if(width===1512){if(!await firmware.getAttribute('aria-activedescendant'))await firmware.press('ArrowDown');await firmware.press('Enter');}
  else await option.click();
  await expect(firmware).toHaveValue(c.version);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  const add=page.getByRole('button',{name:'Add device',exact:true});
  await expect(add).toBeEnabled();
  if(width===1512)await add.press('Enter');else await add.click();
  await expect.poll(()=>writes.length).toBe(cases.indexOf(c)+1);
  expect(writes.at(-1)).toMatchObject({site_id:'site-a',vendor:'cisco',product:c.product,model:c.model,version:c.version});
  await expect(page).toHaveURL(new RegExp('/device/synthetic-added-'+writes.length+'$'));
 }
 await page.goto('/#/assets/firmware/Cisco/Meraki%20MR/32.2');
 await expect(page.getByText('Model compatibility not verified',{exact:true})).toBeVisible();
 await expect(page.getByRole('link',{name:'Vendor release data for Meraki MR 32.2.6'})).toHaveAttribute('href',source);
 await expect(page.getByRole('link',{name:'Vendor release data for Meraki MR 32.2.6'})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('family-release.png'),animations:'disabled'});
 if(width===1512)await scan(page,info,'meraki-family-release');
 expect(external).toEqual([]);
});
