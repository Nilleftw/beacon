import {chooseDeviceProduct,chooseDeviceSite,submitDeviceForm} from './device-form-helpers.mjs';
import {expect,test} from '@playwright/test';
import fs from 'node:fs/promises';
import {createRequire} from 'node:module';
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}
async function scan(page,info,label){if(!ace)return;const report=await ace.scan(page,label);await fs.writeFile(info.outputPath(label+'.native.json'),JSON.stringify(report));console.log('ACE',label,JSON.stringify(report.summary.counts));}

const source='https://example.invalid/synthetic-classic-ios';
const common={vendor:'Cisco',product:'Cisco IOS',build:'',kind:'standard',source};
const catalog=[
 {...common,platform:'Catalyst 2960-X',version:'15.2(7)E14',models:['WS-C2960X-24TS-L']},
 {...common,platform:'Catalyst 2960-X',version:'15.2(7)E0a',models:['WS-C2960X-24TS-L']},
 {...common,platform:'Catalyst 2960-XR',version:'15.2(7)E14',models:['WS-C2960XR-24TD-I']},
 {...common,platform:'Catalyst 2960-S',version:'15.2(2)E10',models:['WS-C2960S-24TS-L']},
];
const device={id:'classic',tenant_id:'a',site_id:'site-a',hostname:'synthetic-classic.example',
 vendor:'cisco',product:'ios',model:'WS-C2960X-24TS-L',version:'15.2(7)E14'};
for(const [width,light] of [[1512,false],[1065,false],[320,false],[1512,true]])test('classic IOS catalog and exact device picker '+width+(light?' light':' dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});const writes=[];
 if(light)await page.addInitScript(()=>localStorage.setItem('beacon-theme','light'));
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(request.method()!=='GET'){writes.push({path:u.pathname,body:request.postDataJSON()});
   return route.fulfill({json:{id:'new-classic'}});}
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'a',name:'Synthetic customer',can_assign_team:false}});
   case '/api/product-releases':return items(catalog);
   case '/api/msp/workspaces':return items([{id:'a',name:'Synthetic customer',can_manage:true,can_record:true}]);
   case '/api/assets':return items([device]);
   case '/api/sites':return items([{id:'site-a',name:'Synthetic site',site_code:'SITE1'}]);
   case '/api/device-models':return route.fulfill({json:{items:[],can_edit:false}});
   default:return items([]);
  }
 });
 const choose=async(button)=>width===1512?button.press('Enter'):button.click();
 const shot=async(name)=>{await page.evaluate(()=>document.fonts.ready);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);await page.screenshot({path:info.outputPath(name+'.png'),animations:'disabled'});};
 await page.goto('/#/assets/firmware/Cisco/Cisco%20IOS/15.2(7)E');
 const table=page.getByRole('table',{name:'Firmware releases',exact:true});
 const row=table.getByRole('row').filter({has:page.getByRole('link',{name:'1 installed device using Cisco IOS (Catalyst 2960-X) 15.2(7)E14',exact:true})});
 await expect(row).toContainText('Catalyst 2960-X');
 await expect(row.getByRole('link',{name:'Release notes for Cisco IOS (Catalyst 2960-X) 15.2(7)E14',exact:true})).toBeVisible();
 await shot('classic-catalog');
 if(width===1512&&!light)await scan(page,info,'classic-catalog');
 await choose(row.getByRole('link',{name:'1 installed device using Cisco IOS (Catalyst 2960-X) 15.2(7)E14',exact:true}));
 const inventory=page.getByRole('table',{name:'Devices',exact:true});
 await expect(inventory.locator('tbody>tr')).toHaveCount(1);await expect(inventory).toContainText(device.hostname);
 await choose(page.getByRole('link',{name:'New device',exact:true}));
 await chooseDeviceSite(page);
 await page.getByLabel('Hostname',{exact:true}).fill('synthetic-added-classic');
 await chooseDeviceProduct(page,'Cisco','Cisco IOS');
 const model=page.getByRole('combobox',{name:'Model (optional)',exact:true});
 await model.fill('WS-C2960X-24TS-L');
 const option=page.getByRole('option',{name:'WS-C2960X-24TS-L',exact:true});
 await expect(option).toBeVisible();
 if(width===1512){await model.press('ArrowDown');await model.press('Enter');}else await option.click();
 await expect(model).toHaveValue('WS-C2960X-24TS-L');
 const fw=page.getByRole('combobox',{name:'Installed firmware version'});
 await fw.fill('15.2(7)E');await expect(page.getByRole('option',{name:'15.2(7)E14',exact:true})).toBeVisible();
 await expect(page.getByRole('option',{name:'15.2(7)E0a',exact:true})).toBeVisible();
 await expect(page.getByRole('option',{name:'15.2(2)E10',exact:true})).toHaveCount(0);await shot('classic-picker');
 if(width===1512&&!light)await scan(page,info,'classic-picker-expanded');
 await fw.fill('15.2(7)E14');
 if(width===1512){if(!await fw.getAttribute('aria-activedescendant'))await fw.press('ArrowDown');await fw.press('Enter');}
 else await page.getByRole('option',{name:'15.2(7)E14',exact:true}).click();
 await expect(fw).toHaveValue('15.2(7)E14');
 expect(writes).toEqual([]);
 await submitDeviceForm(page,fw,'Add device',width===1512);await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0]).toMatchObject({path:'/api/assets',body:{vendor:'cisco',product:'ios',model:'WS-C2960X-24TS-L',version:'15.2(7)E14',site_id:'site-a'}});
});
