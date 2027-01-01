import {chooseDeviceProduct,chooseDeviceSite,submitDeviceForm} from './device-form-helpers.mjs';
import {expect,test} from '@playwright/test';

const common={vendor:'Cisco',product:'Cisco IOS XE',version:'17.15.7',build:'',kind:'standard'};
const source='https://example.invalid/synthetic-platform';
const catalog=[
 {...common,platform:'Catalyst 9200',models:['C9200L-24P-4G'],source:source+'/9200'},
 {...common,platform:'Catalyst 9300',models:['C9300-24P-A'],source:source+'/9300'},
 {...common,platform:'Catalyst 9800',models:['C9800-40-K9'],source:source+'/9800'},
 {...common,platform:'Catalyst 9500',models:['C9500X-28C8D-A','C9500-24Q'],source:source+'/9500'},
 {...common,platform:'Catalyst 9500',version:'17.15.6',models:['C9500X-28C8D-A','C9500-24Q'],source:source+'/9500'},
 {...common,platform:'Catalyst 9500',version:'17.18.6',models:['C9500X-28C8D-A'],source:source+'/9500-new'},
 {...common,platform:'Catalyst 9200',version:'17.18.6',models:['C9200L-24P-4G'],source:source+'/9200-new'},
 {...common,platform:'Catalyst 9800',version:'17.18.2',models:['CW9800L'],source:source+'/9800-new'},
];
const devices=[
 ['9200','C9200L-24P-4G'],['9300','C9300-24P-A'],['9800','C9800-40-K9'],['9500','C9500X-28C8D-A'],['other','C9200L-24P-4X'],
].map(([id,model])=>({id,model,tenant_id:'a',site_id:'site-a',hostname:'synthetic-switch'+id+'.example',vendor:'cisco',product:'ios_xe',version:'17.15.7'}));

for(const [width,light] of [[1512,false],[1065,false],[390,false],[320,false],[1512,true],[320,true]])test('IOS XE exact platform firmware catalog and inventory selection at '+width+(light?' light':' dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});const writes=[];
 if(light)await page.addInitScript(()=>localStorage.setItem('beacon-theme','light'));
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(request.method()!=='GET'){writes.push({path:u.pathname,body:request.postDataJSON()});
   return u.pathname==='/api/assets'?route.fulfill({json:{id:'new-9500'}}):route.fulfill({status:204});}
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'a',name:'Synthetic customer',can_assign_team:false}});
   case '/api/product-releases':return items(catalog);
   case '/api/msp/workspaces':return items([{id:'a',name:'Synthetic customer',can_manage:true,can_record:true}]);
   case '/api/assets':return items(devices);
   case '/api/sites':return items([{id:'site-a',name:'Synthetic site',site_code:'SITE1'}]);
   case '/api/device-models':return route.fulfill({json:{items:[],can_edit:false}});
   default:return items([]);
  }
 });
 const choose=async(button)=>width===1512?button.press('Enter'):button.click();
 const shot=async(name)=>{await page.evaluate(()=>document.fonts.ready);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);await page.screenshot({path:info.outputPath(name+'.png'),animations:'disabled'});};
 await page.goto('/#/assets/firmware/Cisco/Cisco%20IOS%20XE/17.15');
 const table=page.getByRole('table',{name:'Firmware releases',exact:true});
 for(const platform of ['Catalyst 9200','Catalyst 9300','Catalyst 9500','Catalyst 9800']){
  const row=table.getByRole('row').filter({has:page.getByRole('link',{name:'1 installed device using Cisco IOS XE ('+platform+') 17.15.7',exact:true})});
  await expect(row).toContainText(platform);
  await expect(row.getByRole('link',{name:'Release notes for Cisco IOS XE ('+platform+') 17.15.7',exact:true})).toBeVisible();
 }
 await expect(table.getByText('Inventory only',{exact:true})).toHaveCount(1);await shot('iosxe-platforms');
 await choose(page.getByRole('button',{name:'Supported models for Cisco IOS XE 17.15',exact:true}));
 const dialog=page.getByRole('dialog',{name:'Model compatibility',exact:true});
 for(const platform of ['Catalyst 9200','Catalyst 9300','Catalyst 9500','Catalyst 9800'])await expect(dialog).toContainText(platform);
 await expect(dialog).not.toContainText('C9200L-24P-4X');
 await expect(dialog).toContainText('C9500X-28C8D-A');await shot('iosxe-models');await page.keyboard.press('Escape');
 await choose(table.getByRole('link',{name:'1 installed device using Cisco IOS XE (Catalyst 9200) 17.15.7',exact:true}));
 const inventory=page.getByRole('table',{name:'Devices',exact:true});await expect(inventory.locator('tbody>tr')).toHaveCount(1);await expect(inventory).toContainText(devices[0].hostname);
 await choose(inventory.getByRole('link',{name:'Open '+devices[0].hostname,exact:true}));
 await choose(page.getByRole('link',{name:'Edit device',exact:true}));
 await expect(page.getByRole('heading',{name:'Edit '+devices[0].hostname})).toBeVisible();
 const model=page.getByRole('combobox',{name:'Model (optional)',exact:true});
 await model.fill('C9200L-24P');await expect(page.getByRole('option',{name:'C9200L-24P-4G',exact:true})).toBeVisible();
 await shot('iosxe-model-picker');if(width===1512){await model.press('ArrowDown');await model.press('Enter');}else await page.getByRole('option',{name:'C9200L-24P-4G',exact:true}).click();
 await expect(model).toHaveValue('C9200L-24P-4G');expect(writes).toEqual([]);
 const firmware=page.getByRole('combobox',{name:'Installed firmware version'});await firmware.fill('17.18');
 await expect(page.getByRole('option',{name:'17.18.6',exact:true})).toBeVisible();await expect(page.getByRole('option',{name:'17.18.2',exact:true})).toHaveCount(0);await shot('iosxe-firmware-picker');
 if(width===1512){if(!await firmware.getAttribute('aria-activedescendant'))await firmware.press('ArrowDown');await firmware.press('Enter');}else await page.getByRole('option',{name:'17.18.6',exact:true}).click();
 await expect(firmware).toHaveValue('17.18.6');expect(writes).toEqual([]);
 await submitDeviceForm(page,firmware,'Save changes',width===1512);await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0]).toMatchObject({path:'/api/assets/9200/identity',body:{software_version:{expected:'17.15.7',name:'17.18.6'}}});
 await expect(page.getByText('Device saved.',{exact:true})).toBeVisible();
 await choose(page.getByRole('link',{name:'New device',exact:true}));
 await expect(page.getByRole('heading',{name:'New device',exact:true})).toBeVisible();
 await chooseDeviceSite(page);
 await page.getByLabel('Hostname',{exact:true}).fill('synthetic-added-9500');
 await chooseDeviceProduct(page,'Cisco','Cisco IOS XE');
 const newModel=page.getByRole('combobox',{name:'Model (optional)',exact:true});
 await newModel.fill('C9500X');
 const option=page.getByRole('option',{name:'C9500X-28C8D-A',exact:true});
 await expect(option).toBeVisible();await shot('iosxe9500-model-picker');
 if(width===1512){await newModel.press('ArrowDown');await newModel.press('Enter');}else await option.click();
 await expect(newModel).toHaveValue('C9500X-28C8D-A');
 const newFirmware=page.getByRole('combobox',{name:'Installed firmware version'});
 await newFirmware.fill('17.15');
 await expect(page.getByRole('option',{name:'17.15.6',exact:true})).toBeVisible();
 await expect(page.getByRole('option',{name:'17.15.7',exact:true})).toBeVisible();
 await shot('iosxe9500-firmware-picker');
 await newFirmware.fill('17.18');await expect(page.getByRole('option',{name:'17.18.6',exact:true})).toBeVisible();
 await expect(page.getByRole('option',{name:'17.18.2',exact:true})).toHaveCount(0);
 await shot('iosxe9500-firmware-1718');
 await newFirmware.fill('17.18.6');
 if(width===1512){if(!await newFirmware.getAttribute('aria-activedescendant'))await newFirmware.press('ArrowDown');
  await newFirmware.press('Enter');}else await page.getByRole('option',{name:'17.18.6',exact:true}).click();
 await expect(newFirmware).toHaveValue('17.18.6');
 expect(writes).toHaveLength(1);
 await submitDeviceForm(page,newFirmware,'Add device',width===1512);await expect.poll(()=>writes.length).toBe(2);
 expect(writes[1]).toMatchObject({path:'/api/assets',body:{vendor:'cisco',product:'ios_xe',model:'C9500X-28C8D-A',version:'17.18.6',site_id:'site-a'}});

});
