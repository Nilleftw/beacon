import {notes} from './fortios-fixture.mjs';
import {expect,test} from '@playwright/test';

const source={id:'8d11cbd8-9073-4f4a-9c03-14bd415942fd',vendor:'fortinet',family:'FortiGate',name:'FortiGate 90G',devices:2,correction_revision:'a'.repeat(64)};
const other={...source,id:'9d11cbd8-9073-4f4a-9c03-14bd415942fd',name:'FortiGate 91G',devices:1};
const asset={tenant_id:'a',site_id:'a1',vendor:'fortinet',product:'fortios',version:'7.4.13',model:source.name};
const devices=[
 {...asset,id:'first',hostname:'first-device.example.test'},
 {...asset,id:'second',hostname:'second-device.example.test',model:null},
 {...asset,id:'mixed',hostname:'manager-device.example.test',product:'fortimanager',model:'FortiManager VM'},
];
const normal=value=>value.trim().toLowerCase().replace(/\s+/g,' ');

async function fixture(page){
 const writes=[];
 let catalogue=[source,other];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),url=new URL(request.url());
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(request.method()!=='GET'){
   const body=request.postDataJSON();
   writes.push({method:request.method(),path:url.pathname,workspace:url.searchParams.get('workspace_id'),body});
   if(url.pathname==='/api/assets/batch')return route.fulfill({status:204});
   if(url.pathname==='/api/device-models'){
    const existing=catalogue.find(item=>normal(item.name)===normal(body.name)||normal(body.name)==='fg-90g'&&item.id===source.id);
    return route.fulfill({json:existing});
   }
   if(url.pathname==='/api/device-models/'+source.id){
    if(catalogue.some(item=>item.id!==source.id&&normal(item.name)===normal(body.name)))
     return route.fulfill({status:409,json:{detail:{code:'MODEL_NAME_EXISTS'}}});
    const renamed={...source,name:body.name};
    catalogue=catalogue.map(item=>item.id===renamed.id?renamed:item);
    return route.fulfill({json:{...renamed,...(body.confirm_device_count?{updated_devices:2}:{})}});
   }
   return route.abort();
  }
  switch(url.pathname){
   case '/api/fortios-releases':return items(notes);
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/model-catalogue':return items(catalogue);
   case '/api/context':return route.fulfill({json:{tenant_id:'a',name:'Synthetic customer'}});
   case '/api/msp/workspaces':return items([{id:'a',name:'Synthetic customer',can_manage:true,can_record:true,can_batch_devices:true}]);
   case '/api/sites':return items([{id:'a1',name:'Synthetic site',site_code:'SITE1'}]);
   case '/api/assets':return items(devices);
   case '/api/device-models':{
    const search=normal(url.searchParams.get('search')??'');
    const found=catalogue.filter(item=>normal(item.name).includes(search)||search==='fg-90g'&&item.id===source.id);
    return route.fulfill({json:{family:source.family,items:found,can_edit:true}});
   }
   default:return items([]);
  }
 });
 return writes;
}

for(const width of [1440,1065,390,320])test('Inventory batch picker scopes models and preserves blank values at '+width+'px',async({page},info)=>{
 page.setDefaultTimeout(5000);
 await page.setViewportSize({width,height:900});
 const writes=await fixture(page);
 const button=name=>page.getByRole('button',{name,exact:true});
 const dialog=page.getByRole('dialog',{name:'Edit selected devices',exact:true});
 const model=dialog.getByRole('combobox',{name:'Model',exact:true});
 const toggle=id=>page.getByRole('checkbox',{name:'Select '+devices.find(device=>device.id===id).hostname,exact:true});
 const selectDevices=async()=>{
  await button('Select devices').click();
 };
 await page.goto('/#/assets');
 await selectDevices();
 await toggle('first').press('Space');
 await button('Edit').press('Enter');
 await expect(model).toHaveValue('');
 await expect(dialog.getByRole('button',{name:'Save changes'})).toBeDisabled();
 await model.fill('91g');
 const choice=dialog.getByRole('option',{name:other.name,exact:true});
 await expect(choice).toBeVisible();
 await expect(dialog.getByRole('option',{name:source.name,exact:true})).toHaveCount(0);
 // A filtered/async catalogue must never leave the active descendant pointing
 // to a removed option; keyboard navigation must still select the current list.
 const liveActive=()=>model.evaluate(input=>{
  const active=input.getAttribute('aria-activedescendant');
  return !active||document.getElementById(active)?.getAttribute('role')==='option';
 });
 await expect.poll(liveActive).toBe(true);
 await page.screenshot({path:info.outputPath('batch-model-search.png'),animations:'disabled'});
 await model.press('ArrowDown');await expect.poll(liveActive).toBe(true);await model.press('Enter');
 await expect(model).toHaveValue(other.name);
 await dialog.getByRole('button',{name:'Clear selected item',exact:true}).click();
 await expect(model).toHaveValue('');
 const firmware=dialog.getByRole('combobox',{name:'Installed firmware version'});
 await firmware.focus();
 await firmware.pressSequentially('2902');
 await expect(dialog.getByRole('option')).toHaveCount(1);
 await expect(dialog.getByRole('option',{name:'7.4.12 build 2902',exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('firmware.png'),animations:'disabled'});
 if(!await firmware.getAttribute('aria-activedescendant'))await firmware.press('ArrowDown');
 await firmware.press('Enter');
 await expect(firmware).toHaveValue('7.4.12 build 2902');
 await dialog.getByRole('button',{name:'Save changes'}).click();
 await expect(dialog).toHaveCount(0);
 expect(writes[0].body).toMatchObject({model:null,version:'v7.4.12-build2902',items:[{asset_id:'first',model:source.name}]});

 await selectDevices();
 await toggle('first').press('Space');await toggle('second').press('Space');
 await button('Edit').click();
 await model.fill('  fG-90g  ');
 await dialog.getByRole('button',{name:'Add model to catalog'}).click();
 const add=page.getByRole('dialog',{name:'Add model to catalog',exact:true});
 await expect(page.getByRole('dialog')).toHaveCount(1);
 await expect(add.getByLabel('Model name')).toBeFocused();
 await expect(add.getByLabel('Model name')).toHaveValue('fG-90g');
 await page.screenshot({path:info.outputPath('batch-add-model.png'),animations:'disabled'});
 await add.getByRole('button',{name:'Add model',exact:true}).press('Enter');
 await expect(model).toHaveValue(source.name);
 await expect(model).toBeFocused();
 await dialog.getByRole('button',{name:'Save changes'}).click();
 await expect(dialog).toHaveCount(0);
 expect(writes[1]).toMatchObject({method:'POST',path:'/api/device-models',workspace:'a'});
 expect(writes[2].body).toMatchObject({model:source.name,version:null,items:[{asset_id:'first'},{asset_id:'second'}]});

 await selectDevices();
 await toggle('first').press('Space');await toggle('mixed').press('Space');
 await button('Edit').click();
 await expect(dialog.getByText('The selection includes different vendors or products.',{exact:false})).toBeVisible();
 await expect(model).toHaveCount(0);
 await expect(dialog.getByRole('button',{name:'Save changes'})).toBeDisabled();
 expect(writes).toHaveLength(3);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

for(const width of [1440,1065,390,320])test('Models groups edit and replace actions in a row menu at '+width+'px',async({page},info)=>{
 page.setDefaultTimeout(5000);
 await page.setViewportSize({width,height:900});
 const writes=await fixture(page);
 const actions=name=>page.getByRole('button',{name:'Actions for '+name,exact:true});
 const choose=async(name,item,keyboard=true)=>{
  const trigger=actions(name);
  if(keyboard)await trigger.press('Enter');else await trigger.click();
  const choice=page.getByRole('menuitem',{name:item,exact:true});
  if(keyboard)await choice.press('Enter');else await choice.click();
 };
 await page.goto('/#/assets');
 await page.getByRole('tab',{name:/^Models/}).click();
 const edit=actions(source.name);
 await choose(source.name,'Edit model',width>390);
 const dialog=page.getByRole('dialog',{name:'Edit catalog model'});
 const name=dialog.getByLabel('Model name');
 await expect(name).toBeFocused();
 await name.fill('  fOrTiGaTe 91g  ');
 await dialog.getByRole('button',{name:'Save model'}).click();
 await expect(dialog.getByText('This model name is already in the catalog.')).toBeVisible();
 await page.screenshot({path:info.outputPath('model-duplicate.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(edit).toBeFocused();
 await choose(source.name,'Edit model',false);
 const renamed='FortiGate 90G (synthetic)';
 await name.fill(renamed);
 await name.press('Enter');
 await expect(actions(renamed)).toBeVisible();
 expect(writes).toHaveLength(2);
 expect(writes[1]).toMatchObject({method:'PATCH',path:'/api/device-models/'+source.id,
  body:{vendor:source.vendor,family:source.family,expected:source.name,name:renamed}});
 expect(writes[1].body).not.toHaveProperty('confirm_device_count');
 await expect(page.getByRole('link',{name:'2 devices using '+renamed})).toBeVisible();
 await choose(renamed,'Edit model',false);
 const confirmed=dialog.getByRole('checkbox',{name:'I verified this hardware model for all 2 linked devices.'});
 await expect(confirmed).not.toBeChecked();
 await confirmed.press('Space');
 await expect(confirmed).toBeChecked();
 await page.screenshot({path:info.outputPath('model-assessment-confirmation.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Correct and reassess'}).press('Enter');
 await expect(page.getByText('Model corrected on 2 devices.',{exact:true})).toBeVisible();
 expect(writes[2].body).toMatchObject({name:renamed,expected:renamed,
  confirm_device_count:2,expected_membership:source.correction_revision});
 await choose(renamed,'Replace model');
 const replace=page.getByRole('dialog',{name:'Replace model'});
 await expect(replace.getByRole('combobox',{name:'Replacement model'})).toBeVisible();
 await page.screenshot({path:info.outputPath('model-replace.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 expect(writes).toHaveLength(3);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
