import {expect,test} from '@playwright/test';

const model={id:'8d11cbd8-9073-4f4a-9c03-14bd415942fd',vendor:'fortinet',family:'FortiGate',name:'FortiGate 401F',devices:3};
const device={tenant_id:'a',site_id:'a1',vendor:'fortinet',product:'fortios',version:'7.4.13',responsible_team:'East'};
const assets=[
 {...device,id:'active',hostname:'east.example.test',model:'Fortigate 401f',model_display:model.name},
 {...device,id:'retired',hostname:'east-retired.example.test',model:'FortiGate 401F',retired_at:'2026-01-01'},
 {...device,id:'west',hostname:'west.example.test',model:'FortiGate 401F',responsible_team:'West'},
 {...device,id:'similar',hostname:'east-other.example.test',model:'FortiGate 401F-Other'},
];

for(const width of [1512,1065,390,320])test('model count applies its exact filter in Device Inventory at '+width+'px',async({page},info)=>{
 await page.setViewportSize({width,height:982});
 await page.addInitScript(()=>localStorage.setItem('fortiwatch-workspace-team-v2',JSON.stringify('East')));
 const methods=[],assetLimits=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),url=new URL(request.url());
  if(request.method()!=='GET'){methods.push(request.method());return route.abort();}
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/model-catalogue':return url.searchParams.has('count_only')?route.fulfill({json:{total:2}}):items([model,{...model,id:'unused',name:'Unused model',devices:0}]);
   case `/api/model-catalogue/${model.id}/devices`:return route.fulfill({
    json:{model,items:assets.filter(a=>a.id!=='similar'),total:3,has_more:false}});
   case '/api/context':return route.fulfill({json:{tenant_id:'a',name:'Synthetic customer'}});
   case '/api/msp/workspaces':return items([{id:'a',name:'Synthetic customer'}]);
   case '/api/sites':return items([{id:'a1',name:'Synthetic Site',site_code:'SITE1'}]);
   case '/api/teams':return items(['East','West']);
   case '/api/assets':assetLimits.push(url.searchParams.get('limit'));return items(assets.filter(a=>
    (!url.searchParams.has('team_scope')||a.responsible_team===url.searchParams.get('team_scope'))&&
    (!a.retired_at||url.searchParams.get('include_retired')==='true')));
   default:return url.pathname.startsWith('/api/model-catalogue/')?
    route.fulfill({status:404,json:{detail:{code:'MODEL_NOT_FOUND'}}}):items([]);
  }
 });
 await page.goto('/#/assets/models');
 const models=page.getByRole('table',{name:'Models',exact:true});
 await expect(page.getByRole('button',{name:'Filter models'})).toBeVisible();
 await expect(page.locator('#model-catalogue-search')).toBeVisible();
 const tab=name=>page.getByRole('tab',{name,exact:true});
 async function totals(){
  await expect(tab('Devices')).toHaveAttribute('aria-description',/^2 (?:active )?devices$/);
  await expect(tab('Firmware catalog')).toHaveAttribute('aria-description',/^\d+ catalog releases$/);
  await expect(tab('Models')).toHaveAttribute('aria-description','2 catalog models');
  await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 }
 await totals();
 expect(assetLimits).toEqual(['1']);
 await expect(page.getByRole('heading',{name:'Supported models',exact:true})).toHaveCount(0);
 await page.evaluate(()=>document.fonts.ready);
 if(width>=672){
  const buttons=models.getByRole('button',{name:/^Actions for /});
  const pos=await buttons.evaluateAll(nodes=>nodes.map(el=>{
   const {x,width,height}=el.getBoundingClientRect();return {x,width,height};
  }));
  expect(pos).toHaveLength(2);
  expect(pos[0]).toEqual(pos[1]);
  await expect(buttons.locator('svg')).toHaveCount(2);
 }
 await page.screenshot({path:info.outputPath('models.png'),animations:'disabled'});
 const remove=page.getByRole('button',{name:'Actions for Unused model',exact:true});
 await remove.click();
 await page.getByRole('menuitem',{name:'Delete model',exact:true}).click();
 await expect(page.getByRole('dialog',{name:'Delete model'})).toBeVisible();
 await page.screenshot({path:info.outputPath('model-delete.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(remove).toBeFocused();
 const search=page.locator('#model-catalogue-search');
 await search.click();await page.keyboard.type('unused');
 await expect(models.locator('tbody tr')).toHaveCount(1);
 await totals();
 await tab('Devices').click();await totals();
 await expect(page.getByRole('table',{name:'Devices',exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('devices-tabs.png'),animations:'disabled'});
 await tab('Firmware catalog').press('Enter');await totals();
 await expect(page.getByText('No releases yet from vendor sources',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('firmware-tabs.png'),animations:'disabled'});
 await tab('Models').click();await totals();
 expect(assetLimits.filter(limit=>limit==='100')).toHaveLength(1);
 await expect(models.locator('tbody tr')).toHaveCount(2);
 const replace=page.getByRole('button',{name:'Actions for FortiGate 401F',exact:true});
 await replace.press('Enter');
 await page.getByRole('menuitem',{name:'Replace model',exact:true}).press('Enter');
 await expect(page.getByRole('dialog',{name:'Replace model'})).toBeVisible();
 await page.screenshot({path:info.outputPath('model-replace.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(replace).toBeFocused();
 const link=models.getByRole('link',{name:'3 devices using FortiGate 401F'});
 await expect(models.getByRole('row').filter({hasText:'Unused model'}).getByRole('link')).toHaveCount(0);
 if(width===1512)await link.press('Enter');else await link.click();
 await expect(page.getByRole('tab',{name:'Devices',exact:true})).toHaveAttribute('aria-selected','true');
 await expect(page).toHaveURL(new RegExp('/by-model/'+model.id));
 await expect(page.getByText('Model: FortiGate 401F',{exact:true})).toBeVisible();
 const table=page.getByRole('table',{name:'Devices',exact:true});
 await expect(table.locator('tbody>tr')).toHaveCount(1);
 await totals();
 await expect(table).toContainText(model.name);
 await expect(table).not.toContainText('Fortigate 401f');
 await expect(table.getByRole('link',{name:'Open east.example.test',exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.evaluate(()=>document.fonts.ready);
 await page.screenshot({path:info.outputPath('model-devices.png'),animations:'disabled'});
 await page.getByRole('searchbox',{name:'Search devices',exact:true}).fill('no-such-device');
 await expect(table.locator('tbody>tr')).toHaveCount(0);
 await totals();
 await page.reload();
 await expect(table.locator('tbody>tr')).toHaveCount(1);
 if(width===1512){
  await page.getByRole('button',{name:'Filter devices',exact:true}).click();
  await page.getByRole('radio',{name:'Decommissioned',exact:true}).press('Space');
  await expect(table.getByRole('link',{name:'Open east-retired.example.test',exact:true})).toBeVisible();
  await page.keyboard.press('Escape');
 }
 await page.getByRole('button',{name:'Remove model filter'}).press('Enter');
 await expect(page).toHaveURL(/#\/assets$/);
 await expect(table.locator('tbody>tr')).toHaveCount(2);
 if(width===1512){
  await page.getByRole('button',{name:'Filter devices',exact:true}).click();
  const dialog=page.getByRole('complementary',{name:'Devices filters',exact:true});
  await dialog.getByRole('checkbox',{name:model.name,exact:true}).press('Space');
  await expect(dialog.getByRole('button',{name:'Reset Model filter'})).toBeVisible();
  await dialog.getByRole('button',{name:'Close filters',exact:true}).click();
  await expect(table.locator('tbody>tr')).toHaveCount(1);
  await expect(table).toContainText('east.example.test');
 }
 await page.goto('/#/assets/models/'+model.id);
 await expect(page).toHaveURL(new RegExp('/by-model/'+model.id));
 await expect(table.locator('tbody>tr')).toHaveCount(1);
 await page.goto('/#/assets/by-model/invalid-model');
 await expect(page.getByText('This model is no longer in the catalog.')).toBeVisible();
 for(const path of ['/#/assets','/#/assets/firmware']){
  await page.goto(path);
  await page.reload();
  await totals();
 }
 expect(methods).toEqual([]);
});


for(const width of [1512,390,320])test('model row actions at '+width+'px',async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const methods=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),url=new URL(request.url());
  if(request.method()!=='GET'){methods.push(request.method());return route.abort();}
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(url.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(url.pathname==='/api/model-catalogue')return items([model,{...model,id:'unused',name:'Unused model',devices:0}]);
  if(url.pathname==='/api/msp/workspaces')return items([{id:'a',name:'Synthetic customer'}]);
  return items([]);
 });
 await page.goto('/#/assets/models');
 const replace=page.getByRole('button',{name:'Actions for FortiGate 401F',exact:true});
 const remove=page.getByRole('button',{name:'Actions for Unused model',exact:true});
 await expect(replace.locator('svg')).toHaveCount(1);
 await expect(remove.locator('svg')).toHaveCount(1);
 await page.screenshot({path:info.outputPath('model-icons.png'),animations:'disabled'});
 await replace.press('Enter');
 await page.getByRole('menuitem',{name:'Replace model',exact:true}).press('Enter');
 await expect(page.getByRole('dialog',{name:'Replace model'})).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(replace).toBeFocused();
 await remove.click();
 await page.getByRole('menuitem',{name:'Delete model',exact:true}).click();
 await expect(page.getByRole('dialog',{name:'Delete model'})).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(remove).toBeFocused();
 expect(methods).toEqual([]);
});
