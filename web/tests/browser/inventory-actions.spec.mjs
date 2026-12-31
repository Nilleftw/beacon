import {notes} from './fortios-fixture.mjs';
import {expect,test} from '@playwright/test';

const workspaces=[
 {id:'primary',name:'Synthetic primary workspace',can_manage:false,can_record:true},
 {id:'managed',name:'Synthetic managed workspace',can_manage:false,can_record:true},
 {id:'readonly',name:'Synthetic read-only workspace',can_manage:false,can_record:false},
];
const device=workspace=>({id:workspace+'-device',tenant_id:workspace,site_id:workspace+'-site',
 hostname:workspace+'-edge.example.test',vendor:'fortinet',product:'fortios',version:'7.4.13',model:'FoRTiGate 200e',model_display:'FortiGate 200E'});
const site=workspace=>({id:workspace+'-site',name:'Synthetic site'});
for(const width of [1512,1065,390,320])test('Inventory uses device permissions per customer at '+width+'px',async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const writes=[];
 const nextTeam='Synthetic network team with a long name';
 let managedTeam=null;
 let readonlyMode=false,managedRetired=false,managedSite='managed-site';
 const primaryCanWrite=width===1512;
 const scopes=workspaces.map(w=>w.id==='primary'?{...w,can_record:primaryCanWrite}:w.id==='managed'?{...w,can_batch_devices:true}:w);
 const origin=new URL(baseURL).origin;
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  const id=url.searchParams.get('workspace_id')??'primary';
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(request.method()!=='GET'){
   writes.push([request.method(),url.pathname,id,request.postDataJSON()]);
   if(url.pathname==='/api/assets/managed-device/retirement')managedRetired=true;
   if(url.pathname==='/api/assets/managed-device/identity')managedTeam=request.postDataJSON().team?.name??managedTeam;
   if(url.pathname==='/api/assets/batch')managedSite=request.postDataJSON().destination;
   return route.fulfill({status:204});
  }
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'primary',name:workspaces[0].name,can_assign_team:primaryCanWrite&&!readonlyMode}});
   case '/api/msp/workspaces':return items(readonlyMode?scopes.map(w=>({...w,can_manage:false,can_record:false,can_batch_devices:false})):scopes);
   case '/api/teams':return items([nextTeam]);
   case '/api/sites':return items([site(id),{id:id+'-destination',name:'Synthetic destination site with a long name'},{id:id+'-retired',name:'Synthetic retired destination',retired_at:'2026-01-01'}]);
   case '/api/assets':{
    const asset={...device(id),...(id==='managed'?{site_id:managedSite,responsible_team:managedTeam,retired_at:managedRetired?'2026-01-01':null}:{})};
    return items((!url.searchParams.has('site_id')||url.searchParams.get('site_id')===asset.site_id)&&
      (!asset.retired_at||url.searchParams.get('include_retired')==='true')?[asset]:[]);
   }
   case '/api/msp/overview':return items(workspaces.flatMap(w=>[
    site(w.id),{id:w.id+'-destination',name:'Synthetic destination site with a long name'},{id:w.id+'-retired',name:'Synthetic retired destination',retired_at:'2026-01-01'},
   ].map(s=>({workspace_id:w.id,workspace:w.name,site_id:s.id,site:s.name,retired_at:s.retired_at,assets:s.id===site(w.id).id?1:0,can_manage:false}))));
   default:return /^\/(?:api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
 const table=page.getByRole('table',{name:'Devices',exact:true});
 const row=id=>table.getByRole('row').filter({hasText:device(id).hostname});
 const edit=id=>row(id).getByRole('link',{name:'Edit '+device(id).hostname,exact:true});
 const decommission=page.getByRole('button',{name:'Decommission',exact:true});
 const snapshot=async name=>{
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:testInfo.outputPath(name+'.png'),animations:'disabled'});
 };
 await page.goto('/#/assets');
 const open=id=>row(id).getByRole('link',{name:'Open '+device(id).hostname,exact:true});
 await expect(open('managed')).toBeVisible();
 await expect(row('managed').getByRole('link',{name:device('managed').hostname,exact:true})).toHaveCount(0);
 await expect(table.getByRole('checkbox')).toHaveCount(0);
 await expect(table.getByRole('columnheader',{name:'Actions',exact:true})).toHaveCount(0);
 await expect(table.getByRole('columnheader',{name:'Status',exact:true})).toHaveCount(0);
 await expect(page.getByRole('group',{name:'Active filters'})).toHaveCount(0);
 await expect(row('managed')).toContainText('FortiGate 200E');
 await snapshot('inventory-actions');
 const filter=page.getByRole('button',{name:'Filter devices',exact:true});
 const active=page.getByRole('radio',{name:'Active',exact:true});
 const retired=page.getByRole('radio',{name:'Decommissioned',exact:true});
 await filter.click();
 await active.press('ArrowDown');
 await expect(retired).toBeChecked();
 await expect(retired).toBeFocused();
 await page.keyboard.press('Escape');
 await expect(filter).toBeFocused();
 await expect(filter).toHaveAttribute('aria-expanded','false');
 await filter.press('Enter');
 await retired.press('ArrowUp');
 await expect(active).toBeFocused();
 const options=page.getByRole('complementary',{name:'Devices filters'});
 await expect(options.getByRole('button',{name:'Columns',exact:true})).toHaveCount(0);
 await expect(options.getByRole('button',{name:'Select devices',exact:true})).toHaveCount(0);
 await page.keyboard.press('Escape');
 await page.getByRole('button',{name:'Columns',exact:true}).press('Enter');
 const chooser=page.getByRole('dialog',{name:'Visible columns'});
 await chooser.getByRole('checkbox',{name:'Actions',exact:true}).press('Space');
 await chooser.getByRole('checkbox',{name:'Status',exact:true}).press('Space');
 await chooser.getByRole('button',{name:'Apply columns',exact:true}).press('Enter');
 if(width>=1065)await expect(table.getByRole('columnheader',{name:'Status',exact:true})).toBeVisible();
 await expect(edit('managed')).toBeVisible();
 if(primaryCanWrite)await expect(edit('primary')).toBeVisible();
 else await expect(edit('primary')).toHaveCount(0);
 await expect(edit('readonly')).toHaveCount(0);
 await page.getByRole('button',{name:'Select devices',exact:true}).press('Enter');
 await expect(filter).toHaveAttribute('aria-expanded','false');
 const selected=row('managed').getByRole('checkbox');
 await expect(selected).toBeFocused();
 await selected.press('Space');
 await expect(page.getByRole('button',{name:'Edit',exact:true})).toBeVisible();
 await expect(decommission).toHaveCount(0);
 await page.getByRole('button',{name:'Done selecting devices',exact:true}).press('Enter');
 await expect(page.getByRole('button',{name:'Select devices',exact:true})).toBeFocused();
 await expect(selected).toHaveCount(0);
 await edit('managed').press('Enter');
 await expect(page.getByRole('heading',{name:'Edit '+device('managed').hostname})).toBeVisible();
 await expect(page.locator('#edit-site-device-model')).toHaveValue('FortiGate 200E');
 await expect(page.getByRole('button',{name:'Save changes',exact:true})).toBeDisabled();
 const teamField=page.getByLabel('Responsible team',{exact:true});
 await expect(teamField).toHaveValue('unassigned');
 await teamField.selectOption({label:nextTeam});
 await expect(page.getByRole('button',{name:'Save changes',exact:true})).toBeEnabled();
 await snapshot('device-team-edit');
 await page.getByRole('button',{name:'Save changes',exact:true}).click();
 await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0][3]).not.toHaveProperty('model');
 expect(writes[0][3]).not.toHaveProperty('software_version');
 expect(writes[0]).toMatchObject(['PATCH','/api/assets/managed-device/identity','managed',{hostname:device('managed').hostname,team:{expected:null,name:nextTeam}}]);

 await expect(page).toHaveURL(/#\/customers\/managed\/managed-site\/details$/);
 await page.goto('/#/assets');
 await open('managed').click();
 const editDetails=page.getByRole('link',{name:'Edit device',exact:true});
 await expect(editDetails).toBeVisible();
 await expect(page.getByText('FortiGate 200E',{exact:true})).toBeVisible();
 await expect(page.getByRole('region',{name:'Assignment',exact:true})).toContainText(nextTeam);
 await snapshot('inventory-device-details');
 await editDetails.press('Enter');
 await expect(page.getByLabel('Hostname',{exact:true})).toBeVisible();

 const siteDetails='/#/customers/managed/managed-site/details';
 await page.goto(siteDetails);
 const hostname=row('managed').getByRole('link',{name:device('managed').hostname,exact:true});
 await expect(hostname.locator('svg')).toHaveCount(0);
 const move=row('managed').getByRole('button',{name:'Move to site: '+device('managed').hostname,exact:true});
 await expect(move).toBeVisible();
 await expect(row('managed').getByRole('checkbox')).toHaveCount(0);
 await page.getByRole('button',{name:'Select devices',exact:true}).click();
 await expect(row('managed').getByRole('checkbox')).not.toBeChecked();
 await page.getByRole('button',{name:'Done selecting devices',exact:true}).click();
 await expect(row('managed').getByRole('checkbox')).toHaveCount(0);
 await snapshot('site-actions');
 await move.press('Enter');
 const moveDialog=page.getByRole('dialog',{name:'Move device to a site',exact:true});
 await expect(moveDialog).toBeVisible();
 const destination=moveDialog.getByRole('combobox',{name:'Destination site'});
 await expect(destination.getByRole('option',{name:'Synthetic site',exact:true})).toHaveCount(0);
 await expect(destination.getByRole('option',{name:'Synthetic retired destination',exact:true})).toHaveCount(0);
 await expect(moveDialog.getByRole('button',{name:'Move device',exact:true})).toBeDisabled();
 await snapshot('site-move');
 await page.mouse.click(4,page.viewportSize().height-4);
 await expect(page).toHaveURL(new URL(siteDetails,baseURL).href);
 await expect(moveDialog).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(moveDialog).toHaveCount(0);
 await expect(move).toBeFocused();
 expect(writes).toHaveLength(1);
 await move.click();
 await destination.selectOption('managed-destination');
 await moveDialog.getByRole('button',{name:'Move device',exact:true}).click();
 await expect(row('managed')).toHaveCount(0);
 expect(writes[1][3].items[0].model).toBe('FoRTiGate 200e');
 expect(writes[1]).toMatchObject(['POST','/api/assets/batch','managed',{action:'move',destination:'managed-destination',items:[{asset_id:'managed-device',site_id:'managed-site'}]}]);
 await page.goto('/#/customers/managed/managed-destination/details');
 await row('managed').getByRole('link',{name:device('managed').hostname,exact:true}).click();
 await expect(page.getByRole('region',{name:'Device information',exact:true})).toBeVisible();
 await expect(decommission).toBeVisible();
 await snapshot('site-device-details');
 await decommission.press('Enter');
 const dialog=page.getByRole('dialog',{name:'Decommission device',exact:true});
 await expect(dialog.getByRole('button',{name:'Decommission',exact:true})).toHaveClass(/cds--btn--danger(?:\s|$)/);
 await snapshot('device-decommission');
 await dialog.getByRole('button',{name:'Cancel',exact:true}).press('Enter');
 await expect(dialog).toHaveCount(0);
 expect(writes).toHaveLength(2);
 await decommission.click();
 await dialog.getByRole('button',{name:'Decommission',exact:true}).click();
 await expect(page.getByRole('region',{name:'Device information',exact:true})).toContainText('Decommissioned');
 expect(writes[2]).toMatchObject(['PATCH','/api/assets/managed-device/retirement','managed',{action:'retire'}]);

 await page.goto('/#/assets');
 await open('readonly').press('Enter');
 await expect(page.getByRole('region',{name:'Device information',exact:true})).toBeVisible();
 await expect(editDetails).toHaveCount(0);
 await expect(decommission).toHaveCount(0);
 await page.goto('/#/customers/readonly/readonly-site/edit-device/readonly-device');
 await expect(page.getByText('This device cannot be edited.',{exact:true})).toBeVisible();
 await expect(page.getByLabel('Hostname',{exact:true})).toHaveCount(0);
 expect(writes).toHaveLength(3);
 readonlyMode=true;
 await page.goto('/#/assets');
 await page.reload();
 await expect(row('readonly')).toBeVisible();
 await expect(row('managed')).toHaveCount(0);
 await expect(table.getByRole('columnheader',{name:'Actions',exact:true})).toHaveCount(0);
 await expect(table.getByRole('checkbox',{name:/Select /})).toHaveCount(0);
 await expect(table.getByRole('link',{name:/^Edit /})).toHaveCount(0);
 await snapshot('inventory-readonly');
});

async function firmwareFixture(page,baseURL,model,releases=notes,version='UNKNOWN'){
 const raw={...device('primary'),model,model_display:model,version};
  const writes=[];
  const origin=new URL(baseURL).origin;
  await page.route('**/*',route=>{
   const request=route.request(),url=new URL(request.url());
   if(url.origin!==origin)return route.abort();
   const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
   if(request.method()==='PATCH'&&url.pathname==='/api/assets/primary-device/identity'){
    writes.push(request.postDataJSON());return route.fulfill({status:204});
   }
   if(request.method()!=='GET')return route.abort();
   switch(url.pathname){
   case '/api/fortios-releases':return items(releases);
    case '/auth/session':return route.fulfill({json:{authenticated:true}});
    case '/api/msp/workspaces':return items([workspaces[0]]);
    case '/api/msp/overview':return items([{workspace_id:'primary',workspace:workspaces[0].name,
     site_id:raw.site_id,site:'Synthetic site',assets:1}]);
    case '/api/sites':return items([site('primary')]);
    case '/api/assets':return items([raw]);
    default:return /^\/(?:api|auth)\//.test(url.pathname)?items([]):route.continue();
   }
  });
 return writes;
}

for(const width of [1512,320])test('Firmware search accepts an unlisted observed version at '+width+'px',async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const writes=await firmwareFixture(page,baseURL,null);
 await page.goto('/#/customers/primary/primary-site/edit-device/primary-device');
 const input=page.getByRole('combobox',{name:'Installed firmware version'});
 const picker=input.locator("xpath=ancestor::div[contains(@class,'--combo-box')]").first();
 await expect(input).toHaveValue('Unknown');
 await input.evaluate(element=>element.scrollIntoView({block:'center'}));
 await expect(page.getByText('Model compatibility is unverified.')).toBeVisible();
 await input.fill('7.4');
 await expect(picker.getByRole('option',{name:'7.4.13 build 2933',exact:true})).toBeVisible();
 await expect(picker.getByRole('option',{name:'7.6.8 build 3744',exact:true})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('firmware-search.png'),animations:'disabled'});
 await input.fill('7.0.2');
 await expect(picker.getByRole('option',{name:'7.4.13 build 2933',exact:true})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('firmware-no-match.png'),animations:'disabled'});
 expect(writes).toHaveLength(0);
 await input.press('Enter');
 expect(writes).toHaveLength(0);
 await page.getByRole('button',{name:'Save changes',exact:true}).click();
 await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0].software_version).toEqual({expected:'UNKNOWN',name:'7.0.2'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

test.describe('firmware picker on touch',()=>{
 test.use({hasTouch:true,isMobile:true,viewport:{width:390,height:844}});
 test('browse from Unknown, then clear, close, reopen and search',async({page,baseURL},testInfo)=>{
  const writes=await firmwareFixture(page,baseURL,'FortiGate 60F');
  await page.goto('/#/customers/primary/primary-site/edit-device/primary-device');
  const input=page.getByRole('combobox',{name:'Installed firmware version'});
  const picker=input.locator("xpath=ancestor::div[contains(@class,'--combo-box')]").first();
  const option=version=>picker.getByRole('option',{name:version,exact:true});
  await expect(input).toHaveValue('Unknown');
  const arrow=picker.getByRole('button',{name:'Open',exact:true});
  await arrow.evaluate(element=>element.scrollIntoView({block:'center'}));
  const hit=await arrow.boundingBox();
  const near={x:hit.x+hit.width/2,y:hit.y+hit.height+5};
  expect(await arrow.evaluate((element,{x,y})=>document.elementFromPoint(x,y)===element,near)).toBe(true);
  await page.touchscreen.tap(near.x,near.y);
  await expect(option('7.4.13 build 2933')).toBeVisible();
  await expect(input).toHaveAttribute('inputmode','none');
  await picker.getByRole('button',{name:'Clear selected item'}).tap();
  if(await picker.getByRole('button',{name:'Close',exact:true}).count())await picker.getByRole('button',{name:'Close',exact:true}).tap();
  await picker.getByRole('button',{name:'Open',exact:true}).tap();
  await expect(input).toHaveAttribute('inputmode','none');
  await expect(option('7.4.13 build 2933')).toBeVisible();
  await page.screenshot({path:testInfo.outputPath('mobile-firmware-list.png'),animations:'disabled'});
  for(let i=0;i<4;i++){
   await picker.getByRole('button',{name:'Close',exact:true}).tap();
   await expect(input).toHaveAttribute('aria-expanded','false');
   await picker.getByRole('button',{name:'Open',exact:true}).tap();
   await expect(option('7.4.13 build 2933')).toBeInViewport();
  }
  await page.setViewportSize({width:390,height:390});
  await expect(input).toBeInViewport({ratio:1});
  await expect(option('7.4.13 build 2933')).toBeInViewport();
  await page.screenshot({path:testInfo.outputPath('mobile-firmware-short-viewport.png'),animations:'disabled'});
  await page.setViewportSize({width:390,height:844});
  await input.tap();
  await expect(input).not.toHaveAttribute('inputmode','none');
  await input.fill('7.4');
  await expect(option('7.6.8 build 3744')).toHaveCount(0);
  await option('7.4.13 build 2933').tap();
  await page.getByRole('button',{name:'Save changes',exact:true}).tap();
  await expect.poll(()=>writes.length).toBe(1);
  expect(writes[0].software_version).toEqual({expected:'UNKNOWN',name:'v7.4.13-build2933'});
 });
});

for(const width of [1512,390,320])test('Empty firmware catalog keeps manual recording available at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const recorded='v7.4.9-build2800';
 const writes=await firmwareFixture(page,baseURL,'FG-60F',[],recorded);
 await page.goto('/#/assets/firmware');
 await expect(page.locator('html')).toHaveClass(/cds--g100/);
 await expect(page.getByRole('tab',{name:'Firmware',exact:true})).toHaveAccessibleDescription('0 catalog releases');
 await expect(page.getByText(/^No releases yet/)).toBeVisible();
 await expect(page.getByText(/to view or record installed firmware/)).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('empty.png'),fullPage:true});
 await page.getByRole('tabpanel').getByRole('link',{name:'Devices',exact:true}).press('Enter');
 await expect(page.getByRole('table',{name:'Devices',exact:true})).toContainText('7.4.9');
 await page.getByRole('link',{name:'Open primary-edge.example.test',exact:true}).click();
 await page.getByRole('link',{name:'Edit device',exact:true}).click();
 const input=page.getByRole('combobox',{name:'Installed firmware version'});
 await expect(input).toHaveValue('7.4.9 build 2800');
 await input.press('ArrowDown');
 await expect(page.getByRole('option',{name:'7.4.9 build 2800'})).toBeVisible();
 await input.fill('v7.4.12-build2902');
 await page.screenshot({path:info.outputPath('manual.png'),fullPage:true});
 expect(writes).toEqual([]);
 await input.press('Enter');
 expect(writes).toHaveLength(0);
 await page.getByRole('button',{name:'Save changes',exact:true}).click();
 await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0].software_version).toEqual({expected:recorded,name:'v7.4.12-build2902'});
});
