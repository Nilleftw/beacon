import {expect,test} from '@playwright/test';

for(const [width,light] of [[1512,false],[1512,true],[1065,false],[390,false],[320,false]])test(`custom role matrix ${width} ${light?'light':'dark'}`,async({page},info)=>{
 await page.setViewportSize({width,height:960});
 let role=null,apiAccess=false;
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',can_manage_accounts:true}});
  if(path==='/api/system/accounts')return route.fulfill({json:{items:[{id:'member',username:'lab-user',roles:['viewer'],status:'Active',api_access:apiAccess}],has_more:false}});
  if(path==='/api/system/roles'&&request.method()==='POST'){
   const body=request.postDataJSON();expect(body.name).toBe('Network device editor');
   expect(body.permissions.sort()).toEqual(['devices_read','devices_write','firmware_read']);
   role={id:'synthetic-role',...body};return route.fulfill({status:201,json:role});
  }
  if(path==='/api/system/roles')return route.fulfill({json:{items:role?[role]:[]}});
  if(path==='/api/system/accounts/member/api-access'){
   expect(request.method()).toBe('PUT');expect(request.postDataJSON()).toEqual({enabled:true});apiAccess=true;return route.fulfill({status:204});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/system/users');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const rolesSection=page.getByRole('region',{name:'Roles',exact:true});
 const rolesTable=rolesSection.getByRole('table',{name:'Roles',exact:true});
 await expect(rolesTable.locator('tbody tr')).toHaveCount(3);
 const operatorRole=rolesTable.getByRole('row').filter({has:page.locator('.builtin-role-name').filter({hasText:/^Operator$/})});
 const technicianRole=rolesTable.getByRole('row').filter({has:page.locator('.builtin-role-name').filter({hasText:/^Technician$/})});
 const expectedRead=['Read across all customers'];
 const expectedTechnician=[...expectedRead,'Edit inventory and findings','Change customer teams','Decommission records','Create customers','Import devices across customers'];
 await expect(operatorRole.locator('.role-access-list li')).toHaveText([...expectedTechnician,'Manage accounts and roles','Permanently remove eligible inventory']);
 await expect(technicianRole.locator('.role-access-list li')).toHaveText(expectedTechnician);
 const standard=await technicianRole.locator('.builtin-role-name').evaluate(el=>{
  const range=document.createRange();range.selectNodeContents(el);return [...range.getClientRects()].filter(rect=>rect.width>0).length;
 });
 expect(standard).toBe(1);
 if(width>=1065){
  const inset=await operatorRole.locator('.role-access-list').evaluate(list=>{
   const cell=list.closest('td'),a=cell.getBoundingClientRect(),b=list.getBoundingClientRect();
   return [b.top-a.top,a.bottom-b.bottom];
  });
  expect(inset.every(value=>value>=8)).toBe(true);
 }

 await expect(rolesSection).toContainText('No custom roles created yet.');
 await rolesSection.getByRole('button',{name:'Create role',exact:true}).press('Enter');
 const dialog=page.getByRole('dialog',{name:'Create role'});
 await dialog.getByRole('textbox',{name:'Role name'}).fill('Network device editor');
 await dialog.getByRole('checkbox',{name:'Devices write'}).press('Space');
 await expect(dialog.getByRole('checkbox',{name:'Devices read'})).toBeChecked();
 await expect(dialog.getByRole('checkbox',{name:'Devices read'})).toBeDisabled();
 await dialog.locator('label[for=perm-firmware-read]').click();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await dialog.screenshot({path:info.outputPath('permission-matrix.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Create role',exact:true}).press('Enter');
 await expect(dialog).toHaveCount(0);
 // Wait for Carbon and the shared account modal to restore focus before opening another control.
 await expect(rolesSection.getByRole('button',{name:'Create role',exact:true})).toBeFocused();
 const created=rolesTable.getByRole('row').filter({hasText:'Network device editor'});
 await expect(created).toContainText('Custom');
 await expect(created).toContainText('Devices: Read');
 await expect(created).toContainText('Devices: Write');
 await expect(created).toContainText('Firmware catalog: Read');
 await expect(created.locator('.role-access-list li')).toHaveText(['Devices: Read','Devices: Write','Firmware catalog: Read']);
 await expect(rolesSection).not.toContainText('No custom roles created yet.');
 await page.screenshot({path:info.outputPath('created-role.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Actions for lab-user'}).press('Enter');
 await page.getByRole('menuitem',{name:'Assign roles',exact:true}).press('Enter');
 const assign=page.getByRole('dialog',{name:'Assign roles',exact:true});
 await expect(assign.getByRole('checkbox',{name:'Network device editor',exact:true})).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(assign).toHaveCount(0);
 const action=page.getByRole('button',{name:'Actions for lab-user'});
 if(width<600)await action.click();else await action.press('Enter');
 const menuItem=page.getByRole('menuitem',{name:'API access'});
 if(width<600)await menuItem.click();else await menuItem.press('Enter');
 const apiDialog=page.getByRole('dialog',{name:'API access'});
 await expect(apiDialog.getByText('Allow this account to create and use programmatic credentials.',{exact:false})).toBeVisible();
 await apiDialog.locator('label[for=account-api-access]').click();
 await apiDialog.screenshot({path:info.outputPath('api-access.png'),animations:'disabled'});
 await apiDialog.getByRole('button',{name:'Save',exact:true}).click();
 await expect(apiDialog).toHaveCount(0);
});

test('restricted advisory role gets only Advisories navigation and direct Settings is rejected',async({page})=>{
 await page.setViewportSize({width:1512,height:960});
 await page.route(/\/(?:auth|api)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',restricted_features:true,feature_permissions:['advisories_read']}});
  expect(path).not.toContain('/api/system/accounts');
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/system/users');
 await expect(page.getByRole('heading',{name:'Access denied'})).toBeVisible();
 const nav=page.getByRole('navigation',{name:'Beacon navigation'});
 await expect(nav.getByRole('link',{name:'Advisories'})).toBeVisible();
 await expect(nav.getByRole('link',{name:'Settings'})).toHaveCount(0);
 await expect(nav.getByRole('link',{name:'Inventory'})).toHaveCount(0);
 await expect(nav.getByRole('link',{name:'Overview'})).toHaveCount(0);
 await expect(nav.getByRole('link',{name:'Customers'})).toHaveCount(0);
 await nav.getByRole('link',{name:'Advisories'}).click();
 await expect(page.getByRole('heading',{name:'Advisories',exact:true})).toBeVisible();
});

test('failed role catalog does not expose a false role list or creation action',async({page})=>{
 await page.route(/\/(?:api|auth)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(path==='/api/system/roles')return route.fulfill({status:403,json:{}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 await expect(page.getByText('Accounts and roles could not be loaded.',{exact:false})).toBeVisible();
 await expect(page.getByRole('table',{name:'Roles',exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Create role',exact:true})).toHaveCount(0);
});

for(const width of [1512,320])test('long and dense custom roles stay searchable and fit at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const name='Synthetic'+('LongRoleName'.repeat(6));
 const custom=Array.from({length:35},(_,i)=>({id:'role-'+i,name:i===0?name:'Synthetic role '+i,
  permissions:['overview_read','advisories_read','advisories_write','customers_read','customers_write','devices_read','devices_write','firmware_read','models_read','models_write','settings_read','audit_read','reports_export','decommission_devices']}));
 await page.route(/\/(?:api|auth)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(path==='/api/system/roles')return route.fulfill({json:{items:custom}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 const section=page.getByRole('region',{name:'Roles',exact:true}),table=section.getByRole('table',{name:'Roles',exact:true});
 await expect(table.locator('tbody tr')).toHaveCount(25);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 const region=section.getByRole('region',{name:'Roles table',exact:true});
 expect(await region.evaluate(el=>el.scrollWidth-el.clientWidth)).toBeLessThanOrEqual(1);
 const search=section.getByRole('searchbox',{name:'Search roles',exact:true});
 await search.focus();
 await search.fill(name);
 await expect(table.locator('tbody tr')).toHaveCount(1);
 await expect(table).toContainText(name);
 await expect(table).toContainText('Reports and export');
 await expect(table.locator('.role-access-list li')).toHaveCount(custom[0].permissions.length);
 await expect(table.locator('.role-access-list li').filter({hasText:'Reports and export'})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await section.scrollIntoViewIfNeeded();
 await page.screenshot({path:info.outputPath('dense-role-search.png'),animations:'disabled'});
});
