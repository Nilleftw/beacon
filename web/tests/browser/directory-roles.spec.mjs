import {test,expect} from '@playwright/test';

for(const width of [1512,390])test('role preview and Technician actions at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 let writes=[], role='operator';
 await page.route('**/*',async r=>{
  const q=r.request(),u=new URL(q.url()),send=json=>r.fulfill({json});
  if(q.method()==='POST'&&u.pathname==='/api/customers'){
   writes.push(q.postDataJSON());return r.fulfill({status:201,json:{id:'new-synthetic'}});
  }
  if(q.method()!=='GET')return r.abort();
  switch(u.pathname){
  case '/auth/session':return send({authenticated:true});
  case '/api/context':return send({tenant_id:'a',name:'Synthetic lab',role:role==='operator'?'admin':'analyst',can_manage_accounts:role==='operator'});
  case '/api/msp/workspaces':return send({items:[{id:'a',name:'Synthetic lab'}],has_more:false});
  case '/api/system/accounts':return send({items:[{id:'tech',username:'synthetic-tech',roles:['viewer'],status:'Active',protected:false}],has_more:false});
  case '/api/system/roles':return send({items:[{id:'device-only',name:'Devices only',permissions:['edit_devices']}]});
  case '/api/customers/capabilities':return send({can_create:role==='technician'});
  case '/api/assets/import/capabilities':return send({single_customer:role==='technician',directory:role==='technician'});
  }
  return /^\/(api|auth)\//.test(u.pathname)?send({items:[],total:0,has_more:false}):r.continue();
 });
 await page.goto('/#/system/users');
 await page.getByRole('button',{name:/^Actions for /}).click();
 await page.getByRole('menuitem',{name:'Assign roles',exact:true}).click();
 const assign=page.getByRole('dialog',{name:'Assign roles',exact:true});
 const permissions=assign.getByRole('region',{name:'Effective permissions'});
 await expect(permissions.getByText('Create customers',{exact:true})).toHaveCount(0);
 await assign.getByText('Technician',{exact:true}).click();
 await expect(permissions.getByText('Create customers',{exact:true})).toBeVisible();
 await expect(permissions.getByText('Import devices across customers',{exact:true})).toBeVisible();
 await expect(permissions.getByText('Manage accounts and roles',{exact:true})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('assign.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(page.getByRole('dialog')).toHaveCount(0);
 role='technician';
 await page.goto('/#/customers');
 await page.getByRole('button',{name:'New customer',exact:true}).press('Enter');
 const dialog=page.getByRole('dialog',{name:'New customer'});
 const submit=dialog.getByRole('button',{name:'Create customer'});
 await expect(submit).toBeDisabled();
 await dialog.getByRole('textbox',{name:'Customer name'}).fill('Synthetic customer for Technician');
 await expect(submit).toBeEnabled();
 await page.screenshot({path:info.outputPath('create.png'),animations:'disabled'});
 await submit.click();
 await expect(dialog).toHaveCount(0);
 expect(writes).toEqual([{name:'Synthetic customer for Technician'}]);
 await page.goto('/#/assets/import/customers');
 await expect(page.getByText('New customers and sites are only created after you approve them in the preview.')).toBeVisible();
 await expect(page.getByRole('link',{name:'Download CSV template with Customer ID'})).toBeVisible();
 await expect(page.getByRole('button',{name:'Preview CSV'})).toBeDisabled();
 await page.screenshot({path:info.outputPath('import.png'),animations:'disabled'});
});

for(const width of [1512,390,320])test('higher preset roles include disabled lower roles at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 const account={id:'tech',username:'synthetic-tech',roles:['operator','technician','viewer','custom-device'],status:'Active'};
 const writes=[];
 await page.route(/\/(?:auth|api)\//,route=>{
  const q=route.request(),path=new URL(q.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(path==='/api/system/accounts')return route.fulfill({json:{items:[account],has_more:false}});
  if(path==='/api/system/roles')return route.fulfill({json:{items:[{id:'custom-device',name:'Custom device role',permissions:['edit_devices']}]}});
  if(path==='/api/system/accounts/tech/roles'&&q.method()==='PUT'){
   writes.push(q.postDataJSON());account.roles=q.postDataJSON().roles;return route.fulfill({status:204});
  }
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 await expect(page.getByRole('row').filter({hasText:account.username})).toContainText('Operator, Custom device role');
 await page.getByRole('button',{name:'Actions for '+account.username}).click();
 await page.getByRole('menuitem',{name:'Assign roles',exact:true}).click();
 const dialog=page.getByRole('dialog',{name:'Assign roles'});
 const operator=dialog.getByRole('checkbox',{name:'Operator',exact:true});
 const technician=dialog.getByRole('checkbox',{name:'Technician',exact:true});
 const viewer=dialog.getByRole('checkbox',{name:'Viewer',exact:true});
 const custom=dialog.getByRole('checkbox',{name:'Custom device role',exact:true});
 await expect(operator).toBeChecked();
 for(const checkbox of [technician,viewer]){await expect(checkbox).toBeChecked();await expect(checkbox).toBeDisabled();}
 await expect(custom).toBeChecked();await expect(custom).toBeEnabled();
 await page.screenshot({path:info.outputPath('operator-inheritance.png'),animations:'disabled'});
 await operator.press('Space');
 await expect(technician).toBeEnabled();await expect(viewer).toBeEnabled();
 await expect(technician).not.toBeChecked();await expect(viewer).not.toBeChecked();
 await technician.press('Space');
 await expect(viewer).toBeChecked();await expect(viewer).toBeDisabled();
 await expect(operator).not.toBeChecked();
 await page.screenshot({path:info.outputPath('technician-inheritance.png'),animations:'disabled'});
 await technician.press('Space');
 await viewer.press('Space');
 await expect(viewer).toBeChecked();await expect(viewer).toBeEnabled();
 await expect(technician).not.toBeChecked();await expect(operator).not.toBeChecked();
 await page.screenshot({path:info.outputPath('viewer-only.png'),animations:'disabled'});
 await operator.press('Space');
 await expect(viewer).toBeDisabled();await expect(technician).toBeDisabled();
 await dialog.getByRole('button',{name:'Assign roles',exact:true}).click();
 await expect(dialog).toHaveCount(0);
 expect(writes).toEqual([{roles:['operator','custom-device']}]);
 await expect(page.getByRole('row').filter({hasText:account.username})).toContainText('Operator, Custom device role');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
