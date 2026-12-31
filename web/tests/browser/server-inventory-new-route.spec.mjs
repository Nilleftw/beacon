import {expect,test} from '@playwright/test';

const workspace='synthetic-inventory-customer',site='synthetic-inventory-site';
for(const nested of [false,true])for(const [width,role,light] of [[1512,'operator',false],[390,'operator',true],[320,'viewer',false]])test(`Server ${nested?'nested':'direct'} new-device route stays in the Server workspace at ${width} ${role}`,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 let writes=0;const canWrite=role==='operator';
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  if(request.method()!=='GET'){writes++;return route.abort();}
  const send=json=>route.fulfill({json}),items=rows=>send({items:rows,has_more:false,total:rows.length});
  switch(u.pathname){
   case '/auth/session':return send({authenticated:true,role,auth_mode:'local',username:role+'.fixture',can_manage_accounts:canWrite});
   case '/api/context':return send({tenant_id:workspace,name:'Synthetic customer',can_assign_team:canWrite});
   case '/api/msp/workspaces':return items([{id:workspace,name:'Synthetic customer',can_manage:canWrite,can_record:canWrite,can_batch_devices:canWrite}]);
   case '/api/sites':return items([{id:site,name:'Synthetic site',site_code:'LAB001'}]);
   case '/api/msp/overview':return items([{workspace_id:workspace,workspace:'Synthetic customer',site_id:site,site:'Synthetic site',can_manage:canWrite}]);
   case '/api/assets/import/capabilities':return send({single_customer:canWrite,directory:canWrite});
   default:return items([]);
  }
 });
 await page.goto(nested?'/?area=servers#/customers/'+workspace+'/'+site+'/new-device':'/?area=servers#/assets/new');
 await expect(page.getByRole('heading',{name:'New device',exact:true})).toBeVisible();
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.getByRole('button',{name:'Workspace: Servers'})).toBeVisible();
 await expect(page.getByLabel('Software family',{exact:true})).toHaveCount(0);
 await expect(page.getByLabel('Hostname',{exact:true})).toHaveCount(0);
 const importLink=page.getByRole('link',{name:'Import CSV',exact:true});
 if(canWrite){
  await expect(page.getByText('Use Import CSV to add Windows Server devices.',{exact:true})).toBeVisible();
  await expect(importLink).toBeVisible();
  await page.screenshot({path:info.outputPath('server-new-route.png'),animations:'disabled'});
  if(width===1512)await importLink.press('Enter');else await importLink.click();
  await expect(page.getByRole('heading',{name:'Import devices',exact:true})).toBeVisible();
  await expect(page.getByRole('link',{name:'Download Windows Server CSV example',exact:true})).toBeVisible();
  await page.screenshot({path:info.outputPath('server-import.png'),animations:'disabled'});
 }else{
  await expect(importLink).toHaveCount(0);
  await expect(page.getByText(nested?'You cannot add devices to this site.':'You cannot add devices to these customers.',{exact:true})).toBeVisible();
  await page.screenshot({path:info.outputPath('server-new-denied.png'),animations:'disabled'});
 }
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(writes).toBe(0);
});
