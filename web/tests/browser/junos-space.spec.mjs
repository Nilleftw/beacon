import {chooseDeviceProduct,chooseDeviceSite} from './device-form-helpers.mjs';
import {expect,test} from '@playwright/test';

const response=items=>({items,has_more:false,total:items.length});

for(const [width,light] of [[1512,false],[1065,false],[390,false],[320,true]])test('Junos Space advisory-only inventory '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const writes=[],models=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  const json=value=>route.fulfill({json:value});
  if(path==='/auth/session')return json({authenticated:true,auth_mode:'local',can_manage_accounts:true});
  if(path==='/api/msp/workspaces')return json(response([{id:'lab',name:'Synthetic customer',can_manage:true,can_record:true}]));
  if(path==='/api/sites')return json(response([{id:'site',name:'Synthetic site'}]));
  if(path==='/api/device-models')models.push(path);
  if(path==='/api/assets'&&request.method()==='POST'){writes.push(request.postDataJSON());return json({id:'synthetic-space'});}
  return json(response([]));
 });
 await page.goto('/#/assets/new');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await chooseDeviceSite(page);
 await page.getByLabel('Hostname',{exact:true}).fill('synthetic-space');
 await chooseDeviceProduct(page,'Juniper','Junos Space');
 await expect(page.getByLabel('Model (optional)',{exact:true})).toHaveCount(0);
 await expect(page.getByText('No documented releases for this selection.')).toBeVisible();
 const version=page.getByRole('combobox',{name:'Installed firmware version'});
 await version.fill('24.1R3');await version.press('Enter');
 await expect(page.getByRole('button',{name:'Add device',exact:true})).toBeEnabled();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('space-'+width+'.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Add device',exact:true}).click();
 await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0]).toMatchObject({vendor:'juniper',product:'junos space',version:'24.1R3',site_id:'site',model:null});
 await expect(page).toHaveURL(/\/device\/synthetic-space$/);
 expect(models).toHaveLength(0);
});
