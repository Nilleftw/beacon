import {test,expect} from '@playwright/test';
const customer='Synthetic customer', site='Synthetic site', host='lab-gateway', advisory='Synthetic advisory';
const cid='a',sid='site-a',aid='asset-a',key='FG-IR-29-111';
const directory={workspace_id:cid,workspace:customer,site_id:sid,site,site_code:'LAB',assets:1,can_manage:true,can_create:true,can_assign_customer_team:true,responsible_team:'East'};
const asset={id:aid,hostname:host,tenant_id:cid,site_id:sid,vendor:'fortinet',product:'fortios',model:'FortiGate 90G',version:'7.4.13',responsible_team:'East'};
const release={vendor:'Fortinet',product:'FortiOS',version:'7.4.13',build:'1234',models:['FortiGate 90G'],kind:'standard',source:'https://docs.fortinet.com/'};
async function fixture(page){
 await page.route(/\/(?:api|auth)\//,route=>{
  const u=new URL(route.request().url()),items=items=>route.fulfill({json:{items,has_more:false,total:items.length}});
  if(route.request().method()!=='GET')return route.abort();
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true,can_manage_sso:true}});
   case '/api/msp/workspaces':return items([{id:cid,name:customer,can_manage:true,can_record:true}]);
   case '/api/msp/overview':return items([directory]);
   case '/api/customers/capabilities':return route.fulfill({json:{can_create:true}});
   case '/api/settings/teams':return items(['East']);
   case '/api/teams':return items(['East']);
   case '/api/sites':return items([{id:sid,name:site,site_code:'LAB'}]);
   case '/api/assets':return items([asset]);
   case '/api/product-releases':return items([release]);
   case '/api/advisories':return items([{vendor:'fortinet',advisory_id:key,title:advisory,advisory_severity:'HIGH'}]);
   case '/api/msp/advisory-status':return items([{vendor:'fortinet',advisory_id:key,open_decisions:1,completed_assets:0}]);
   case '/api/my-work':return route.fulfill({json:{total:1,needs_review:1,items:[{vendor:'fortinet',vendor_advisory_id:key,advisory_title:advisory,tenant_id:cid,asset_id:aid,hostname:host,workflow_state:'INVESTIGATING'}]}});
   default:return items([]);
  }
 });
}
const table=(page,name)=>page.getByRole('table',{name,exact:true});
const row=(page,name)=>table(page,name).locator('tbody>tr').first();
async function clickSurface(page,locator){
 await locator.scrollIntoViewIfNeeded();
 const b=await locator.boundingBox();await page.mouse.click(b.x+b.width/2,b.y+b.height/2);
}
for(const width of [1512,390,320])test('navigation cards use their full hit area at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 await fixture(page);
 await page.goto('/#/settings');
 const settings=page.locator('.settings-directory li');
 await expect(settings).toHaveCount(13);
 await expect(settings.getByRole('link',{name:/NetBox/})).toHaveAttribute('href','#/settings/netbox');
 await expect(settings.getByRole('link',{name:/HTTPS certificate/})).toHaveAttribute('href','#/settings/tls');
 await expect(settings.getByRole('link',{name:/Notifications/})).toHaveAttribute('href','#/settings/notifications');
 await expect(settings.getByRole('link',{name:/Maintenance/})).toHaveAttribute('href','#/settings/maintenance');
 await expect(settings.getByRole('link',{name:/Region settings/})).toHaveAttribute('href','#/settings/region');
 for(const tile of await settings.all()){
  const link=tile.getByRole('link');
  const href=await link.getAttribute('href');
  await clickSurface(page,tile.locator('p'));
  await expect(page).toHaveURL(new RegExp(href.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'$'));
  await page.goto('/#/settings');
 }
 await settings.first().getByRole('link').focus();
 await page.screenshot({path:info.outputPath('settings-focus.png'),animations:'disabled'});
 await settings.first().getByRole('link').press('Enter');
 await expect(page).toHaveURL(/#\/settings\/teams$/);
 await page.goto('/#/customers');
 await expect(row(page,'Customers').getByText('East',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('customers.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Select customers',exact:true}).click();
 const checkbox=row(page,'Customers').getByRole('checkbox');
 await checkbox.press('Space');
 await expect(checkbox).toBeChecked();
 await expect(page).toHaveURL(/#\/customers$/);
 await checkbox.press('Space');
 await expect(checkbox).not.toBeChecked();
 await row(page,'Customers').getByText('East',{exact:true}).click();
 await expect(page).toHaveURL(/#\/customers\/a$/);
 const sites=table(page,'Sites');
 await expect(sites.getByText('LAB',{exact:true})).toBeVisible();
 await sites.getByText('LAB',{exact:true}).click();
 await expect(page).toHaveURL(/#\/customers\/a\/site-a\/details$/);
 await page.goto('/#/customers');
 await row(page,'Customers').getByRole('link',{name:'Open '+customer}).press('Enter');
 await expect(page).toHaveURL(/#\/customers\/a$/);
 await page.goto('/#/assets');
 await expect(row(page,'Devices').getByText('FortiGate 90G',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('devices.png'),animations:'disabled'});
 await row(page,'Devices').getByText('FortiGate 90G',{exact:true}).click();
 await expect(page).toHaveURL(/\/device\/asset-a$/);
 await page.goto('/#/assets/firmware');
 await row(page,'Firmware releases').getByText('Fortinet',{exact:true}).click();
 await expect(page).toHaveURL(/\/firmware\/Fortinet$/);
 await row(page,'Firmware releases').getByText('FortiOS',{exact:true}).click();
 await expect(page).toHaveURL(/\/firmware\/Fortinet\/FortiOS$/);
 await page.screenshot({path:info.outputPath('branches.png'),animations:'disabled'});
 await row(page,'Firmware releases').getByText('7.4',{exact:true}).click();
 await expect(page).toHaveURL(/\/firmware\/Fortinet\/FortiOS\/7.4$/);
 // Leaf releases have distinct actions, not a single navigation destination.
 await expect(row(page,'Firmware releases')).not.toHaveClass(/navigable-row/);
 await page.goto('/#/advisories');
 const adv=row(page,'Advisories');
 await expect(adv.getByText(advisory,{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('advisories.png'),animations:'disabled'});
 if(width<1056){
  await adv.getByRole('button',{name:/Summary for|Details for/}).click();
  await expect(adv.getByRole('button',{name:/Summary for|Details for/})).toHaveAttribute('aria-expanded','true');
  await adv.getByText(advisory,{exact:true}).click();
  await expect(page).toHaveURL(/fortinet%3AFG-IR-29-111/i);
 }
 await page.goto('/#/my-work');
 await expect(row(page,'My work findings').getByText(host,{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('my-work.png'),animations:'disabled'});
 await row(page,'My work findings').getByText(host,{exact:true}).click();
 await expect(page).toHaveURL(/\/my-work\/asset-a$/);
});
