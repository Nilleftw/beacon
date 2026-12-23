import {expect,test} from '@playwright/test';

const customer={id:'synthetic',name:'Synthetic Nordic Cold Chain and Logistics Operations',can_manage:true,can_record:true};
const site={id:'hq',name:'Synthetic headquarters',site_code:'SYN-HQ'};
const nestedDevice='#/customers/synthetic/hq/device/secondary';
const devices=[
 {id:'primary',tenant_id:'default',site_id:'default-site',hostname:'synthetic-primary',vendor:'fortinet',product:'fortios',version:'7.4.13',model:'FortiGate 200F'},
 {id:'secondary',tenant_id:'synthetic',site_id:site.id,hostname:'synthetic-secondary',vendor:'fortinet',product:'fortios',version:'7.4.13',model:'FortiGate 200F'},
];
const defaultCustomer={...customer,id:'default',name:'Synthetic default'};
const pages=['Teams','Users & roles','Sources','SMTP','System status','Audit log'];

async function fixture(page){
 await page.route(/\/(?:api|auth)\//,route=>{
  const url=new URL(route.request().url());
  if(route.request().method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'default',name:defaultCustomer.name}});
   case '/api/msp/workspaces':return items([defaultCustomer,customer]);
   case '/api/sites':return items([site,{id:'default-site',name:'Synthetic default site'}]);
   case '/api/assets':return items(devices.filter(d=>d.tenant_id===(url.searchParams.get('workspace_id')??'default')));
   case '/api/msp/overview':return items([{workspace_id:customer.id,workspace:customer.name,site_id:site.id,site:site.name,site_code:site.site_code,assets:1}]);
   default:return items([]);
  }
 });
}
async function backLink(page,label,href){
 const back=page.getByRole('main').getByRole('link',{name:label,exact:true});
 await expect(back).toBeVisible();
 await expect(back).toHaveAttribute('href',href);
 const icon=back.locator('svg');
 await expect(icon).toHaveAttribute('aria-hidden','true');
 expect(await icon.boundingBox()).toMatchObject({width:16,height:16});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(await page.evaluate(()=>innerWidth));
 return back;
}

for(const width of [1440,390]){
 test('Customer, site and Settings pages share the Back chevron at '+width+'px',async({page},testInfo)=>{
  await fixture(page);
  await page.setViewportSize({width,height:900});
  await page.goto('/#/customers');
  await page.getByRole('link',{name:'Open '+customer.name,exact:true}).click();
  await backLink(page,'Back to Customers','#/customers');
  const openSite=page.getByRole('table',{name:'Sites',exact:true}).locator('a[href$="/details"]');
  await openSite.press('Enter');
  const siteBack=await backLink(page,'Back to '+customer.name,'#/customers/synthetic');
  await page.screenshot({path:testInfo.outputPath('site-back.png')});
  await page.getByRole('table',{name:'Devices',exact:true}).getByRole('link',{name:devices[1].hostname,exact:true}).click();
  await expect(page.getByRole('heading',{name:devices[1].hostname,exact:true})).toBeVisible();
  await (await backLink(page,'Back','#/customers/synthetic/hq/details')).click();
  await siteBack.press('Enter');
  await expect(page.getByRole('heading',{name:customer.name,exact:true})).toBeVisible();
  await (await backLink(page,'Back to Customers','#/customers')).click();
  await expect(page.getByRole('heading',{name:'Customers',exact:true})).toBeVisible();
  await page.goto('/#/settings');
  for(const name of pages){
   await page.getByRole('main').getByRole('link',{name,exact:true}).click();
   const back=await backLink(page,'Back to Settings','#/settings');
   if(name==='SMTP')await page.screenshot({path:testInfo.outputPath('settings-back.png')});
   await back.press('Enter');
   await expect(page.getByRole('heading',{name:'Settings',exact:true})).toBeVisible();
  }
 });

 test('Device Back follows the actual origin rather than its site at '+width+'px',async({page},testInfo)=>{
  await fixture(page);
  await page.setViewportSize({width,height:900});
  await page.goto('/#/assets');
  const open=name=>page.getByRole('link',{name:'Open '+name,exact:true});
  for(const device of devices){
   await open(device.hostname).click();
   await expect(page.getByRole('heading',{name:device.hostname,exact:true})).toBeVisible();
   const back=await backLink(page,'Back','#/assets');
   if(device.id==='secondary')await page.screenshot({path:testInfo.outputPath('device-back.png')});
   await back.press('Enter');
   await expect(page).toHaveURL(/#\/assets$/);
   await expect(open(device.hostname)).toBeVisible();
   await page.goForward();
   await expect(page.getByRole('heading',{name:device.hostname,exact:true})).toBeVisible();
   await (await backLink(page,'Back','#/assets')).click();
   await expect(page).toHaveURL(/#\/assets$/);
  }
  await page.goto('/#/assets/by-customer/synthetic');
  await open(devices[1].hostname).press('Enter');
  await backLink(page,'Back','#/assets/by-customer/synthetic');
  await page.reload();
  await (await backLink(page,'Back','#/assets/by-customer/synthetic')).click();
  await expect(open(devices[1].hostname)).toBeVisible();
 });

 test('Direct device link has an Inventory fallback at '+width+'px',async({page})=>{
  await fixture(page);
  await page.setViewportSize({width,height:900});
  await page.goto('/'+nestedDevice);
  await (await backLink(page,'Back to Inventory','#/assets')).click();
  await expect(page.getByRole('heading',{name:'Inventory',exact:true})).toBeVisible();
 });
}
