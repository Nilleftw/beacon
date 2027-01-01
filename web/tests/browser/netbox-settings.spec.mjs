import {expect,test} from '@playwright/test';

// The reviewed import/writeback frontend is intentionally not exposed in
// v0.1.6. Backend protocol, permissions and conflict tests continue to run.
for(const [width,operator] of [[1440,true],[390,true],[320,true],[1440,false],[320,false]])test('deferred NetBox has no UI entry points at '+width+' '+(operator?'operator':'viewer'),async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const calls=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const {pathname}=new URL(route.request().url());
  if(pathname.startsWith('/api/settings/netbox')){
   calls.push(pathname);
   return route.fulfill({json:{available:true,configured:true,tested:true,enabled:true,writeback_enabled:true}});
  }
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',role:operator?'operator':'viewer',can_manage_accounts:operator,can_manage_sso:operator}});
  if(pathname==='/api/msp/workspaces')return route.fulfill({json:{items:[{id:'a',name:'Synthetic customer',can_manage:operator,can_write_devices:operator}],has_more:false,total:1}});
  return route.fulfill({json:{items:[],has_more:false,total:0}});
 });
 const main=page.getByRole('main');
 const absent=async()=>{
  await expect(main).not.toContainText(/NetBox/i);
  await expect(page.locator('a[href*="netbox" i]')).toHaveCount(0);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 };
 await page.goto('/#/settings');
 await expect(main.getByRole('heading',{name:'Settings',exact:true,level:1})).toBeVisible();
 await expect(page.locator('html')).toHaveClass('cds--g100');
 await absent();
 await main.screenshot({path:info.outputPath('settings.png'),animations:'disabled'});
 const smtp=main.getByRole('link',{name:'SMTP',exact:true});
 if(width>=1440)await smtp.press('Enter');else await smtp.click();
 await expect(main.getByRole('heading',{name:'SMTP',exact:true,level:1})).toBeVisible();
 await absent();
 await main.screenshot({path:info.outputPath('integrations.png'),animations:'disabled'});
 await page.evaluate(()=>location.hash='#/settings/netbox');
 await expect(page).toHaveURL(/#\/settings$/);
 await expect(main.getByRole('heading',{name:'Settings',exact:true,level:1})).toBeVisible();
 await absent();
 await page.goto('/#/settings/netbox/import');
 await expect(page).toHaveURL(/#\/settings$/);
 await expect(main.getByRole('heading',{name:'Settings',exact:true,level:1})).toBeVisible();
 await absent();
 for(const path of ['#/assets','#/customers','#/help/network']){
  await page.goto('/'+path);
  await expect(main.getByRole('heading',{level:1})).toBeVisible();
  await absent();
 }
 const language=main.locator('#help-language');
 await language.selectOption('sv');
 await expect(main).toContainText('Snabbguide för nätverk och säkerhet');
 await absent();
 await language.selectOption('en');
 if(operator){
  await page.goto('/#/settings/maintenance');
  await expect(main.getByRole('heading',{name:'Maintenance',exact:true,level:1})).toBeVisible();
  await absent();
 }
 expect(calls).toEqual([]);
});
