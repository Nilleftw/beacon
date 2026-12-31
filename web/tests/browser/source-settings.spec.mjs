import {expect,test} from '@playwright/test';
import {assertBlankToggleArea} from './toggle-hitarea.mjs';

test.use({timezoneId:'Europe/Stockholm'});

for(const width of [1512,390,320])test('Settings exposes optional sources and KEV state at '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:982});
 await page.clock.install();
 let state={phase:'disabled',enabled:false,can_manage:true};
 let writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  switch(pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/kev/sync':return route.fulfill({json:state});
   case '/api/kev/sync/enabled':
   case '/api/kev/sync/disabled':
    if(request.method()!=='PUT')return route.abort();
    writes.push(pathname.split('/').pop());
    state={...state,enabled:pathname.endsWith('/enabled')};
    state.phase=state.enabled?'ready':'disabled';
    return route.fulfill({json:state});
   case '/api/cisco-checker':
   case '/api/fortios-releases/sync':return route.fulfill({json:{phase:'not_configured'}});
   default:return route.fulfill({json:{items:[],total:0,has_more:false}});
  }
 });
 await page.goto('/#/settings');
 const main=page.getByRole('main');
 const link=main.getByRole('link',{name:'Sources',exact:true});
 if(width===1512)await link.press('Enter');else await link.click();
 await expect(main.getByRole('heading',{name:'Sources',exact:true})).toBeVisible();
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const kev=page.locator('[aria-label="CISA KEV"]');
 const toggle=kev.getByRole('switch',{name:'Automatic CISA KEV sync'});
 await expect(kev).toContainText('No verified CISA KEV catalog is available.');
 await expect(page.getByText('FortiOS catalog sync',{exact:true})).toHaveCount(0);
 await expect(page.getByText('Cisco Software Checker',{exact:true})).toBeVisible();
 await assertBlankToggleArea(page,toggle,{lightReviewPath:width===1512?testInfo.outputPath('kev-switch-light.png'):undefined});
 if(width===1512)await toggle.press('Space');else await kev.getByText('Off',{exact:true}).click();
 await expect(toggle).toBeChecked();
 await expect(kev.getByRole('status')).toContainText('Ready');
 state={...state,phase:'cooldown',catalog_released_at:'2026-12-20T08:00:00Z',last_result:'failed',last_finished_at:'2026-12-20T12:00:00Z',last_success_at:'2026-12-20T10:00:00Z'};
 await page.clock.fastForward(11000);
 await expect(kev).toContainText('Last sync failed.');
 await expect(kev.getByText('Last run: 2026-12-20 13:00:00 (failed).',{exact:true})).toBeVisible();
 await expect(kev.getByText('Last successful sync: 2026-12-20 11:00:00.',{exact:true})).toBeVisible();
 await expect(kev).toContainText('Verified catalog: 2026-12-20 09:00:00.');
 await kev.getByText('On',{exact:true}).click();
 await expect(toggle).not.toBeChecked();
 await expect(kev.getByRole('status')).toContainText('Paused');
 await expect(kev).toContainText('Verified catalog: 2026-12-20 09:00:00.');
 expect(writes).toEqual(['enabled','disabled']);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath('source-settings.png'),fullPage:true,animations:'disabled'});
 state={phase:'not_configured',can_manage:false};
 await page.clock.fastForward(11000);
 await expect(kev).toContainText('CISA KEV sync is not configured for this installation.');
 await expect(toggle).toHaveCount(0);
 await expect(kev).toContainText('No verified CISA KEV catalog is available.');
 await main.getByRole('link',{name:'Back to Settings',exact:true}).press('Enter');
 await expect(main.getByRole('heading',{name:'Settings',exact:true})).toBeVisible();
});

test('Fortinet has one product selection and no native catalog switches',async({page},testInfo)=>{
 await page.setViewportSize({width:1512,height:982});
 const writes=[];
 const row={vendor:'fortinet',source_kind:'native',enabled:true,ready:true,retained:100,deployment_available:true,
  selected_products:null,product_generation:0,products:[
   {id:'fortimanager',name:'FortiManager',catalog:true,catalog_kind:'firmware'},
   {id:'fortianalyzer',name:'FortiAnalyzer',catalog:true,catalog_kind:'firmware'},
   {id:'forticlient_ems',name:'FortiClient EMS',catalog:true,catalog_kind:'software'},
   {id:'forticlient',name:'FortiClient',catalog:false,catalog_kind:'none'}]};
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(pathname==='/api/context')return route.fulfill({json:{vendor_modules:true}});
  if(pathname==='/api/vendor-modules')return route.fulfill({json:{items:[row],can_manage:true}});
  if(pathname==='/api/vendor-modules/fortinet/products'&&request.method()==='PUT'){
   row.selected_products=request.postDataJSON().products;row.product_generation++;writes.push(row.selected_products);
   return route.fulfill({json:{selected_products:row.selected_products}});
  }
  if(request.method()==='PUT')throw Error('Unexpected legacy mutation '+pathname);
  if(pathname.endsWith('/sync'))return route.fulfill({json:{phase:'not_configured'}});
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/sources');
 await page.getByRole('button',{name:'Coverage for Fortinet'}).click();
 const selection=page.getByRole('group',{name:'Product selection'});
 await expect(selection.getByRole('checkbox',{name:'FortiManager, Catalog supported',exact:true})).toBeChecked();
 await expect(selection.getByRole('checkbox',{name:'FortiClient EMS, Catalog supported',exact:true})).toBeChecked();
 await expect(page.getByRole('form',{name:'Product selection for Fortinet'}).getByText('* Advisories only',{exact:true})).toHaveCount(1);
 await expect(page.getByRole('form',{name:'Product selection for Fortinet'})).not.toContainText('²');
 await expect(selection.getByRole('checkbox',{name:'FortiClient, Advisories only',exact:true})).toBeChecked();
 await expect(page.getByRole('button',{name:'Save products'})).toBeDisabled();
 await expect(page.getByRole('switch',{name:/Automatic Forti/})).toHaveCount(0);
 await expect(page.getByRole('heading',{name:'Firmware catalogs'})).toHaveCount(0);
 await page.getByText('Include future products',{exact:true}).click();
   await page.getByText('Select all products',{exact:true}).click();
 await selection.getByRole('checkbox',{name:'FortiManager'}).press('Space');
 await page.getByRole('button',{name:'Save products'}).press('Enter');
 await expect(page.getByText('Product selection saved.')).toBeVisible();
 expect(writes).toEqual([['fortimanager']]);
 await expect(page.locator('html')).toHaveClass('cds--g100');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(1512);
 await page.screenshot({path:testInfo.outputPath('product-settings.png'),fullPage:true,animations:'disabled'});
});
