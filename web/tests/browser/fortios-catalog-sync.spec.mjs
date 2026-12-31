import {expect,test} from '@playwright/test';
import {notes} from './fortios-fixture.mjs';

test.use({locale:'en-US',timezoneId:'America/New_York'});

for(const width of [1512,390,320])test('FortiOS catalog follows product selection and refreshes Inventory at '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:982});
 await page.clock.install();
 let items=[];
 const row={vendor:'fortinet',source_kind:'native',enabled:true,ready:true,retained:42,deployment_available:true,
  selected_products:null,product_generation:0,products:[{id:'fortios',name:'FortiOS',catalog:true,catalog_kind:'firmware'}],
  catalogs:[{id:'fortios',name:'FortiOS',selected:true,phase:'queued',release_count:0,model_count:0}]};
 const mutations=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  if(['POST','PUT','PATCH','DELETE'].includes(request.method()))mutations.push(pathname);
  const ok=json=>route.fulfill({json});
  switch(pathname){
   case '/auth/session':return ok({authenticated:true,can_manage_accounts:true});
   case '/api/context':return ok({vendor_modules:true});
   case '/api/sources/history':return ok({years:3,cutoff_year:2024,can_manage:true});
   case '/api/vendor-modules':return ok({items:[row],can_manage:true});
   case '/api/fortios-releases':return ok({items});
   default:return ok({items:[],total:0,has_more:false});
  }
 });
 await page.goto('/#/assets/firmware');
 await expect(page.getByText('No releases yet')).toBeVisible();
 await page.getByRole('link',{name:'Settings → Sources',exact:true}).press('Enter');
 const table=page.getByRole('table',{name:'Vendors'});
 await expect(table).toContainText('Pending');
 await table.getByRole('button',{name:'Coverage for Fortinet'}).press('Enter');
 await expect(table.getByRole('checkbox',{name:'FortiOS, Catalog supported',exact:true})).toBeChecked();
 await expect(page.getByRole('button',{name:'Save products'})).toBeDisabled();
 await expect(page.getByRole('switch',{name:'Automatic FortiOS sync'})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Sync now'})).toHaveCount(0);
 row.catalogs[0].phase='running';
 await page.clock.fastForward(11000);
 await expect(table).toContainText('Syncing');
 row.catalogs[0]={...row.catalogs[0],phase:'cooldown',last_result:'success',last_success_at:'2026-12-21T05:08:08Z',release_count:notes.length,model_count:4};
 items=notes;
 await page.clock.fastForward(11000);
 await expect(table.locator('tr[data-parent-row=true]')).toContainText('1 product');
 await table.getByRole('button',{name:'Coverage details',exact:true}).press('Enter');
 await expect(table.getByText('Synced',{exact:true})).toBeVisible();
 await expect(table.getByText('1 of 1 selected catalogs synced',{exact:true})).toBeVisible();
 await table.getByRole('button',{name:'Coverage for Fortinet'}).press('Enter');
 await expect(table).not.toContainText('1 of 1 selected catalogs synced');
 expect(mutations).toEqual([]);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath('fortios-sync.png'),fullPage:true,animations:'disabled'});
 await page.goBack();
 await expect(page.getByRole('table',{name:'Firmware releases'})).toBeVisible();
});
