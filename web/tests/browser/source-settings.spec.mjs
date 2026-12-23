import {expect,test} from '@playwright/test';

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
 await expect(page.getByText('FortiOS catalog sync',{exact:true})).toBeVisible();
 await expect(page.getByText('Cisco Software Checker',{exact:true})).toBeVisible();
 if(width===1512)await toggle.press('Space');else await kev.getByText('Off',{exact:true}).click();
 await expect(toggle).toBeChecked();
 await expect(kev).toContainText('Automatic sync is on.');
 state={...state,phase:'cooldown',catalog_released_at:'2026-12-20T08:00:00Z',last_result:'failed',last_finished_at:'2026-12-20T12:00:00Z',last_success_at:'2026-12-20T10:00:00Z'};
 await page.clock.fastForward(11000);
 await expect(kev).toContainText('Last sync failed.');
 await expect(kev.getByText('Last run: 2026-12-20 13:00:00 (failed).',{exact:true})).toBeVisible();
 await expect(kev.getByText('Last successful sync: 2026-12-20 11:00:00.',{exact:true})).toBeVisible();
 await expect(kev).toContainText('Verified catalog: 2026-12-20 09:00:00.');
 await kev.getByText('On',{exact:true}).click();
 await expect(toggle).not.toBeChecked();
 await expect(kev).toContainText('Automatic sync is off.');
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

test('Fortinet product toggles have independent state and explicit permission',async({page},testInfo)=>{
 await page.setViewportSize({width:1512,height:982});
 const writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  const product=/^\/api\/product-releases\/([^/]+)\/sync(?:\/(enabled|disabled))?$/.exec(pathname);
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(product){
   const [,key,setting]=product;
   if(setting){
    expect(request.method()).toBe('PUT');
    writes.push([key,setting]);
   }
   const enabled=setting==='enabled';
   return route.fulfill({json:{can_manage:key!=='fortiauthenticator',phase:enabled?'ready':'disabled',enabled}});
  }
  if(pathname.endsWith('/sync'))return route.fulfill({json:{phase:'not_configured'}});
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/sources');
 const fmg=page.getByRole('switch',{name:'Automatic FortiManager sync'});
 const faz=page.getByRole('switch',{name:'Automatic FortiAnalyzer sync'});
 const ems=page.getByRole('switch',{name:'Automatic FortiClient EMS sync'});
 await expect(ems).not.toBeChecked();
 await expect(page.getByRole('switch',{name:'Automatic FortiAuthenticator sync'})).toHaveCount(0);
 await fmg.press('Space');
 await expect(fmg).toBeChecked();
 await expect(faz).not.toBeChecked();
 await page.locator('[aria-label="FortiAnalyzer catalog sync"]').getByText('Off',{exact:true}).click();
 await expect(faz).toBeChecked();
 expect(writes).toEqual([['fortimanager','enabled'],['fortianalyzer','enabled']]);
 await expect(page.locator('html')).toHaveClass('cds--g100');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(1512);
 await page.screenshot({path:testInfo.outputPath('product-settings.png'),fullPage:true,animations:'disabled'});
});
