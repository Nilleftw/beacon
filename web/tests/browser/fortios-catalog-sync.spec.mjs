import {expect,test} from '@playwright/test';
import {notes} from './fortios-fixture.mjs';

test.use({locale:'en-US',timezoneId:'America/New_York'});

for(const width of [1512,390,320])test('FortiOS sync settings and queue at '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:982});
 await page.clock.install();
 let state={phase:'ready',enabled:true,can_manage:true};
 let items=[];
 const mutations=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  const method=request.method();
  const ok=json=>route.fulfill({json});
  switch(pathname){
   case '/auth/session':return ok({authenticated:true,can_manage_accounts:true});
   case '/api/fortios-releases':return ok({items});
   case '/api/fortios-releases/sync':
    if(method==='POST'){
     mutations.push('queue');
     state={...state,phase:'queued'};
    }
    return ok(state);
   case '/api/fortios-releases/sync/enabled':
   case '/api/fortios-releases/sync/disabled':
    if(method!=='PUT')return route.abort();
    mutations.push(pathname.split('/').pop());
    state={...state,enabled:pathname.endsWith('/enabled')};
    state.phase=state.enabled?'ready':'disabled';
    return ok(state);
   default:return ok({items:[],total:0,has_more:false});
  }
 });
 await page.goto('/#/assets/firmware');
 const toggle=page.getByRole('switch',{name:'Automatic FortiOS sync'});
 const sync=page.getByRole('button',{name:'Sync now'});
 const catalog=page.locator('[aria-label="FortiOS catalog sync"]');
 await expect(page.getByText('No releases yet')).toBeVisible();
 await page.getByRole('link',{name:/^manage firmware sources$/i}).first().press('Enter');
 await page.getByRole('button',{name:'Details for FortiOS catalog sync',exact:true}).press('Enter');
 await expect(sync).toBeEnabled();
 await expect(page.locator('html')).toHaveClass('cds--g100');
 if(width===1512)await toggle.press('Space');else await catalog.getByText('On',{exact:true}).click();
 await expect(page.getByText('Automatic sync is off.')).toBeVisible();
 await expect(sync).toBeDisabled();
 await catalog.getByText('Off',{exact:true}).click();
 await expect(sync).toBeEnabled();
 if(width===1512)await sync.press('Enter');else await sync.click();
 await expect(page.getByText('A FortiOS sync is queued.')).toBeVisible();
 await expect(sync).toBeDisabled();
 expect(mutations).toEqual(['disabled','enabled','queue']);
 state={...state,phase:'running'};
 await page.clock.fastForward(11000);
 await expect(page.getByText('FortiOS sync is running.')).toBeVisible();
 state={...state,phase:'cooldown',last_result:'success',last_finished_at:'2026-12-21T05:08:08Z',last_success_at:'2026-12-21T05:08:08Z'};
 items=notes;
 await page.clock.fastForward(11000);
 await expect(page.getByText('Last successful sync: 2026-12-21 00:08:08.',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath('fortios-sync.png'),fullPage:true,animations:'disabled'});
 state={...state,last_finished_at:'2026-12-22T01:02:03Z',last_result:'failed'};
 await page.clock.fastForward(11000);
 await expect(page.getByText('Last run: 2026-12-21 20:02:03 (failed).',{exact:true})).toBeVisible();
 state={phase:'unavailable'};
 await page.clock.fastForward(11000);
 await expect(page.getByText('The FortiOS sync worker is unavailable.')).toBeVisible();
 await expect(sync).toHaveCount(0);
 state={phase:'ready',enabled:true,can_manage:false};
 await page.clock.fastForward(11000);
 await expect(page.getByText('FortiOS sync is ready.')).toBeVisible();
 await expect(toggle).toHaveCount(0);
 await page.goBack();
 await expect(page.getByRole('table',{name:'Firmware releases'})).toBeVisible();
});
