
import {expect,test} from '@playwright/test';

for(const width of [1512,390,320]){
 test('assessment jobs at '+width+'px',async({page},testInfo)=>{
  await page.setViewportSize({width,height:900});
  const requests=[];
  let mode='full';
  await page.route(/\/(?:api|auth)\//,route=>{
   const url=new URL(route.request().url());
   if(route.request().method()!=='GET')return route.abort();
   if(url.pathname==='/auth/session')return route.fulfill({json:{auth_mode:'local',authenticated:true,username:'synthetic.operator'}});
   if(url.pathname==='/api/msp/workspaces'){
    const offset=Number(url.searchParams.get('offset'));
    return route.fulfill({json:{items:Array.from({length:offset?20:100},(_,i)=>({id:'workspace-'+(offset+i),name:'Synthetic customer '+(offset+i)})),has_more:!offset}});
   }
   if(url.pathname==='/api/context')return route.fulfill({json:{source_health_by_vendor:{}}});
   if(url.pathname!=='/api/evaluation-jobs')return route.fulfill({json:{items:[],has_more:false}});
   requests.push(url.search);
   if(mode==='denied')return route.fulfill({status:403,json:{}});
   const history=url.searchParams.has('history');
   const statuses=history?['DONE','FAILED']:mode==='full'?['RUNNING','PENDING']:[];
   return route.fulfill({json:{
    checked_at:'2026-12-17T20:00:00Z',
    totals:history?{DONE:1,FAILED:1}:{PENDING:mode==='full'?40:0,RUNNING:mode==='full'?1:0},
    items:statuses.map((status,i)=>({
     id:'job-'+i,hostname:i===1?'synthetic-long-edge-device-name-for-layout.example.test':'edge-'+i,
     vendor:'cisco',vendor_advisory_id:'cisco-sa-example-'+i,status,
     created_at:'2026-12-17T19:58:00Z',next_attempt_at:status==='PENDING'?'2026-12-17T20:01:00Z':null,
     attempts:i,workspace_id:'workspace-'+i,customer:'Synthetic customer '+i,
    })),
   }});
  });
  await page.goto('/#/system');
  await expect(page.getByRole('heading',{name:'System status',exact:true})).toBeVisible();
  expect(requests).toEqual([]);
  const tab=page.getByRole('tab',{name:'Assessment jobs',exact:true});
  if(width===1512)await tab.click();
  else await tab.press('Enter');
  const table=page.getByRole('table',{name:'Assessment jobs',exact:true});
  await expect(table).toBeVisible();
  expect(requests).toEqual(['']);
  await expect(table.getByText('Running',{exact:true})).toBeVisible();
  await expect(table.getByText('Synthetic customer 0',{exact:true})).toBeVisible();
  await expect(table.getByText('Synthetic customer 1',{exact:true})).toBeVisible();
  await expect(table.getByText('synthetic-long-edge-device-name-for-layout.example.test',{exact:true})).toBeVisible();
  await expect(table.getByText('Failed',{exact:true})).toHaveCount(0);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:testInfo.outputPath('jobs.png'),animations:'disabled'});
  mode='empty';
  const refresh=page.getByRole('button',{name:'Refresh assessment jobs',exact:true});
  await refresh.press('Enter');
  await expect(page.getByText('No active jobs.',{exact:true})).toBeVisible();
  await expect(table).toHaveCount(0);
  await expect(page.getByRole('combobox',{name:'Customer',exact:true})).toHaveCount(0);
  await page.screenshot({path:testInfo.outputPath('empty.png'),animations:'disabled'});
  await page.getByRole('button',{name:'View history',exact:true}).click();
  const history=page.getByRole('table',{name:'Assessment history',exact:true});
  await expect(history.getByText('Failed',{exact:true})).toBeVisible();
  await expect(history.getByText('Completed',{exact:true})).toBeVisible();
  expect(requests).toEqual(['','','?history=true']);
  await page.screenshot({path:testInfo.outputPath('history.png'),animations:'disabled'});
  await expect(page.getByRole('button',{name:'Back to active jobs',exact:true}).locator('svg')).toHaveAttribute('aria-hidden','true');
  await page.getByRole('button',{name:'Back to active jobs',exact:true}).press('Enter');
  await expect(page.getByText('No active jobs.',{exact:true})).toBeVisible();
  mode='denied';
  await refresh.click();
  await expect(page.getByText('Your account cannot view assessment jobs.',{exact:true})).toBeVisible();
 });
}
