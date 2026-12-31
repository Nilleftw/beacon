import {expect,test} from '@playwright/test';

const customer='synthetic-east';
const sample=[
 {asset_id:'a-1',hostname:'nb-hq-fw01.example.invalid',advisory_title:'Synthetic regional gateway advisory',match_state:'UNKNOWN',workflow_state:'INVESTIGATING',needs_review:true},
 {asset_id:'a-2',hostname:'nb-hq-sw02.example.invalid',advisory_title:'Synthetic network appliance authentication vulnerability',match_state:'AFFECTED',workflow_state:'PLANNED',needs_review:false},
 {asset_id:'a-3',hostname:'wm-edge-gw01.example.invalid',advisory_title:'Synthetic VPN service denial of service vulnerability',match_state:'AFFECTED',workflow_state:'NEEDS_REVIEW',needs_review:true},
 {asset_id:'a-4',hostname:'wm-core01.example.invalid',advisory_title:'Synthetic router management advisory',match_state:'AFFECTED',workflow_state:'RECHECK_PENDING',evaluation_stale:true,needs_review:true}
].map((r,i)=>({...r,vendor:'fortinet',vendor_advisory_id:'FG-IR-29-00'+i,tenant_id:customer,last_change_at:'2026-12-31T15:40:00Z'}));

async function setup(page,baseURL,state){
 const origin=new URL(baseURL).origin;
 let writes=0,reads=[];
 await page.route('**/*',route=>{
  const r=route.request(),u=new URL(r.url());
  if(u.origin!==origin)return route.abort();
  if(r.method()!=='GET'){writes++;return route.abort();}
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:customer,name:'Northbridge Networks',can_record:false}]);
   case '/api/my-work':{
    reads.push({offset:u.searchParams.get('offset'),limit:u.searchParams.get('limit'),team:u.searchParams.get('team_scope')});
    if(state.failed)return route.fulfill({status:503,json:{}});
    const rows=state.rows;
    const offset=Number(u.searchParams.get('offset')),limit=Number(u.searchParams.get('limit'));
    return route.fulfill({json:{items:rows.slice(offset,offset+limit),total:rows.length,needs_review:rows.filter(r=>r.needs_review).length,has_more:rows.length>offset+limit}});
   }
   default:return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
  }
 });
 return {writes:()=>writes,reads};
}
for(const width of [1512,1065,1055,390,320])test('My work assessment and status stay separate at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 const requests=await setup(page,baseURL,{rows:sample});
 await page.goto('/#/my-work');
 const summary=page.getByRole('status',{name:'My work summary'});
 await expect(summary.locator('dd')).toHaveText(['4','3','All teams']);
 if(width>=1056){const positions=await summary.locator('dl > div').evaluateAll(ds=>ds.map(d=>d.getBoundingClientRect().x));expect(positions[1]-positions[0]).toBeCloseTo(160,0);expect(positions[2]-positions[1]).toBeCloseTo(160,0);}
 const table=page.getByRole('table',{name:'My work findings'});
 const first=table.getByRole('row').filter({hasText:sample[0].hostname});
 await expect(first.getByText('Investigating',{exact:true})).toBeVisible();
 await expect(first.getByText('Needs verification',{exact:true})).toBeVisible();
 await expect(table.getByText('Needs review',{exact:true})).toHaveCount(0);
 await expect(table.getByText('Affected',{exact:true})).toHaveCount(2);
 await expect(table.getByText('Decision needs review',{exact:true})).toBeVisible();
 await expect(table.getByText('Reassessment pending',{exact:true})).toBeVisible();
 const pending=table.getByRole('row').filter({hasText:sample[3].hostname});
 await expect(pending.getByText('Needs verification',{exact:true})).toBeVisible();
 await expect(pending.getByText('Affected',{exact:true})).toHaveCount(0);
 if(width>=1056){
  await expect(table.getByRole('columnheader',{name:'Assessment',exact:true})).toBeVisible();
  await expect(table.getByRole('columnheader',{name:'Status',exact:true})).toBeVisible();
  await expect(first.locator('[data-table-column="assessment"]')).toHaveText('Needs verification');
  await expect(first.locator('[data-table-column="status"]')).toHaveText('Investigating');
 }else{
  await expect(first.getByText('Assessment',{exact:true})).toBeVisible();
  await expect(first.getByText('Status',{exact:true})).toBeVisible();
 }
 const tags=await table.locator('.cds--tag').evaluateAll(elements=>elements.map(el=>({
  width:el.clientWidth,scrollWidth:el.scrollWidth,height:el.clientHeight,
  label:el.textContent,
 })));
 expect(tags.every(t=>t.width>=t.scrollWidth&&t.height>=20&&t.height<=32)).toBe(true);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('my-work-dark.png'),animations:'disabled'});
 if(width===1512){
  await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await page.screenshot({path:info.outputPath('my-work-light.png'),animations:'disabled'});
  await page.getByRole('button',{name:'Dark mode',exact:true}).click();
 }
 const link=first.getByRole('link',{name:sample[0].advisory_title});
 await link.focus();
 await expect(link).toBeFocused();
 await link.press('Enter');
 await expect(page).toHaveURL(/\/my-work\/a-1$/);
 expect(requests.writes()).toBe(0);
 expect(requests.reads.every(r=>r.team===null)).toBe(true);
});

test('My work preserves global counts, pagination, empty and error states',async({page,baseURL},info)=>{
 const dense=Array.from({length:28},(_,i)=>({...sample[i%4],asset_id:'dense-'+i,hostname:'long-synthetic-domain-controller-'+i+'.example.invalid'}));
 const state={rows:dense,failed:true};
 const requests=await setup(page,baseURL,state);
 await page.goto('/#/my-work');
 await expect(page.getByText('My work could not be loaded.',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('my-work-error.png'),animations:'disabled'});
 state.failed=false;
 await page.getByRole('button',{name:'Retry',exact:true}).press('Enter');
 await expect(page.getByRole('status',{name:'My work summary'}).locator('dd')).toHaveText(['28','21','All teams']);
 const table=page.getByRole('table',{name:'My work findings'});
 await expect(table.getByText(dense[0].hostname,{exact:true})).toBeVisible();
 await expect(table.getByText(dense[25].hostname,{exact:true})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('my-work-dense.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Next page',exact:false}).click();
 await expect(table.getByText(dense[25].hostname,{exact:true})).toBeVisible();
 await expect(page.getByRole('status',{name:'My work summary'}).locator('dd')).toHaveText(['28','21','All teams']);
 expect(requests.reads.some(r=>r.offset==='25')).toBe(true);
 state.rows=[];await page.reload();
 await expect(page.getByRole('status',{name:'My work summary'}).locator('dd')).toHaveText(['0','0','All teams']);
 await expect(page.getByText('No open findings are assigned to you.',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('my-work-empty.png'),animations:'disabled'});
 expect(requests.writes()).toBe(0);
});
