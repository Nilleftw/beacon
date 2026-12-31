import {expect,test} from '@playwright/test';

const cases=Array.from({length:7},(_,i)=>({
 vendor:i===6?'cisco':'fortinet',advisory_id:'SYNTHETIC-'+i,
 title:i===6?'Seventh critical advisory (Cisco)':'Priority advisory '+(i+1),
 published_date:'2026-03-01',cves:['CVE-2099-'+(10001+i)],affected_products:[i===6?'ios xe':'fortios'],
 advisory_severity:'CRITICAL',advisory_cvss_base_score:9.8,cisa_kev:i<5,
}));
const counts=cases.map((a,i)=>({vendor:a.vendor,advisory_id:a.advisory_id,open_decisions:10-i,unresolved_assets:0,
 completed_decisions:0,open_kev_cves:i<5?a.cves:[]}));
async function fixture(page,baseURL,{viewer=false,coverageError=false,statusError=false,noCatalog=false,dense=false}={}){
 const state={coverageError,statusError,reads:0};
 const origin=new URL(baseURL).origin;
 await page.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url());
  if(u.origin!==origin||req.method()!=='GET')return route.abort();
  const send=json=>route.fulfill({json});
  const list=(items,extra={})=>send({items,total:items.length,has_more:false,...extra});
  switch(u.pathname){
   case '/auth/session':return send({authenticated:true,username:viewer?'viewer.fixture':'operator.fixture',can_manage_accounts:!viewer,restricted_features:true,feature_permissions:['overview_read','advisories_read','devices_read',...(!viewer?['settings_read']:[])]});
   case '/api/context':return send({tenant_id:'lab',name:'Synthetic customer'});
   case '/api/msp/workspaces':return list([{id:'lab',name:'Synthetic customer'}]);
   case '/api/teams':return list(['East','West']);
   case '/api/advisories':return list(noCatalog?[]:cases);
   case '/api/msp/advisory-status':
    state.reads++;
    if(state.statusError)return route.fulfill({status:503,json:{}});
    return list(dense?counts:[],{kev_catalog_released_at:'2026-03-01'});
   case '/api/assets':
    if(state.coverageError)return route.fulfill({status:503,json:{}});
    return list([{id:'asset',hostname:'synthetic-edge',vendor:'fortinet',product:'fortios',version:'7.4.13'}]);
   default:return /^\/(?:api|auth)\//.test(u.pathname)?list([]):route.continue();
  }
 });
 return state;
}
const values=page=>page.locator('.overview-metric-value').allTextContents();

for(const width of [1512,320]){
 test('Overview states preserve uncertainty, retry and role-appropriate recovery '+width,async({page,baseURL},info)=>{
  await page.setViewportSize({width,height:900});
  const state=await fixture(page,baseURL,{coverageError:true,statusError:true,viewer:true});
  await page.goto('/#/');
  await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
  await expect(page.getByText('Could not load advisory status.')).toBeVisible();
  await page.screenshot({path:info.outputPath('status-failed.png'),animations:'disabled'});
  state.statusError=false;
  await page.getByRole('button',{name:'Retry',exact:true}).press('Enter');
  await expect(page.locator('#main-content')).toBeFocused();
  await expect(page.getByText('Device coverage is unavailable.',{exact:true})).toBeVisible();
  expect((await values(page)).slice(0,3)).toEqual(['—','—','—']);
  await expect(page.getByText('No open findings were returned.',{exact:true})).toBeVisible();
  await page.screenshot({path:info.outputPath('coverage-failed.png'),animations:'disabled'});
  state.coverageError=false;
  await page.reload();
  await expect(page.getByText(/This does not confirm that all devices have been assessed/)).toBeVisible();
  expect((await values(page)).slice(0,3)).toEqual(['0','0','0']);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
 test('Overview explicitly scopes preview and full list includes seventh item '+width,async({page,baseURL},info)=>{
  await page.setViewportSize({width,height:900});
  await fixture(page,baseURL,{dense:true});
  await page.goto('/#/');
  await expect(page.getByRole('heading',{name:'Priority advisories (top 5 of 7)',exact:true})).toBeVisible();
  await expect(page.getByRole('table',{name:'Priority advisories',exact:true}).locator('tbody>tr')).toHaveCount(5);
  const preview=page.getByRole('region',{name:'Priority advisories',exact:true});
  await expect(preview.locator('.table-results-count')).toHaveCount(0);
  const announcement=preview.getByRole('status',{name:'Priority advisories result count',exact:true});
  await expect(announcement).toHaveClass('cds--assistive-text');
  await expect(announcement).toHaveText('5 results in the priority preview');
  if(width===320){
   const cell=page.locator('[data-beacon-table="overview-priority-list"] [data-table-column="advisory"]').first();
   expect(await cell.evaluate(el=>parseFloat(getComputedStyle(el).paddingBlockStart))).toBeGreaterThanOrEqual(8);
   expect(await cell.evaluate(el=>parseFloat(getComputedStyle(el).paddingBlockEnd))).toBeGreaterThanOrEqual(8);
  }
  await page.screenshot({path:info.outputPath('priority-preview.png'),animations:'disabled'});
  const search=page.getByRole('searchbox',{name:'Search priority preview'});
  if(!await search.isVisible())await page.getByRole('button',{name:'Search priority preview'}).click();
  await search.fill('Priority advisory 1');
  await expect(preview.getByRole('table').locator('tbody>tr')).toHaveCount(1);
  await expect(announcement).toHaveText('1 matching result (5 total) in the priority preview');
  await search.fill('Seventh critical advisory');
  await expect(page.getByText('No matches in this preview. Browse all advisories.',{exact:true})).toBeVisible();
  await page.getByRole('link',{name:'Browse all advisories',exact:true}).press('Enter');
  const list=page.getByRole('table',{name:'Advisories',exact:true});
  await expect(list).toBeVisible();
  await page.getByRole('searchbox').fill('Seventh critical advisory');
  await expect(list).toContainText('Seventh critical advisory (Cisco)');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
}
for(const viewer of [true,false]){
 test('Overview no-catalog guidance respects Settings permission '+viewer,async({page,baseURL})=>{
  await fixture(page,baseURL,{viewer,noCatalog:true});
  await page.goto('/#/');
  if(viewer){
   await expect(page.getByText('No advisories are available yet. Ask an Operator to check source sync.')).toBeVisible();
   await expect(page.getByRole('link',{name:'Check source sync'})).toHaveCount(0);
  }else{
   await expect(page.getByRole('link',{name:'Check source sync'})).toHaveAttribute('href','#/settings/sources');
  }
 });
}

test('Known open findings remain visible when independent coverage fails',async({page,baseURL})=>{
 await fixture(page,baseURL,{coverageError:true,dense:true});
 await page.goto('/#/');
 await expect(page.getByText('Device coverage is unavailable.',{exact:true})).toBeVisible();
 expect((await values(page)).slice(0,3)).toEqual(['7','49','0']);
 await expect(page.getByRole('table',{name:'Priority advisories',exact:true}).locator('tbody>tr')).toHaveCount(5);
});
