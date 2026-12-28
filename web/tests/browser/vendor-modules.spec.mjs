import {expect,test} from '@playwright/test';

const vendors=['palo_alto','ubiquiti','juniper','fortinet','cisco','mikrotik','clavister','extreme','hpe','netgate'];
for(const [width,operator] of [[1512,true],[1065,true],[390,true],[320,false]]){
 test('vendor modules preserve history at '+width+'px',async({page},testInfo)=>{
  await page.setViewportSize({width,height:900});
  let rows=vendors.map(vendor=>({vendor,enabled:false,ready:false,available:null,retained:0,catalog_state:'paused'}));
  rows[0]={...rows[0],available:227,retained:227,model_count:83,release_count:648,compatibility_count:70,lifecycle_count:36,unresolved_groups:9};
  const calls=[];
  await page.route(/\/(?:api|auth)\//,route=>{
   const request=route.request(),url=new URL(request.url());
   if(url.pathname==='/auth/session')return route.fulfill({json:{auth_mode:'local',authenticated:true,username:operator?'synthetic.operator':'synthetic.viewer'}});
   if(url.pathname==='/api/context')return route.fulfill({json:{cve_list_lab:true,source_health_by_vendor:{cvelist:{
    enabled_modules:rows.filter(r=>r.enabled).length,pending_modules:rows.filter(r=>r.enabled&&!r.ready).length,
    latest_run:{status:'COMPLETE',completed_at:'2026-12-28T09:00:00Z'},last_complete_sync:'2026-12-28T09:00:00Z',
   }}}});
   if(url.pathname==='/api/sources/cvelist')return route.fulfill({json:{items:rows,can_manage:operator}});
   if(url.pathname.startsWith('/api/sources/cvelist/')&&request.method()==='PUT'){
    const [,vendor,state]=url.pathname.match(/cvelist\/([^/]+)\/([^/]+)$/);
    calls.push([vendor,state]);
    rows=rows.map(row=>row.vendor===vendor?{...row,enabled:state==='enabled',ready:false,catalog_state:state==='enabled'?'syncing':'paused'}:row);
    return route.fulfill({json:{enabled:state==='enabled'}});
   }
   return route.fulfill({json:{items:[],has_more:false}});
  });
  await page.goto('/#/system');
  await expect(page.locator('html')).toHaveClass('cds--g100');
  const summary=page.getByRole('table',{name:'Advisory sources'});
  await expect(summary).toContainText('Paused');
  await page.getByRole('button',{name:'Vendor modules'}).press('Enter');
  const search=page.getByRole('searchbox',{name:'Search vendor modules'});
  await expect(search).toBeVisible();
  await expect(page.getByText('Not indexed',{exact:true}).first()).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:testInfo.outputPath('all-off.png'),animations:'disabled'});
  await search.fill('not-a-vendor');
  await expect(page.getByText('No matching vendors')).toBeVisible();
  await search.fill('Palo Alto');
  await expect(page.getByText(/227 \(last indexed\)/).first()).toBeVisible();
  if(operator){
   const enable=page.getByRole('button',{name:'Enable Palo Alto Networks'});
   await enable.press('Enter');
   await expect(page.getByText('Backfill pending')).toBeVisible();
   await expect(summary).toContainText('Syncing');
   await expect(page.getByText(/Synchronizing/).first()).toBeVisible();
   await page.screenshot({path:testInfo.outputPath('enabled.png'),animations:'disabled'});
   await page.getByRole('button',{name:'Pause Palo Alto Networks'}).click();
   await expect(page.getByText(/227 \(last indexed\)/).first()).toBeVisible();
   await expect(summary).toContainText('Paused');
   expect(calls).toEqual([['palo_alto','enabled'],['palo_alto','disabled']]);
  }else{
   await expect(page.getByRole('button',{name:/Enable Palo Alto|Pause Palo Alto/})).toHaveCount(0);
  }
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.getByRole('button',{name:'Coverage for Palo Alto Networks'}).press('Enter');
  await expect(page.getByText(/83 models, 648 documented releases/)).toBeVisible();
  await page.screenshot({path:testInfo.outputPath('filtered-off.png'),animations:'disabled'});
 });
}
