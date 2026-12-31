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
  await page.goto('/#/settings/sources');
  await expect(page.locator('html')).toHaveClass('cds--g100');
  await expect(page.getByRole('heading',{name:'Vendors',exact:true})).toBeVisible();
  const search=page.getByRole('searchbox',{name:'Search vendors'});
  await expect(search).toBeVisible();
  await expect(page.getByText('Not indexed',{exact:true}).first()).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:testInfo.outputPath('all-off.png'),animations:'disabled'});
  await search.fill('not-a-vendor');
  await expect(page.getByText('No matching vendors')).toBeVisible();
  await search.fill('Palo Alto');
  await expect(page.getByText(/227 \(last indexed\)/).first()).toBeVisible();
  if(operator){
   const enable=page.getByRole('switch',{name:'Automatic sync for Palo Alto Networks'});
   await enable.press('Space');
   await expect(page.getByText('Index pending',{exact:true})).toBeVisible();
   await expect(page.getByRole('table',{name:'Vendors'}).getByText('Syncing',{exact:true}).first()).toBeVisible();
   await page.screenshot({path:testInfo.outputPath('enabled.png'),animations:'disabled'});
   await page.getByRole('switch',{name:'Automatic sync for Palo Alto Networks'}).locator('..').locator('.cds--toggle__appearance').click();
   await expect(page.getByText(/227 \(last indexed\)/).first()).toBeVisible();
   expect(calls).toEqual([['palo_alto','enabled'],['palo_alto','disabled']]);
  }else{
   await expect(page.getByRole('switch',{name:'Automatic sync for Palo Alto Networks'})).toHaveCount(0);
  }
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  const table=page.getByRole('table',{name:'Vendors'});
  await expect(table.getByRole('rowheader',{name:/Palo Alto Networks/})).toBeVisible();
  expect(await table.locator('tbody td.cds--table-expand').evaluateAll(cells=>cells.every(cell=>{
   const header=document.getElementById(cell.getAttribute('headers'));
   return header?.matches('th[scope="col"]')&&header.closest('table')===cell.closest('table');
  }))).toBe(true);
  const expander=page.getByRole('button',{name:'Coverage for Palo Alto Networks'});
  await expect(expander).toHaveAttribute('aria-expanded','false');
  await expect(expander).not.toHaveAttribute('aria-controls',/.+/);
  await expander.press('Enter');
  await expect(expander).toHaveAttribute('aria-expanded','true');
  expect(await expander.evaluate(el=>document.getElementById(el.getAttribute('aria-controls'))?.matches('tr[data-child-row]'))).toBe(true);
  await table.getByRole('button',{name:'Coverage details',exact:true}).press('Enter');
  const coverage=page.getByRole('cell').filter({has:page.getByRole('heading',{name:'Catalog coverage'})});
  await expect(table.locator('tr[data-parent-row=true]').filter({hasText:'Palo Alto Networks'})).toContainText('648 releases, 83 models');
  await expect(coverage.getByText('Documented releases',{exact:true})).toHaveCount(0);
  await expect(coverage.getByText('Models',{exact:true})).toHaveCount(0);
  await expect(coverage.getByText('With lifecycle evidence',{exact:true})).toBeVisible();
  await page.screenshot({path:testInfo.outputPath('filtered-off.png'),animations:'disabled'});
  await expander.press('Enter');await expect(expander).not.toHaveAttribute('aria-controls',/.+/);
 });
}
