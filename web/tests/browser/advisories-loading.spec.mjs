import {expect,test} from '@playwright/test';

function gate(){
 let release,seen;
 const waiting=new Promise(resolve=>{seen=resolve;});
 const hold=new Promise(resolve=>{release=resolve;});
 return {release,seen,waiting,hold};
}

for(const width of [1512,1273,1065,390])for(const overview of [false,true]){
 if(width===1065&&overview)continue;
 const pageTitle=overview?'Overview':'Advisories';
 test(pageTitle+' retains page structure while the catalog and table load at '+width+'px',async({page},testInfo)=>{
  await page.setViewportSize({width,height:width===1512?982:844});
  const catalog=gate(), impact=gate();
  const items=rows=>({items:rows,has_more:false});
  await page.route(/\/(?:auth|api)\//,async route=>{
   const url=new URL(route.request().url());
   switch(url.pathname){
    case '/auth/session':return route.fulfill({json:{authenticated:true}});
    case '/api/msp/workspaces':return route.fulfill({json:items([{id:'synthetic',name:'Synthetic customer'}])});
    case '/api/context':return route.fulfill({json:{tenant_id:'synthetic'}});
    case '/api/advisories':
     catalog.seen();await catalog.hold;
     return route.fulfill({json:items([{vendor:'fortinet',advisory_id:'FG-IR-26-900',
      title:'Synthetic advisory',affected_products:['Synthetic product'],advisory_severity:'HIGH',advisory_cvss_base_score:7.5}])});
    case '/api/msp/advisory-status':
     impact.seen();await impact.hold;
     return route.fulfill({json:items([{vendor:'fortinet',advisory_id:'FG-IR-26-900',open_decisions:1,unresolved_assets:1}])});
    default:return route.fulfill({json:items([])});
   }
  });
  const title=page.getByRole('heading',{name:pageTitle,exact:true});
  const description=page.locator('.page-head .page-description').filter({hasText:'Track security advisories and the work they require'});
  const busy=page.getByRole('status').filter({hasText:overview?'Loading overview':'Loading advisories'});
  const skeleton=page.locator('table.cds--skeleton');
  try{
   await page.goto(overview?'/#/':'/#/advisories');
   await catalog.waiting;
   await expect(title).toBeVisible();
   if(!overview)await expect(description).toHaveCount(0);
   await expect(busy).toHaveCount(1);
   await expect(skeleton).toBeVisible();
   await expect(skeleton.locator('thead th')).toHaveCount(overview?(width===390?2:9):(width===390?3:11));
   if(overview)await expect(page.getByRole('region',{name:'Assessment overview'}).locator('.overview-metric')).toHaveCount(4);
   await expect(page.getByText('Loading from Beacon…')).toHaveCount(0);
   expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
   await page.screenshot({path:testInfo.outputPath('advisories-loading.png'),animations:'disabled'});
   catalog.release();
   await impact.waiting;
   await expect(title).toBeVisible();
   if(!overview)await expect(description).toHaveCount(0);
   if(overview)await expect(skeleton).toBeVisible();
   else{
    await expect(page.getByText('Synthetic advisory',{exact:true})).toHaveCount(0);
    await expect(page.getByText('Loading status…',{exact:true})).toBeVisible();
    await expect(page.getByRole('searchbox')).toBeEnabled();
    await expect(skeleton).toHaveCount(0);
   }
   impact.release();
   const table=page.getByRole('table',{name:overview?'Priority advisories':'Advisories',exact:true});
   await expect(table).toContainText('Synthetic advisory');
   const cell=table.locator('tbody td').last();
   const center=await cell.evaluate(td=>{
    const link=td.querySelector('a');
    const a=link.getBoundingClientRect();
    const c=td.getBoundingClientRect();
    const svg=link.querySelector('svg');
    const glyph=svg.querySelector('path').getBoundingClientRect();
    return [(a.left+a.right-c.left-c.right)/2,(a.top+a.bottom-c.top-c.bottom)/2,
     (glyph.left+glyph.right-a.left-a.right)/2];
   });
   expect(center.every(delta=>Math.abs(delta)<1)).toBe(true);
   if(overview){
    const heading=page.locator('.live-priority-heading');
    await expect(heading.getByRole('heading',{name:'Priority advisories'})).toBeVisible();
    await expect(heading.getByRole('link',{name:/Browse all advisories/})).toHaveAttribute('href','#/advisories');
    await expect(table).toBeVisible();
   }else{
    const severity=table.locator('tbody .advisory-severity-cell').first();
    await expect(severity.locator('.advisory-severity')).toBeVisible();
    if(width>390){
     const tableRegion=page.getByRole('region',{name:'Advisories table',exact:true});
     const title=table.getByRole('columnheader',{name:'Advisory title',exact:true});
     const kev=table.getByRole('columnheader',{name:'CISA KEV',exact:true});
     expect((await title.boundingBox()).width).toBeGreaterThan((await kev.boundingBox()).width);
     for(const label of ['CVE ID','Vendor','Severity','Advisory title','Work remaining','Completed','Published']){
      const sort=table.getByRole('button',{name:label,exact:true});
      const geometry=()=>sort.evaluate(button=>{
       const header=button.closest('th'),icon=[...button.querySelectorAll('svg')].find(el=>el.getClientRects().length);
       const filter=header.querySelector('.column-filter button');
       const range=document.createRange(),text=button.querySelector('.cds--table-header-label');
       range.selectNodeContents(text);
       const glyph=icon.getBoundingClientRect(), boundaries=header.getBoundingClientRect(),labelBounds=text.getBoundingClientRect();
       return {labelEnd:range.getBoundingClientRect().right,iconStart:glyph.left,
        iconEnd:glyph.right,iconWidth:glyph.width,iconHeight:glyph.height,
        labelWidth:labelBounds.width,labelScroll:text.scrollWidth,
        filterStart:filter?.getBoundingClientRect().left??boundaries.right,
        filterEnd:filter?.getBoundingClientRect().right??boundaries.right,headerEnd:boundaries.right};
      });
      const fit=async()=>{
       await expect.poll(async()=>{const {iconWidth,iconHeight}=await geometry();return Math.max(Math.abs(iconWidth-20),Math.abs(iconHeight-20));},{message:label+' sort icon settles'}).toBeLessThan(0.06);
       const bounds=await geometry();
       expect(bounds.labelScroll,label).toBeLessThanOrEqual(bounds.labelWidth+1);
       expect(bounds.labelEnd,label).toBeLessThanOrEqual(bounds.iconStart+1);
       expect(bounds.iconEnd,label).toBeLessThanOrEqual(bounds.filterStart+1);
       expect(bounds.filterEnd,label).toBeLessThanOrEqual(bounds.headerEnd+1);

      };
      await sort.hover();
      await fit();
      for(const direction of ['ascending','descending','none']){
       await sort.press('Enter');
       await expect(sort.locator('xpath=..')).toHaveAttribute('aria-sort',direction);
       await fit();
      }
     }
     await table.getByRole('button',{name:'Work remaining',exact:true}).hover();
     await tableRegion.screenshot({path:testInfo.outputPath('advisory-sort-hover.png'),animations:'disabled'});
    }
   }
   if(overview){
    const padding=await table.locator('tbody [data-table-column="advisory"]').first().evaluate(cell=>{
     const style=getComputedStyle(cell);
     return [style.paddingInlineStart,style.paddingInlineEnd,style.paddingBlockStart,style.paddingBlockEnd];
    });
    // Compact multi-line rows use the existing Carbon spacing-03 vertical inset.
    expect(padding).toEqual(width===390?['16px','16px','8px','8px']:['16px','16px','0px','0px']);
    if(width===390)await expect(table.getByText('Work remaining: 2',{exact:true})).toBeVisible();
    else await expect(table.locator('[data-table-column="work"]')).toHaveText('2');
    await table.screenshot({path:testInfo.outputPath('overview-centered-action.png'),animations:'disabled'});
   }
   await expect(skeleton).toHaveCount(0);
   await expect(busy).toHaveCount(0);
   if(!overview)await expect(description).toHaveCount(0);
   if(!overview&&width===1512){
    await expect(table.locator('tbody > tr')).toHaveCount(1);
    const toggle=page.getByRole('button',{name:'Filter advisories',exact:true});
    const panel=page.getByRole('complementary',{name:'Advisory filters'});
    await toggle.press('Enter');
    await expect(panel.getByRole('button',{name:'Reset filters',exact:true})).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(panel).toBeHidden();
    await expect(toggle).toBeFocused();
    await toggle.click();
    const severity=panel.getByRole('combobox',{name:/^Severity/});
    await severity.click();
    await panel.getByRole('option',{name:'High',exact:true}).click();
    await expect(table.locator('tbody > tr')).toHaveCount(1);
    await expect(severity).toHaveAccessibleName(/Total items selected:\s*1/);
    await severity.press('Escape');
    await expect(panel.getByRole('button',{name:'Apply',exact:true})).toHaveCount(0);
    const productSearch=panel.getByRole('combobox',{name:/^Advisory product Total items selected/});
    await productSearch.click();await productSearch.fill('not a product');
    await expect(panel.getByText('No matching values. Current selections are retained.')).toBeVisible();
    await expect(table.locator('tbody > tr')).toHaveCount(1);
    await productSearch.press('Escape');
    // Carbon combobox Escape closes the dropdown but preserves the typed search.
    await expect(productSearch).toHaveAttribute('aria-expanded','false');
    await expect(productSearch).toHaveValue('not a product');
    await expect(panel).toBeVisible();
    await productSearch.press('Escape');
    await expect(panel).toBeHidden();
    await expect(toggle).toBeFocused();
    await expect(page.getByRole('group',{name:'Active advisory filters'})).toContainText('Severity: High');
   }
  }finally{catalog.release();impact.release();}
 });
}

for(const width of [1440,390,320])test('Independent catalog and scoped status at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const hold=gate(),requests=[],scopes=[];
 const catalog=['Gateway authentication','Network management'].map((title,i)=>({
  title,vendor:'fortinet',advisory_id:'SYNTHETIC-'+i,advisory_severity:i?'MEDIUM':'HIGH',
  affected_products:['Synthetic appliance'],published_date:'2026-03-01',cisa_kev:false,
 }));
 let outcome='ready';
 await page.route(/\/(?:auth|api)\//,async route=>{
  const u=new URL(route.request().url());
  requests.push(u.pathname);
  const items=rows=>route.fulfill({json:{items:rows,has_more:false}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items(Array.from({length:100},(_,i)=>({id:String(i),name:'Synthetic '+i})));
   case '/api/teams':expect(u.searchParams.get('all_workspaces')).toBe('true');return items(['East']);
   case '/api/advisories':expect(u.searchParams.get('include_asset_impact')).toBe('false');return items(catalog);
   case '/api/msp/advisory-status':
    scopes.push(u.searchParams.get('team_scope'));hold.seen();await hold.hold;
    if(outcome==='failure')return route.fulfill({status:503,json:{}});
    if(outcome==='empty')return items([]);
    return items(catalog.map(({vendor,advisory_id},i)=>({vendor,advisory_id,open_decisions:i?0:2,
     completed_decisions:0,verified_fixed_assets:i})));
   default:return items([]);
  }
 });
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 const search=page.getByRole('searchbox',{name:'Search advisories'});
 const shot=async label=>{
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:info.outputPath(label+'.png')});
 };
 try{
  await page.goto('/#/advisories');
  await hold.waiting;
  await expect(table).toHaveCount(0);
  await expect(page.getByRole('status').filter({hasText:'Loading status…'})).toBeVisible();
  await page.getByRole('tab',{name:'All',exact:true}).click();
  await expect(table).toContainText('Gateway authentication');
  await shot('pending');
  await search.fill('Network');
  await expect(table).not.toContainText('Gateway authentication');
  await search.fill('');
  if(width===1440){
   await table.getByRole('button',{name:'Work remaining',exact:true}).press('Enter');
   await expect(page.getByRole('status').filter({hasText:'Loading status…'})).toBeVisible();
   await expect(page.getByText(/0 matching advisories/)).toHaveCount(0);
  }
  hold.release();
  await expect(table.locator('[data-count-positive=true]')).toHaveCount(1);
  if(width===1440)await expect(table.locator('tbody tr').first()).toContainText('Network management');
  await shot('ready');
  expect(scopes).toEqual([null]);
  expect(requests.filter(p=>p==='/api/teams')).toHaveLength(1);
  expect(requests).not.toContain('/api/findings/overview');
  expect(requests).not.toContain('/api/assets');
  await page.goto('/#/');
  await expect(page.getByRole('table',{name:'Priority advisories'})).toBeVisible();
  await page.goto('/#/advisories');
  await expect(table).toContainText('Network management');
  expect(scopes).toEqual([null]);
  if(width===1440){
   await page.locator('#workspace-team').click();
   await page.getByRole('option',{name:'East',exact:true}).click();
   await expect.poll(()=>scopes).toEqual([null,'East']);
   await page.locator('#workspace-team').click();
   await page.getByRole('option',{name:'Unassigned',exact:true}).click();
   await expect.poll(()=>scopes).toEqual([null,'East','']);
  }
  outcome='failure';
  await page.evaluate(()=>window.dispatchEvent(new StorageEvent('storage',{key:'beacon-session-change'})));
  await expect(page.getByText(/Status unavailable.*select All advisories/)).toBeVisible();
  await page.getByRole('tab',{name:'All',exact:true}).click();
  await expect(page.getByText('Status unavailable. Reload to retry.')).toBeVisible();
  await expect(table).toContainText('Gateway authentication');
  await shot('failed');
  outcome='empty';
  await page.goto('/#/advisories/fortinet%3ASYNTHETIC-0');
  await expect(page.getByRole('heading',{name:'Gateway authentication'})).toBeVisible();
  await page.goto('/#/advisories');
  await expect(table.getByText('Not assessed',{exact:true})).toHaveCount(2);
  await shot('empty');
 }finally{hold.release();}
});

test('A combined Work deep link never reports zero matches while status is pending',async({page})=>{
 const status=gate();
 await page.setViewportSize({width:1440,height:900});
 const cases=['Unresolved sample','Review sample','Completed sample'].map((title,i)=>({
  title,vendor:'fortinet',advisory_id:'SYNTHETIC-'+i,
 }));
 await page.route(/\/(?:auth|api)\//,async route=>{
  const items=rows=>route.fulfill({json:{items:rows,has_more:false}});
  switch(new URL(route.request().url()).pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:'lab'}]);
   case '/api/advisories':return items(cases);
   case '/api/msp/advisory-status':
    status.seen();await status.hold;
    return items(cases.map(({vendor,advisory_id},i)=>({vendor,advisory_id,open_decisions:Number(i===0),
     pending_recheck:Number(i===1),completed_decisions:Number(i===2),verified_fixed_assets:0})));
   default:return items([]);
  }
 });
 try{
  await page.goto('/#/advisories/overview/attention');
  await status.waiting;
  await expect(page.getByText('Loading status…')).toBeVisible();
  await expect(page.getByText(/0 matching advisories|No advisories match/)).toHaveCount(0);
  await expect(page.getByRole('searchbox')).toBeEnabled();
  status.release();
  const table=page.getByRole('table',{name:'Advisories',exact:true});
  await expect(table).toContainText('Unresolved sample');
  await expect(table).toContainText('Review sample');
  await expect(table).not.toContainText('Completed sample');
 }finally{status.release();}
});
