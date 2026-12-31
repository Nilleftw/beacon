import {expect,test} from '@playwright/test';

const vendors=['fortinet','cisco','juniper','palo_alto','ubiquiti','mikrotik','hpe','netgate'];
const cases=vendors.flatMap((vendor,i)=>Array.from({length:80},(_,j)=>({
 vendor,advisory_id:`SYN-${i}-${j}`,title:`Synthetic ${vendor} advisory ${j}`,
 affected_products:[j===0?'Shared family':`${vendor} product ${j}`],advisory_severity:'HIGH',
 published_date:'2026-03-01',cves:[`CVE-2099-${10000+i*100+j}`],cisa_kev:false,
})));
const models=vendors.flatMap((vendor,i)=>Array.from({length:80},(_,j)=>[vendor,'synthetic',`Model ${i}-${j}`]));
const first=JSON.stringify(models[79]),other=JSON.stringify(models[159]);
// Four assessed assets of the selected model (three open, one completed)
// and three of another model (two open, one completed) on the same advisory.
const detailRows=Array.from({length:7},(_,i)=>({tenant_id:'synthetic',site_id:'synthetic-site',asset_id:'asset-'+i,
 vendor:'fortinet',vendor_advisory_id:cases[79].advisory_id,hostname:'synthetic-device-'+i+'.example',
 product:'fortios',model:i<4?'Model 0-79':'Model 0-78',version:'7.4.9',match_state:'AFFECTED',
 workflow_state:[3,6].includes(i)?'RESOLVED':'NEW',evaluation_stale:false,matched_cves:cases[79].cves,
}));
const status=(a,overrides={})=>({vendor:a.vendor,advisory_id:a.advisory_id,open_decisions:1,affected_assets:1,
 completed_decisions:0,verified_fixed_assets:0,unresolved_assets:0,pending_recheck:0,open_kev_cves:[],...overrides});
async function fixture(page,baseURL,modelOptions=models){
 const queries=[];
 await page.route(/\/(?:auth|api)\//,route=>{
  const u=new URL(route.request().url()),items=x=>route.fulfill({json:{items:x,has_more:false}});
  if(u.origin!==new URL(baseURL).origin)return route.abort();
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/advisories':{const offset=Number(u.searchParams.get('offset')),limit=Number(u.searchParams.get('limit'));
    return route.fulfill({json:{items:cases.slice(offset,offset+limit),has_more:offset+limit<cases.length}});}
   case '/api/msp/workspaces':return items([{id:'synthetic',name:'Synthetic customer',can_record:false}]);
   case '/api/sites':return items([{id:'synthetic-site',name:'Synthetic site'}]);
   case '/api/findings':return items(u.searchParams.get('advisory_id')===cases[79].advisory_id?detailRows:[]);
   case '/api/msp/advisory-status':{const choices=u.searchParams.getAll('assessed_models');queries.push(choices);
    const selected=choices.length?[...(choices.includes(first)?[status(cases[79],{open_decisions:3,affected_assets:3,completed_decisions:1}),status(cases[0],{open_decisions:0,affected_assets:0,pending_recheck:1})]:[]),...(choices.includes(other)?[status(cases[159],{open_decisions:0,affected_assets:0})]:[])]:cases.map(x=>status(x,x===cases[79]?{open_decisions:5,affected_assets:7,completed_decisions:2}:{}));
    return route.fulfill({json:{items:selected,assessed_models:choices.length?[]:modelOptions,assessed_models_truncated:false,kev_catalog_released_at:'2026-03-01'}});}
   default:return items([]);
  }
 });
 return queries;
}
for(const width of [1512,1065,390,320])test('searchable vendor/product/model scope across 640 advisories and models '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:960});
 const queries=await fixture(page,baseURL),errors=[];page.on('pageerror',err=>errors.push(String(err)));
 await page.goto('/#/advisories');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const table=page.getByRole('table',{name:'Advisories'}),panel=page.getByRole('complementary',{name:'Advisory filters'}),toggle=page.getByRole('button',{name:'Filter advisories',exact:true});
 await expect(table.locator('tbody>tr')).toHaveCount(25);
 await toggle.press('Enter');
 await expect(panel.getByPlaceholder('All vendors')).toBeVisible();
 await expect(panel.getByPlaceholder('All products')).toBeVisible();
 await expect(panel.getByPlaceholder('All models')).toBeVisible();
 await expect(panel.getByRole('combobox',{name:'Severity',exact:true}).getByText('All',{exact:true})).toBeVisible();
 await expect(panel.getByRole('combobox',{name:'Work',exact:true}).getByText('All',{exact:true})).toBeVisible();
 await expect(panel.getByRole('combobox',{name:'Published',exact:true}).getByText('Any date',{exact:true})).toBeVisible();
 await expect(panel.getByRole('radio',{name:'Any',exact:true})).toBeChecked();
 if(width===1512||width===320){
  const boxes=await panel.getByRole('combobox').evaluateAll(fields=>fields.map(field=>{
   const box=field.closest('.cds--list-box').getBoundingClientRect();return [box.x,box.width,box.height,box.y];
  }));
  expect(boxes).toHaveLength(6);
  expect(new Set(boxes.map(([x,w,h])=>[x,w,h].join(','))).size).toBe(1);
  expect(boxes[0][2]).toBe(width===1512?32:48);
  expect(boxes.map(b=>b[3])).toEqual(boxes.map(b=>b[3]).sort((a,b)=>a-b));
 }
 await page.screenshot({path:info.outputPath('compact-filter-default-dark.png'),animations:'disabled'});
 const vendor=panel.getByRole('combobox',{name:/^Vendor Total items selected/});
 const product=panel.getByRole('combobox',{name:/^Advisory product Total items selected/});
 const model=panel.getByRole('combobox',{name:/^Assessed device model Total items selected/});
 await vendor.click();await vendor.fill('Fortinet');await expect(panel.getByRole('option',{name:'Fortinet',exact:true})).toBeVisible();
 if(width===1512){await vendor.press('ArrowDown');await vendor.press('Enter');}else await panel.getByRole('option',{name:'Fortinet',exact:true}).click();
 await expect(vendor).toHaveAccessibleName(/Total items selected: 1/);
 await product.click();await product.fill('Shared family');
 await expect(panel.getByRole('option',{name:'Shared family',exact:true})).toBeVisible();
 await expect(panel.getByRole('option',{name:'Shared family (Cisco)',exact:true})).toHaveCount(0);
 await panel.getByRole('option',{name:'Shared family',exact:true}).click();
 await page.screenshot({path:info.outputPath('compact-scoped-product-open-dark.png'),animations:'disabled'});
 await expect(table.locator('tbody>tr')).toHaveCount(1);
 await expect(table).toContainText('Synthetic fortinet advisory 0');
 await vendor.click();await vendor.fill('Cisco');await panel.getByRole('option',{name:'Cisco',exact:true}).click();
 await expect(vendor).toHaveAccessibleName(/Total items selected: 2/);
 await product.click();await product.fill('Shared family');
 await expect(panel.getByRole('option',{name:'Shared family (Fortinet)',exact:true})).toHaveAttribute('aria-selected','true');
 await expect(panel.getByRole('option',{name:'Shared family (Cisco)',exact:true})).toBeVisible();
 await product.press('Escape');
 // OR within vendors, but the product identity never cross-matches another vendor.
 await expect(table.locator('tbody>tr')).toHaveCount(1);
 await vendor.click();await vendor.fill('Fortinet');await panel.getByRole('option',{name:'Fortinet',exact:true}).click();
 await expect(table.locator('tbody>tr')).toHaveCount(0);
 await expect(panel.getByText(/1 selected outside the available scope/)).toBeVisible();
 await product.click();await product.fill('Shared family');await expect(panel.getByRole('option',{name:/Shared family \(Fortinet\).*outside scope/})).toBeVisible();
 await panel.getByRole('option',{name:/Shared family \(Fortinet\).*outside scope/}).click();
 await panel.getByRole('button',{name:'Reset filters',exact:true}).click();
 if(width<1065){
  // The compact sidebar is scrollable; bring the lower field and its menu
  // into view as a user would before interacting with it.
  await panel.locator('.advisory-filter-fields').hover();
  await page.mouse.wheel(0,600);
 }
 await model.click();await model.fill('Model 0-79');
 const item=panel.getByRole('option',{name:'Model 0-79 (Fortinet, synthetic)',exact:true});await expect(item).toBeVisible();
 await page.screenshot({path:info.outputPath('model-search-dark.png'),animations:'disabled'});
 if(width===1512){await model.press('ArrowDown');await model.press('Enter');}else await item.click();
 await expect(model).toHaveAccessibleName(/Total items selected: 1/);
 await expect(table.locator('tbody>tr')).toHaveCount(2);await expect(table).toContainText('Synthetic fortinet advisory 79');
 const measured=table.getByRole('row').filter({hasText:'Synthetic fortinet advisory 79'});
 if(width>=1065){await expect(measured.locator('[data-table-column=remainingCount]')).toHaveText('3');await expect(measured.getByRole('cell',{name:'1 of 4 findings completed',exact:true})).toBeVisible();await expect(measured.locator('[data-table-column=completedCount] [aria-hidden=true]')).toHaveText('1/4');}
 else{await expect(measured).toContainText('Work remaining: 3');await expect(measured).toContainText('Completed: 1/4');}
 expect(queries.some(x=>x.length===1&&x[0]===first)).toBe(true);
 await expect(page.getByText('Counts reflect selected assessed models. Advisory details retain all devices in the selected team.')).toBeVisible();
 await model.press('Escape');
 await expect(panel).toBeVisible();
 await expect(model).not.toHaveAttribute('aria-expanded','true');
 await model.press('Escape');
 await expect(panel).toBeHidden();
 await expect(toggle).toBeFocused();
 await expect(page.getByRole('group',{name:'Active advisory filters'})).toContainText('Assessed model: Model 0-79');
 await page.screenshot({path:info.outputPath('filtered-dark.png'),animations:'disabled'});
 if(width===1512){
  await measured.getByRole('link',{name:'Open '+cases[79].advisory_id,exact:true}).press('Enter');
  await expect(page.getByRole('tab',{name:'Work remaining (5)',exact:true})).toBeVisible();
  await expect(page.getByRole('tab',{name:'Completed (2)',exact:true})).toBeVisible();
  await page.screenshot({path:info.outputPath('full-team-detail-dark.png'),animations:'disabled'});
  await page.getByRole('link',{name:'Back to Advisories',exact:true}).press('Enter');
  await expect(page.getByRole('group',{name:'Active advisory filters'})).toContainText('Assessed model: Model 0-79');
  await expect(measured.locator('[data-table-column=remainingCount]')).toHaveText('3');
  await expect(measured.getByRole('cell',{name:'1 of 4 findings completed',exact:true})).toBeVisible();
 }
 await page.getByRole('tab',{name:'All',exact:true}).click();await expect(table.locator('tbody>tr')).toHaveCount(2);
 await page.getByRole('button',{name:'Light mode',exact:true}).click();await expect(page.locator('html')).toHaveClass('cds--white');
 await toggle.click();
 if(width<1065){await panel.locator('.advisory-filter-fields').hover();await page.mouse.wheel(0,600);}
 await model.click();await model.fill('does not exist');
 await expect(panel.getByText('No matching values. Current selections are retained.')).toBeVisible();
 await expect(model).toHaveAccessibleName(/Total items selected: 1/);
 await page.screenshot({path:info.outputPath('no-match-light.png'),animations:'disabled'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(errors).toEqual([]);
});

const repeatedName='Synthetic international distribution edge appliance network controller model';
for(const width of [1512,320])test('model scope offers readable distinct choices '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 const errors=[];page.on('pageerror',err=>errors.push(String(err)));
 let selected=await fixture(page,baseURL,[['fortinet','synthetic',repeatedName],['cisco','synthetic',repeatedName]]);
 await page.goto('/#/advisories');
 const toggle=page.getByRole('button',{name:'Filter advisories',exact:true});await toggle.press('Enter');
 const panel=page.getByRole('complementary',{name:'Advisory filters'}),model=panel.getByRole('combobox',{name:/^Assessed device model/});
 if(width===320){await panel.locator('.advisory-filter-fields').hover();await page.mouse.wheel(0,600);}
 await model.click();await model.fill('Synthetic international');
 const cisco=panel.getByRole('option',{name:'Cisco: '+repeatedName+' (synthetic)',exact:true}),fortinet=panel.getByRole('option',{name:'Fortinet: '+repeatedName+' (synthetic)',exact:true});
 await expect(cisco).toBeVisible();await expect(fortinet).toBeVisible();
 await model.press('ArrowDown');await page.screenshot({path:info.outputPath('model-distinct-dark.png')});
 if(width===1512){
  const target=await cisco.getAttribute('id');
  if(await model.getAttribute('aria-activedescendant')!==target)await model.press('ArrowUp');
  await expect(model).toHaveAttribute('aria-activedescendant',target);await model.press('Enter');
 }else await fortinet.click();
 const wanted=JSON.stringify([width===1512?'cisco':'fortinet','synthetic',repeatedName]);
 await expect.poll(()=>selected.some(values=>values.includes(wanted))).toBe(true);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);expect(errors).toEqual([]);
});
for(const width of [1512,320])test('unavailable model scope status remains readable '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 const errors=[];page.on('pageerror',err=>errors.push(String(err)));await fixture(page,baseURL,[]);
 await page.goto('/#/advisories');
 const toggle=page.getByRole('button',{name:'Filter advisories',exact:true});await toggle.click();
 const panel=page.getByRole('complementary',{name:'Advisory filters'}),model=panel.getByRole('combobox',{name:/^Assessed device model/});
 if(width===320){await panel.locator('.advisory-filter-fields').hover();await page.mouse.wheel(0,600);}
 await expect(model).toBeDisabled();
 const status=panel.getByRole('status').filter({hasText:'No model assessments in this scope.'});
 await expect(status).toHaveText('No model assessments in this scope.');
 await expect(status).toBeVisible();
 await expect(model).toHaveAccessibleDescription('No model assessments in this scope.');
 const contrast=()=>status.evaluate(node=>{
  const rgb=color=>color.match(/[\d.]+/g).slice(0,3).map(Number);
  const lum=color=>rgb(color).reduce((sum,value,i)=>{
   const n=value/255;return sum+[.2126,.7152,.0722][i]*(n<=.04045?n/12.92:((n+.055)/1.055)**2.4);
  },0);
  const fg=lum(getComputedStyle(node).color);let current=node,bg;
  while(current){const color=getComputedStyle(current).backgroundColor;if(color!=='rgba(0, 0, 0, 0)'&&color!=='transparent'){bg=lum(color);break;}current=current.parentElement;}
  if(bg===undefined)return 0;return (Math.max(fg,bg)+.05)/(Math.min(fg,bg)+.05);
 });
 expect(await contrast()).toBeGreaterThanOrEqual(4.5);
 await page.screenshot({path:info.outputPath('model-unavailable-dark.png')});
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.locator('html')).toHaveClass('cds--white');
 await expect(status).toBeVisible();expect(await contrast()).toBeGreaterThanOrEqual(4.5);await page.screenshot({path:info.outputPath('model-unavailable-light.png')});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);expect(errors).toEqual([]);
});

test('native severity and work menus use compact controls with keyboard selection and clearing',async({page,baseURL},info)=>{
 await page.setViewportSize({width:1512,height:960});
 await fixture(page,baseURL);
 await page.goto('/#/advisories');
 const toggle=page.getByRole('button',{name:'Filter advisories',exact:true});
 await toggle.press('Enter');
 const panel=page.getByRole('complementary',{name:'Advisory filters'});
 const severity=panel.getByRole('combobox',{name:/^Severity/});
 await severity.press('ArrowDown');
 const critical=panel.getByRole('option',{name:'Critical',exact:true});
 await expect(critical).toBeVisible();
 const target=await critical.getAttribute('id');
 if(await severity.getAttribute('aria-activedescendant')!==target)await severity.press('ArrowDown');
 await expect(severity).toHaveAttribute('aria-activedescendant',target);
 await severity.press('Enter');
 await expect(critical).toHaveAttribute('aria-selected','true');
 await expect(severity).toHaveAccessibleName(/Total items selected:\s*1/);
 await expect(severity.getByText('Selected',{exact:true})).toBeVisible();
 await expect(page.getByText('No advisories match these filters.',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('severity-selected-empty-dark.png'),animations:'disabled'});
 await severity.press('Escape');
 await expect(panel).toBeVisible();
 await expect(severity).toHaveAttribute('aria-expanded','false');
 await severity.press('Delete');
 await expect(severity.getByText('All',{exact:true})).toBeVisible();
 await expect(page.getByRole('table',{name:'Advisories'}).locator('tbody>tr')).toHaveCount(25);
 const work=panel.getByRole('combobox',{name:/^Work/});
 await work.click();
 await panel.getByRole('option',{name:'Unresolved',exact:true}).click();
 await panel.getByRole('option',{name:'Needs review',exact:true}).click();
 await expect(work).toHaveAccessibleName(/Total items selected:\s*2/);
 await expect(panel.getByRole('option',{name:'Unresolved',exact:true})).toHaveAttribute('aria-selected','true');
 await expect(panel.getByRole('option',{name:'Needs review',exact:true})).toHaveAttribute('aria-selected','true');
 await work.press('Escape');await work.press('Escape');
 await expect(toggle).toBeFocused();
 await expect(panel).toBeHidden();
 await expect(page.getByRole('group',{name:'Active advisory filters'})).toContainText('Work: 2 selected');
 await expect(page.getByRole('table',{name:'Advisories'}).locator('tbody>tr')).toHaveCount(25);
});
