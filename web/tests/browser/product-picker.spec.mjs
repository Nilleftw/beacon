import {expect,test} from '@playwright/test';
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}

for(const [width,theme,count] of [[1440,'dark',12],[1512,'dark',28],[1512,'light',50],[1065,'dark',28],[390,'light',28],[320,'dark',50],[1512,'dark',1],[1512,'light',2],[1065,'dark',8],[1512,'dark',9],[390,'dark',1],[390,'light',2],[320,'dark',8],[320,'light',0]]){
 test('Product picker '+width+' '+theme+' '+count,async({page},info)=>{
  await page.setViewportSize({width,height:1000});
  await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
  const products=Array.from({length:count},(_,i)=>({
   id:'product-'+i,name:i===0?'FortiOS':i===1?'FortiClient EMS':i===2?'FortiMail':
    i===49||(count===8&&i===7)?'Long'.repeat(22):'Test product '+i,
   catalog:i<2?true:i===48?undefined:false,catalog_kind:i===0?'firmware':i===1?'software':'none',
  }));
  const row={vendor:'fortinet',source_kind:'native',enabled:true,ready:true,retained:10,deployment_available:true,
   products,product_generation:0,selected_products:null,excluded_products:[],product_inventory_counts:Object.fromEntries(products.map((p,i)=>[p.id,i===0?2:i===1?1:0])),excluded_inventory:0,unrecognized_inventory:0};
  const writes=[];
  await page.route(/\/(?:api|auth)\//,route=>{
   const req=route.request(),path=new URL(req.url()).pathname;
   if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   if(path==='/api/context')return route.fulfill({json:{vendor_modules:true}});
   if(path==='/api/vendor-modules')return route.fulfill({json:{items:[row],can_manage:true}});
   if(req.method()==='PUT'&&path==='/api/vendor-modules/fortinet/products'){
    const body=req.postDataJSON();writes.push(body);row.product_generation++;
    row.excluded_products=body.excluded_products??[];
    row.selected_products=body.excluded_products?products.map(p=>p.id).filter(id=>!row.excluded_products.includes(id)):body.products;
    row.excluded_inventory=products.filter(p=>row.selected_products&&!row.selected_products.includes(p.id)).reduce((n,p)=>n+row.product_inventory_counts[p.id],0);
    return route.fulfill({json:row});
   }
   return route.fulfill({json:{items:[],total:0,has_more:false}});
  });
  await page.goto('/#/settings/sources');
  await page.getByRole('button',{name:'Coverage for Fortinet'}).click();
  const panel=page.locator('#vendor-modules-row-fortinet');
  const box=name=>panel.getByRole('checkbox',{name,exact:true});
  const all=box('Select all products'),future=box('Include future products');
  const save=panel.getByRole('button',{name:'Save products'});
  const pressFocused=async(control,key)=>{
   await expect(control).toBeEnabled();
   await control.focus();await expect(control).toBeFocused();
   await page.keyboard.press(key);
  };
  if(!count){
   await expect(panel.getByText('Product list unavailable.')).toBeVisible();
   await expect(save).toHaveCount(0);return;
  }
  await expect(all).toBeChecked();await expect(future).toBeChecked();
  const os=box('FortiOS, Catalog supported');
  await expect(os).toBeChecked();await expect(os).toBeEnabled();
  await page.evaluate(()=>document.fonts.ready);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await panel.screenshot({path:info.outputPath('products.png'),animations:'disabled'});
  if(ace&&width===1512&&theme==='dark'&&count===1){const report=await ace.scan(page,'product-compact');await fs.writeFile(info.outputPath('product-compact.json'),JSON.stringify(report));console.log('ACE product-compact',JSON.stringify(report.summary.counts));expect(report.summary.counts.violation).toBe(0);}
  const grid=panel.getByRole('group',{name:/Product selection/});
  await expect(grid.getByRole('checkbox')).toHaveCount(count);
  await expect(grid.getByRole('group',{name:'In use',exact:true})).toHaveCount(count>2?1:0);
  await expect(grid.getByRole('group',{name:'Other products',exact:true})).toHaveCount(count>2?1:0);
  if(count<=8){
   await expect(panel.getByRole('searchbox',{name:'Search products'})).toHaveCount(0);
   const summary=await panel.getByRole('status',{name:'Product selection summary'}).boundingBox();
   const allBox=await all.locator('..').boundingBox();
   const firstProduct=await grid.getByRole('checkbox').first().locator('..').boundingBox();
   const futureBox=await future.locator('..').boundingBox();
   // The controls belong to the same aligned form column as the count and product list.
   expect(Math.abs(allBox.x-summary.x)).toBeLessThanOrEqual(1);
   expect(Math.abs(firstProduct.x-summary.x)).toBeLessThanOrEqual(1);
   expect(allBox.y).toBeGreaterThanOrEqual(summary.y+summary.height);
   if(futureBox.y<allBox.y+allBox.height){
    const gap=await panel.locator('.product-selection-controls').evaluate(el=>parseFloat(getComputedStyle(el).columnGap));
    const label=await panel.getByText('Select all products',{exact:true}).boundingBox();
    expect(Math.abs(futureBox.x-(allBox.x+allBox.width)-gap)).toBeLessThanOrEqual(1);
    expect(futureBox.x-(label.x+label.width)).toBeLessThanOrEqual(gap+2);
   }else expect(Math.abs(futureBox.x-allBox.x)).toBeLessThanOrEqual(1);
   // Keyboard order follows the visible reading order even without Search.
   await all.focus();await all.press('Tab');await expect(future).toBeFocused();
   await future.press('Tab');await expect(grid.getByRole('checkbox').first()).toBeFocused();
  }
  if(count===28){
   const metrics=await grid.locator('label').evaluateAll(labels=>labels.map(l=>{
    const r=l.getBoundingClientRect();
    return [r.height,l.querySelector('.cds--checkbox-label-text span').getBoundingClientRect().top-r.top];
   }));
   expect(new Set(metrics.map(m=>m[0]))).toEqual(new Set([20]));
   expect(new Set(metrics.map(m=>m[1])).size).toBe(1);
  }
  await pressFocused(os,'Space');await expect(os).not.toBeChecked();
  if(count===1){
   await expect(save).toBeDisabled();await expect(panel.getByRole('alert')).toContainText('pause the vendor');
   if(ace&&width===390){const report=await ace.scan(page,'product-compact-warning');await fs.writeFile(info.outputPath('product-compact-warning.json'),JSON.stringify(report));console.log('ACE product-compact-warning',JSON.stringify(report.summary.counts));expect(report.summary.counts.violation).toBe(0);}
   await pressFocused(panel.getByRole('button',{name:'Include products in use'}),'Enter');
   await expect(panel.locator('.product-selection-list')).toBeFocused();
   await expect(os).toBeChecked();expect(writes).toEqual([]);return;
  }
  await expect(all).toBeChecked({indeterminate:true});
  await expect(future).toBeChecked();
  if(count<=8){
   await panel.getByRole('button',{name:'Include products in use'}).click();
   // The notification restores focus on the next animation frame.
   await expect(panel.locator('.product-selection-list')).toBeFocused();
   await expect(os).toBeChecked();await expect(all).toBeChecked();
   expect(writes).toEqual([]);
   await pressFocused(os,'Space');await expect(os).not.toBeChecked();
   await pressFocused(save,'Enter');await expect(panel.getByText('Product selection saved.')).toBeVisible();
   expect(writes).toEqual([{products:null,excluded_products:['product-0']}]);
   await page.reload();await page.getByRole('button',{name:'Coverage for Fortinet'}).click();
   await expect(os).not.toBeChecked();
   await pressFocused(future,'Space');await expect(future).not.toBeChecked();
   await panel.getByText('Select all products',{exact:true}).click();await expect(all).toBeChecked();await save.click();
   expect(writes[1]).toEqual({products:products.sort((a,b)=>a.name.localeCompare(b.name,'en')).map(p=>p.id)});
   return;
  }
  const search=panel.getByRole('searchbox',{name:'Search products'});
  const position=()=>save.evaluate(el=>el.getBoundingClientRect().top+window.scrollY);
  const initialPosition=await position();
  const sbox=await search.boundingBox(),allBox=await all.locator('..').boundingBox();
  const summaryBox=await panel.getByRole('status',{name:'Product selection summary'}).boundingBox();
  const saveBox=await save.boundingBox();
  const firstProduct=await grid.getByRole('checkbox').first().locator('..').boundingBox();
  expect(Math.abs(allBox.x-summaryBox.x)).toBeLessThanOrEqual(1);
  expect(Math.abs(firstProduct.x-summaryBox.x)).toBeLessThanOrEqual(1);
  expect(allBox.y).toBeGreaterThanOrEqual(sbox.y+sbox.height);
  expect(Math.abs((saveBox.x+saveBox.width)-(sbox.x+sbox.width))).toBeLessThanOrEqual(1);
  if(width>=1065){
   const futureBox=await future.locator('..').boundingBox();
   const secondProduct=await grid.getByRole('checkbox').nth(1).locator('..').boundingBox();
   expect(Math.abs(futureBox.x-secondProduct.x)).toBeLessThanOrEqual(1);
   expect(sbox.x).toBeGreaterThan(futureBox.x);
  }
  await search.fill('mail');await search.press('Enter');
  await expect(grid.getByRole('checkbox')).toHaveCount(1);
  await expect(box('FortiMail, Advisories only')).toBeChecked();
  await expect(os).toHaveCount(0);
  if(width>=1065)expect(await position()).toBe(initialPosition);
  await panel.screenshot({path:info.outputPath('find-products.png'),animations:'disabled'});
  if(ace&&width===1512&&theme==='dark'){const report=await ace.scan(page,'product-find');await fs.writeFile(info.outputPath('product-find.json'),JSON.stringify(report));console.log('ACE product-find',JSON.stringify(report.summary.counts));expect(report.summary.counts.violation).toBe(0);}
  await expect(panel.getByRole('status',{name:'Product selection summary'})).toContainText((count-1)+' of '+count+' selected | 1 match');
  await search.fill('no match');
  await expect(panel.getByRole('status',{name:'Product selection summary'})).toContainText('0 matches');
  await expect(grid.getByRole('checkbox')).toHaveCount(0);
  await expect(panel.getByText('No matching products',{exact:true})).toBeVisible();
  if(width>=1065)expect(await position()).toBe(initialPosition);
  await panel.screenshot({path:info.outputPath('no-match.png'),animations:'disabled'});
  // The contextual action includes hidden, in-use products across the complete set.
  await pressFocused(panel.getByRole('button',{name:'Include products in use',exact:true}),'Enter');
  await expect(search).toBeFocused();
  await expect(search).toHaveValue('');
  await expect(os).toBeChecked();await expect(all).toBeChecked();
  await expect(future).toBeChecked();expect(writes).toEqual([]);
  await pressFocused(os,'Space');await expect(os).not.toBeChecked();
  expect(writes).toEqual([]);
  await pressFocused(save,'Enter');
  await expect(panel.getByText('Product selection saved.')).toBeVisible();
  expect(writes).toEqual([{products:null,excluded_products:['product-0']}]);
  await page.reload();await page.getByRole('button',{name:'Coverage for Fortinet'}).click();
  await expect(os).not.toBeChecked();await expect(future).toBeChecked();
  await pressFocused(future,'Space');await search.fill('Forti');
  const bulk=box('Select all products');
  await pressFocused(bulk,'Space');await expect(bulk).toBeChecked();
  await expect(future).not.toBeChecked();await pressFocused(bulk,'Space');
  await expect(save).toBeDisabled();await pressFocused(bulk,'Space');await save.click();
  await expect(panel.getByText('Product selection saved.')).toBeVisible();
  expect(writes[1]).toEqual({products:products.sort((a,b)=>a.name.localeCompare(b.name,'en')).map(p=>p.id)});
  await expect(future).not.toBeChecked();
 });
}
