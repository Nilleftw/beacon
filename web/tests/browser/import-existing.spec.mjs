import { test, expect } from '@playwright/test';

for(const width of [1512,390,320])test('existing CMDB devices are skipped unless an eligible update is selected at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:844});
 const csv='customer_code,site_name,hostname,vendor,product,version\nLAB,Main,edge.example.test,cisco,asa,9.12(4)67\nLAB,Main,unsafe.example.test,cisco,asa,9.12(4)67\n';
 let committed=null,selected=[];
 await page.route('**/auth/session',r=>r.fulfill({json:{authenticated:true,auth_mode:'local'}}));
 await page.route('**/api/**',r=>{
  const path=new URL(r.request().url()).pathname;
  if(path==='/api/assets/import/capabilities')return r.fulfill({json:{directory:true,single_customer:true}});
  if(path.endsWith('/directory/preview')){
   selected=r.request().postDataJSON().update_existing_rows??[];
   return r.fulfill({json:{rows:[
    {row:2,customer:'Lab',site:'Main',hostname:'edge.example.test',vendor:'cisco',product:'asa',version:'9.12(4)67',
     can_update_existing:true,updating_existing:selected.includes(2),existing_version:'9.12(4)62',issue:selected.includes(2)?null:'DEVICE_ALREADY_EXISTS'},
    {row:3,customer:'Lab',site:'Main',hostname:'unsafe.example.test',vendor:'cisco',product:'asa',version:'9.12(4)67',issue:'DEVICE_ALREADY_EXISTS'}
   ],sha256:'synthetic',review_customers:[],site_proposals:[],customer_proposals:[],template_fields:['customer_code','site_name','hostname','vendor','product','version']}});
  }
  if(path.endsWith('/directory/commit')){
   committed=r.request().postDataJSON();
   return r.fulfill({json:{imported_count:0,updated_count:1}});
  }
  return r.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/assets/import');
 await page.locator('input[type=file]').setInputFiles({name:'existing.csv',mimeType:'text/csv',buffer:Buffer.from(csv)});
 await page.getByRole('button',{name:'Preview CSV',exact:true}).click();
 await expect(page.getByText('Existing device skipped. No duplicate will be created.').first()).toBeVisible();
 await expect(page.getByRole('button',{name:'Import 0 approved devices'})).toBeDisabled();
 await expect(page.getByRole('checkbox',{name:'Update existing device on row 3'})).toHaveCount(0);
 if(width===1512){
  await page.getByRole('button',{name:'CSV fields for row 2',exact:true}).press('Enter');
  await expect(page.getByText('Current installed version: 9.12(4)62')).toBeVisible();
 }
 await page.getByRole('button',{name:'Select all eligible updates'}).click();
 await expect(page.getByRole('button',{name:'Apply 1 approved change'})).toBeEnabled();
 expect(selected).toEqual([2]);
 expect(committed).toBeNull();
 await page.getByRole('button',{name:'Skip all existing devices'}).press('Enter');
 await expect(page.getByRole('button',{name:'Import 0 approved devices'})).toBeDisabled();
 const row=page.getByRole('checkbox',{name:'Update existing device on row 2'});
 await row.press('Space');
 await expect(row).toBeChecked();
 await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('existing-preview.png')});
 await page.getByRole('button',{name:'Apply 1 approved change'}).press('Enter');
 expect(committed.update_existing_rows).toEqual([2]);
 await expect(page.getByText('1 existing device updated. Advisory evaluation is queued.')).toBeVisible();
});

for(const width of [1512,390])test('re-preview keeps only identical existing device updates at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:950});
 const csv='customer_code,site_name,hostname,vendor,product,version\n'+
  'LAB,Main,keep.example.test,fortinet,fortimanager,7.4.9\n'+
  'LAB,Main,change.example.test,fortinet,fortimanager,7.4.9\n'+
  'LAB,Main,new.example.test,fortinet,fortimanager,7.4.9\n';
 let committed=null, guardedCalls=[];
 await page.route('**/auth/session',r=>r.fulfill({json:{authenticated:true,auth_mode:'local'}}));
 await page.route('**/api/**',r=>{
  const path=new URL(r.request().url()).pathname;
  if(path==='/api/assets/import/capabilities')return r.fulfill({json:{directory:true,single_customer:true}});
  if(path.endsWith('/directory/preview')){
   const input=r.request().postDataJSON();
   if(input.retained_update_keys)guardedCalls.push(input.retained_update_keys);
   const rows=['keep','change','new'].map((host,i)=>{
    const row=i+2,existing=i!==2,version=input.edits[row]?.version??'7.4.9';
    const key=(version==='7.4.9'?String(row):'a').repeat(32);
    const approved=existing&&(input.update_existing_rows?.includes(row)===true||
     input.retained_update_keys?.[row]===key);
    return {row,customer:'Lab',customer_code:'LAB',site:'Main',hostname:host+'.example.test',vendor:'fortinet',
     product:'fortimanager',version,issue:existing&&!approved?'DEVICE_ALREADY_EXISTS':null,
     can_update_existing:existing,updating_existing:approved,
     ...(existing?{existing_version:'7.4.8',existing_update_key:key}:{})};
   });
   return r.fulfill({json:{rows,sha256:'reviewed-digest',review_customers:[],site_proposals:[],
    customer_proposals:[],template_fields:['customer_code','site_name','hostname','vendor','product','version']}});
  }
  if(path.endsWith('/directory/commit')){
   committed=r.request().postDataJSON();
   return r.fulfill({json:{imported_count:1,updated_count:1}});
  }
  return r.fulfill({json:{items:[],total:0,has_more:false}});
 });
 const button=name=>page.getByRole('button',{name,exact:true});
 const update=row=>page.getByRole('checkbox',{name:'Update existing device on row '+row});
 await page.goto('/#/assets/import');
 await page.locator('input[type=file]').setInputFiles({name:'review.csv',mimeType:'text/csv',buffer:Buffer.from(csv)});
 await button('Preview CSV').click();
 await expect(page.locator('html')).toHaveClass(/cds--g100/);
 await button('Select all eligible updates').click();
 await expect(update(2)).toBeChecked();
 await expect(update(3)).toBeChecked();
 await button('Edit device fields on row 4').press('Enter');
 await expect(page.getByRole('dialog')).toBeVisible();
 await page.locator('#import-edit-version').fill('7.4.10');
 await button('Update preview').press('Enter');
 await expect.poll(()=>guardedCalls.length).toBe(1);
 await expect(update(2)).toBeChecked();
 await expect(update(3)).toBeChecked();
 await button('Edit device fields on row 3').click();
 await page.locator('#import-edit-version').fill('7.4.10');
 await button('Update preview').click();
 await expect(page.getByText('One existing device update was deselected because its match or values changed.',{exact:false})).toBeVisible();
 await expect(update(2)).toBeChecked();
 await expect(update(3)).not.toBeChecked();
 expect(guardedCalls).toEqual(Array(2).fill({2:'2'.repeat(32),3:'3'.repeat(32)}));
 await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('approval-review.png'),fullPage:true,animations:'disabled'});
 await button('Apply 2 approved changes').press('Enter');
 await expect.poll(()=>committed?.update_existing_rows).toEqual([2]);
 expect(committed).not.toHaveProperty('retained_update_keys');
});
