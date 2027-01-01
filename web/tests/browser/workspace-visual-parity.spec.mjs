import {expect,test} from '@playwright/test';

const customer='Synthetic customer';
const site='International freight warehouse and operations centre';
const siteCode='SYN01';
const host='synthetic.example.test';
const advisories=[
 {vendor:'fortinet',advisory_id:'FG-IR-26-770',title:'Short advisory',advisory_severity:'HIGH',
  cves:['CVE-2099-12345'],affected_products:['FortiOS'],published_date:'2026-01-01'},
 {vendor:'fortinet',advisory_id:'FG-IR-26-771',title:'Synthetic advisory with '+ 'long release guidance '.repeat(11).trim(),
  advisory_severity:'LOW',cves:['CVE-2099-12346','CVE-2099-12347','CVE-2099-12348'],affected_products:['FortiOS'],published_date:'2026-01-02'},
];
const rowAsset={id:'device',tenant_id:'a',site_id:'a-site',hostname:host,vendor:'fortinet',product:'fortios',model:'FortiGate 90G',version:'7.4.10'};
async function fixture(page,{hasCode=true}={}){
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(request.method()!=='GET')return route.abort();
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'a',name:customer}});
   case '/api/msp/workspaces':return items([{id:'a',name:customer}]);
   case '/api/msp/overview':return items([{workspace_id:'a',workspace:customer,site_id:'a-site',site,site_code:hasCode?siteCode:null,assets:1}]);
   case '/api/sites':return items([{id:'a-site',name:site,site_code:hasCode?siteCode:null}]);
   case '/api/assets':return items([rowAsset]);
   case '/api/advisories':return items(advisories);
   case '/api/msp/advisory-status':return items(advisories.map(row=>({vendor:row.vendor,advisory_id:row.advisory_id,open_decisions:1,completed_assets:0})));
   default:return /^(?:\/api\/|\/auth\/)/.test(url.pathname)?items([]):route.continue();
  }
 });
}
const button=(page,name)=>page.getByRole('button',{name,exact:true});
for(const width of [1512,1065,820,390,320])test('Shell and Carbon row geometry at '+width+'px',async({page},testInfo)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 await fixture(page);
 const logo=page.getByRole('banner').getByRole('img',{name:'Beacon'});
 const comparable=[];
 for(const [path,name,tableName] of [['assets','Inventory','Devices'],['customers','Customers','Customers'],['advisories','Advisories','Advisories']]){
  await page.goto('/#/'+path);
  await expect(page.locator('html')).toHaveClass('cds--g100');
  const title=page.getByRole('heading',{name,exact:true});
  const table=page.getByRole('table',{name:tableName,exact:true});
  await expect(title).toBeVisible();
  await expect(table).toBeVisible();
  // The approved Inventory reference uses multiline XL rows; the other
  // views remain standard LG. Test both Carbon density roles explicitly.
  await expect(table).toHaveClass(path==='assets'?/cds--data-table--xl(?: |$)/:/cds--data-table--lg(?: |$)/);
  const rows=table.locator('tbody > tr');
  const body=path==='advisories'?rows.filter({hasText:'Short advisory'}):rows.first();
  await expect(body).toBeVisible();
  const height=(await body.boundingBox()).height;
  if(path!=='assets')comparable.push(height);
  const image=await logo.boundingBox();
  if(width>=1065){
   const outlineStart=image.x+image.height*10/64; // The unchanged SVG's first painted point.
   const tableStart=(await table.boundingBox()).x;
   const padding=await logo.evaluate(node=>getComputedStyle(node.closest('a')).paddingInlineStart);
   expect(Math.abs(outlineStart-tableStart),JSON.stringify({name,padding,outlineStart,tableStart,image})).toBeLessThan(2);
   if(path==='assets')expect(Math.abs(outlineStart-(await title.boundingBox()).x)).toBeLessThan(2);
  }else{
   const navSwitch=await button(page,'Open navigation').boundingBox();
   expect(image.x).toBeGreaterThanOrEqual(navSwitch.x+navSwitch.width);
  }
  if(path==='advisories'){
   const long=rows.filter({hasText:/Synthetic advisory with/});
   const longHeight=(await long.boundingBox()).height;
   if(width>=1065){
    // Long titles are clamped to two lines on desktop, and the CVE ID now
    // occupies one line even with a multi-CVE count. The row need not grow.
    expect(longHeight).toBeGreaterThanOrEqual(height);
    expect(longHeight).toBeLessThan(10*height);
    await expect(long.locator('.megatable-advisory-title')).toHaveAttribute('title',advisories[1].title);
    await expect(long.locator('.advisory-cve-id')).toHaveText('CVE-2099-12346');
    const geometry=await long.evaluate(row=>{
     const cve=row.querySelector('.advisory-cve-id').getBoundingClientRect();
     const title=row.querySelector('.megatable-advisory-title').getBoundingClientRect();
     const range=document.createRange();range.selectNodeContents(row.querySelector('.advisory-cve-id'));
     return {gap:title.left-range.getBoundingClientRect().right,titleLeft:title.left,cveRight:cve.right};
    });
    expect(geometry.gap).toBeGreaterThanOrEqual(16);

   }else expect(longHeight).toBeGreaterThan(height);
  }
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  if([1512,1065,390,320].includes(width))await page.screenshot({path:testInfo.outputPath(path+'-dark.png'),animations:'disabled'});
  if(path==='assets'&&width>=1065){
   const location=body.locator('[data-table-column="customer"]');
   await expect(location).toContainText(customer);
   await expect(location.getByRole('button',{name:siteCode,exact:true})).toBeVisible();
   expect(await location.evaluate(cell=>{
    const row=cell.closest('tr').getBoundingClientRect();
    const [company,siteId]=cell.querySelector('.customer-site-value').children;
    const first=company.getBoundingClientRect(),second=siteId.getBoundingClientRect();
    return first.top>=row.top&&second.top>=first.bottom&&second.bottom<=row.bottom;
   })).toBe(true);
   // A stacked Customer / Site cell may grow, but the Inventory row
   // remains Carbon XL after changing visible columns.
   expect(height).toBeGreaterThanOrEqual(64);
   await page.getByRole('button',{name:'Columns',exact:true}).press('Enter');
   const columns=page.getByRole('dialog',{name:'Visible columns',exact:true});
   await columns.locator('label').filter({hasText:/^Customer \/ Site$/}).click();
   await button(columns,'Apply columns').press('Enter');
   await expect(location).toHaveCount(0);
   await expect(table).toHaveClass(/cds--data-table--xl(?: |$)/);
   expect((await body.boundingBox()).height).toBe(64);
  }
 }
 if(width>=1065)expect(comparable).toEqual([48,48]);
});
for(const width of [1512,390,320])test('Device site reference is non-navigating and accessible at '+width+'px',async({page},testInfo)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 await fixture(page);
 await page.goto('/#/assets');
 const table=page.getByRole('table',{name:'Devices',exact:true});
 const reference=button(table,siteCode);
 await expect(reference).toBeVisible();
 await expect(table.getByRole('link',{name:siteCode,exact:true})).toHaveCount(0);
 await expect(reference).toHaveCSS('color',await reference.evaluate(node=>getComputedStyle(node.closest('td')).color));
 const mark=await reference.evaluate(node=>{
  const style=getComputedStyle(node);
  return [style.textDecorationStyle,style.borderBottomStyle];
 });
 expect(mark).toContain('dotted');
 const tooltip=page.locator('.cds--definition-tooltip').filter({hasText:site});
 if(width===1512){
  await reference.hover();
  await expect(tooltip).toBeVisible();
  await page.screenshot({path:testInfo.outputPath('site-hover-dark.png'),animations:'disabled'});
  await page.mouse.move(2,2);
  await expect(tooltip).toBeHidden();
 }
 await reference.focus();
 await expect(reference).toBeFocused();
 await expect(tooltip).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath('site-focus-dark.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(tooltip).toBeHidden();
 await expect(reference).toBeFocused();
 await reference.click();
 await expect(page).toHaveURL(/#\/assets$/);
 if(width===1512){
  await button(page,'Light mode').click();
  await expect(page.locator('html')).toHaveClass('cds--white');
  await reference.focus();
  await expect(tooltip).toBeVisible();
  await page.screenshot({path:testInfo.outputPath('site-focus-light.png'),animations:'disabled'});
 }
 await table.getByRole('link',{name:'Open '+host,exact:true}).click();
 await expect(page.getByRole('region',{name:'Assignment',exact:true}).getByRole('link',{name:site,exact:true})).toBeVisible();
});
test('Device site without a Site ID shows a placeholder, not a clickable site name',async({page})=>{
 await fixture(page,{hasCode:false});
 await page.goto('/#/assets');
 const table=page.getByRole('table',{name:'Devices',exact:true});
 const location=table.locator('[data-table-column="customer"]');
 await expect(location).toContainText(customer);
 await expect(location.locator('[aria-label="No site ID"]')).toHaveText('—');
 await expect(location.getByText(site,{exact:true})).toHaveCount(0);
 await expect(table.getByRole('button',{name:site,exact:true})).toHaveCount(0);
 await expect(table.getByRole('link',{name:site,exact:true})).toHaveCount(0);
});

for(const light of [false,true])test('Open column uses the same Carbon arrow and centered text in '+(light?'light':'dark')+' mode',async({page},info)=>{
 await page.setViewportSize({width:1512,height:982});
 await fixture(page);
 const signatures=[];
 for(const [path,name] of [['','Priority advisories'],['advisories','Advisories'],['customers','Customers'],['assets','Devices']]){
  await page.goto('/#/'+path);
  if(light&&!(await page.locator('html').getAttribute('class')).includes('cds--white'))await button(page,'Light mode').click();
  const table=page.getByRole('table',{name,exact:true});
  const header=table.getByRole('columnheader',{name:'Open',exact:true});
  const link=table.locator('tbody td.beacon-open-column a').first();
  await expect(header).toBeVisible();await expect(link).toBeVisible();
  await expect(link).toHaveClass(/cds--btn--ghost/);
  const geometry=await header.evaluate(el=>{
   const label=el.querySelector('.cds--table-header-label');const range=document.createRange();range.selectNodeContents(label);
   const text=range.getBoundingClientRect();const cell=el.getBoundingClientRect();
   return {header:text.x+text.width/2,cell:cell.x+cell.width/2};
  });
  const signature=await link.evaluate(el=>{
   const icon=el.querySelector('svg'),r=icon.getBoundingClientRect(),c=el.closest('td').getBoundingClientRect();
   return {center:r.x+r.width/2-cellCenter(c),width:r.width,height:r.height,fill:getComputedStyle(el).color};
   function cellCenter(c){return c.x+c.width/2;}
  });
  expect(Math.abs(geometry.header-geometry.cell),name).toBeLessThan(1.5);
  expect(Math.abs(signature.center),name).toBeLessThan(1.5);
  signatures.push({...signature,center:0});
  await table.screenshot({path:info.outputPath((path||'overview')+'-open.png'),animations:'disabled'});
 }
 for(const signature of signatures)expect(signature).toEqual(signatures[0]);
});
