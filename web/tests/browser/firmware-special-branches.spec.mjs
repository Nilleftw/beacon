import {expect,test} from '@playwright/test';

const notes='https://docs.fortinet.com/document/fortigate/7.4.13/fortios-release-notes';
const build=(version,build,kind)=>({version,build,kind,models:['FG-60F'],source:notes});
const records=[build('7.4.13','2933','standard'),build('7.4.13','0071','special'),build('7.0.6','0072','special')];
const device={id:'fw',hostname:'synthetic.example',vendor:'fortinet',product:'fortios',model:'FG-60F',
 version:'v7.4.13-build0071',tenant_id:'a',site_id:'a'};
for(const width of [1512,320])test('special builds are opt-in without changing installed counts at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.route(/\/(?:api|auth)\//,route=>{
  const u=new URL(route.request().url());
  if(route.request().method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(u.pathname){
   case '/api/fortios-releases':return items(records);
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:'a',name:'Synthetic customer'}]);
   case '/api/assets':return items([device]);
   default:return items([]);
  }
 });
 const table=page.getByRole('table',{name:'Firmware releases',exact:true});
 const filter=page.getByRole('button',{name:'Filter firmware releases',exact:true});
 const sidebar=page.getByRole('complementary',{name:'Firmware releases filters',exact:true});
 const toggle=sidebar.getByRole('checkbox',{name:'Show special branches',exact:true});
 const search=page.getByRole('searchbox',{name:'Search firmware releases',exact:true});
 const rows=table.locator('tbody>tr');
 await page.goto('/#/assets/firmware/Fortinet/FortiOS');
 await expect(toggle).toHaveCount(0);
 await filter.press('Enter');
 await expect(toggle).not.toBeChecked();
 await expect(sidebar.getByRole('radio',{name:'In use',exact:true})).toBeVisible();
 await toggle.focus();
 await page.keyboard.press('Escape');
 await expect(filter).toBeFocused();
 await expect(rows).toHaveCount(1);
 await expect(table.getByRole('link',{name:'Browse FortiOS 7.0 releases',exact:true})).toHaveCount(0);
 if(width===1512)await expect(rows.first().locator('[data-table-column="installed"]')).toHaveText('1');
 else await expect(rows.first().locator('dt').filter({hasText:'Installed devices'}).locator('xpath=following-sibling::dd')).toHaveText('1');
 await table.getByRole('link',{name:'Browse FortiOS 7.4 releases',exact:true}).press('Enter');
 await expect(rows).toHaveCount(1);
 await expect(table).not.toContainText('0071');
 await expect(table).not.toContainText('Inventory only');
 await search.fill('0071');
 await expect(rows).toHaveCount(0);
 await filter.press('Enter');
 if(width===1512)await toggle.press('Space');else await sidebar.getByText('Show special branches',{exact:true}).click();
 await expect(toggle).toBeChecked();
 await toggle.focus();
 await page.keyboard.press('Escape');
 await expect(filter).toBeFocused();
 await expect(rows).toHaveCount(1);
 await expect(table.getByRole('link',{name:'1 installed device using FortiOS 7.4.13 · build 0071',exact:true})).toBeVisible();
 await expect(table.getByRole('link',{name:'Release notes for FortiOS 7.4.13 · build 0071',exact:true})).toHaveAttribute('href',notes);
 await search.fill('');
 await expect(rows).toHaveCount(2);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('special-branches-visible.png'),animations:'disabled'});
 await filter.press('Enter');
 await sidebar.getByRole('button',{name:'Reset filters',exact:true}).click();
 await expect(toggle).not.toBeChecked();
 await expect(rows).toHaveCount(1);
 await toggle.press('Space');
 await expect(rows).toHaveCount(2);
 await page.reload();
 await expect(toggle).toHaveCount(0);
 await expect(rows).toHaveCount(1);
 await page.screenshot({path:info.outputPath('special-branches-hidden.png'),animations:'disabled'});
});

for(const width of [1280,390])test('Firmware catalog and every drilldown use sticky page headers at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:720});
 const records=Array.from({length:34},(_,i)=>build('7.4.'+(i+1),String(2900+i),'standard'));
 await page.route(/\/(?:api|auth)\//,route=>{
  const u=new URL(route.request().url()),items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(u.pathname==='/api/fortios-releases')return items(records);
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  return items([]);
 });
 for(const path of ['/assets/firmware','/assets/firmware/Fortinet','/assets/firmware/Fortinet/FortiOS','/assets/firmware/Fortinet/FortiOS/7.4']){
  await page.goto('/#'+path);
  const region=page.getByRole('region',{name:'Firmware releases table',exact:true});
  await expect(region.locator('thead')).toBeVisible();
  await expect(region).toHaveAttribute('data-page-sticky','true');
  await expect(region.locator('thead')).toHaveCSS('position','sticky');
  expect(await region.evaluate(el=>el.scrollHeight-el.clientHeight)).toBe(0);
  if(path.endsWith('/7.4')){
   await expect.poll(()=>region.locator('tbody>tr').count()).toBeGreaterThan(10);
   await region.evaluate(el=>window.scrollTo(0,el.getBoundingClientRect().top+window.scrollY+250));
   await expect.poll(()=>region.locator('thead').evaluate(el=>el.getBoundingClientRect().top)).toBeCloseTo(48,0);
   await page.screenshot({path:info.outputPath('firmware-sticky.png'),animations:'disabled'});
  }
 }
});
