import {expect,test} from '@playwright/test';

test.use({timezoneId:'UTC'});
const timestamp='2026-07-14T22:05:06Z';
async function fixture(page){
 await page.clock.setFixedTime(new Date('2026-07-14T23:00:00Z'));
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname,searchParams}=new URL(request.url());
  if(request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false}});
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:false}});
  if(pathname==='/api/audit'){
   const from=searchParams.get('time_from'),to=searchParams.get('time_to');
   return items((!from||Date.parse(timestamp)>=Date.parse(from))&&(!to||Date.parse(timestamp)<=Date.parse(to))?
    [{id:'synthetic-audit',action:'SIGNED_IN',created_at:timestamp}]:[]);
  }
  return items([]);
 });
}
for(const [width,light] of [[1512,false],[390,false],[320,true]])test('regional display is available to viewers at '+width+'px '+(light?'light':'dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await fixture(page);
 await page.goto('/#/settings');
 const main=page.getByRole('main');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
 const entry=main.getByRole('link',{name:'Region settings',exact:true});
 await (width===1512?entry.press('Enter'):entry.click());
 await expect(main.getByRole('heading',{name:'Region settings',exact:true,level:1})).toBeVisible();
 await expect(main.locator('time')).toHaveText('2026-07-14 16:05:06');
 await main.screenshot({path:info.outputPath('defaults.png'),animations:'disabled'});
 const zone=main.getByRole('combobox',{name:'Time zone',exact:true});
 await zone.fill('Stockholm');
 await expect(page.getByRole('option',{name:'Europe/Stockholm',exact:true})).toBeVisible();
 if(width===1512){
  await zone.press('ArrowDown');
  await zone.press('Enter');
 }else await page.getByRole('option',{name:'Europe/Stockholm',exact:true}).click();
 await expect(zone).toHaveValue('Europe/Stockholm');
 await main.getByLabel('Date format',{exact:true}).selectOption('dmy');
 await main.getByLabel('Time format',{exact:true}).selectOption('12');
 await expect(main.locator('time')).toHaveText('14/07/2026 06:05:06 PM');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await main.screenshot({path:info.outputPath('preview.png'),animations:'disabled'});
 const save=main.getByRole('button',{name:'Save preferences'});
 await (width===1512?save.press('Enter'):save.click());
 await expect(main).toContainText('Preferences saved in this browser.');
 await page.goto('/#/system/audit');
 await expect(main).toContainText('Times are displayed in Europe/Stockholm.');
 await expect(main).toContainText('Custom date ranges use the same time zone.');
 await expect(main.getByRole('table',{name:'Audit events'})).toContainText('15/07/2026 12:05:06 AM');
 if(width===1512){
  await main.getByRole('radio',{name:'Custom',exact:true}).press('Space');
  const request=page.waitForRequest(req=>{
   const url=new URL(req.url());
   return url.pathname==='/api/audit'&&url.searchParams.get('time_from')==='2026-07-14T22:00:00.000Z';
  });
  await main.getByLabel('From date',{exact:true}).fill('2026-07-15');
  await request;
  const end=page.waitForRequest(req=>{
   const url=new URL(req.url());
   return url.pathname==='/api/audit'&&url.searchParams.get('time_to')==='2026-07-15T21:59:59.999999Z';
  });
  await main.getByLabel('To date',{exact:true}).fill('2026-07-15');
  await end;
  await expect(main.getByRole('table',{name:'Audit events'})).toContainText('15/07/2026 12:05:06 AM');
 }
 await page.goto('/#/settings/region');
 await page.reload();
 await expect(main.locator('time')).toHaveText('14/07/2026 06:05:06 PM');
 await main.getByRole('button',{name:'Reset to defaults'}).click();
 await expect(main.locator('time')).toHaveText('2026-07-14 16:05:06');
 await expect(main).toContainText('Default preferences restored.');
 if(width===320){
  await zone.fill('New_Salem');
  await page.getByRole('option',{name:'America/North_Dakota/New_Salem',exact:true}).click();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await main.screenshot({path:info.outputPath('long-zone.png'),animations:'disabled'});
 }
});

test.describe('browse time zone choices without clearing the selection',()=>{
 test.use({timezoneId:'Europe/Stockholm'});
 for(const [width,light] of [[1512,false],[390,true]])test('opens the full list and filters only on typing at '+width+'px',async({page},info)=>{
  await page.setViewportSize({width,height:900});
  await fixture(page);
  await page.goto('/#/settings/region');
  const main=page.getByRole('main');
  if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
  const zone=main.getByRole('combobox',{name:'Time zone',exact:true});
  const browser='Browser time zone (Europe/Stockholm)';
  const toggle=main.locator('.cds--combo-box').getByRole('button',{name:'Open',exact:true});
  const option=name=>page.getByRole('option',{name,exact:true});
  const expectFullList=async()=>{
   await expect(zone).toHaveAttribute('aria-expanded','true');
   await expect(option(browser)).toBeVisible();
   await expect(option('Asia/Tokyo')).toBeVisible();
   await expect(option('America/New_York')).toBeVisible();
   await expect(option('UTC')).toBeVisible();
  };
  await expect(zone).toHaveValue(browser);
  await expect(main.getByRole('button',{name:'Save preferences'})).toBeDisabled();
  await (width===1512?zone.press('ArrowDown'):toggle.click());
  await expectFullList();
  await expect(zone).toHaveValue(browser);
  await main.screenshot({path:info.outputPath('browse-default.png'),animations:'disabled'});

  await zone.fill('Tokyo');
  await expect(option('Asia/Tokyo')).toBeVisible();
  await expect(option('America/New_York')).toHaveCount(0);
  await zone.press('Escape');
  await expect(zone).toHaveAttribute('aria-expanded','false');
  await expect(zone).toHaveValue(browser);
  await expect(main.getByRole('button',{name:'Save preferences'})).toBeDisabled();

  await toggle.click();
  await expectFullList();
  await zone.fill('Tokyo');
  await option('Asia/Tokyo').click();
  await expect(zone).toHaveValue('Asia/Tokyo');
  await main.getByRole('button',{name:'Save preferences'}).click();
  await page.reload();
  await expect(zone).toHaveValue('Asia/Tokyo');
  await toggle.click();
  await expectFullList();
  await expect(zone).toHaveValue('Asia/Tokyo');

  await zone.fill('America/New_Y');
  await expect(option('America/New_York')).toBeVisible();
  await expect(option('Asia/Tokyo')).toHaveCount(0);
  await main.getByLabel('Date format',{exact:true}).focus();
  await expect(zone).toHaveAttribute('aria-expanded','false');
  await expect(zone).toHaveValue('Asia/Tokyo');
  await expect(main.getByRole('button',{name:'Save preferences'})).toBeDisabled();
  await zone.press('Alt+ArrowDown');
  await expectFullList();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
});
