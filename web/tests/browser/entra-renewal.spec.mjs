import {expect,test} from '@playwright/test';

for(const changed of [false,true])test('only trusted visible input renews; role change '+changed,async({page,baseURL})=>{
 const origin=new URL(baseURL).origin;
 let role='admin',reads=0;
 const touches=[];
 await page.clock.install();
 await page.addInitScript(()=>Object.defineProperty(document,'cookie',{get:()=>'__Host-fortiwatch-csrf=synthetic-token'}));
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  if(url.pathname==='/auth/session'){
   reads++;
   return route.fulfill({json:{authenticated:true,auth_mode:'entra',renewable:true,entra_role:role,
    username:'viewer@example.test',can_manage_accounts:role==='admin',can_manage_sso:role==='admin'}});
  }
  if(url.pathname==='/auth/entra/activity'){
   touches.push([request.method(),request.headers()['x-csrf-token'],request.postData()]);
   if(changed){role='viewer';return route.fulfill({json:{role_changed:true}});}
   return route.fulfill({status:204});
  }
  if(url.pathname==='/auth/local/activity')throw Error('Entra must not renew local sessions');
  if(url.pathname.startsWith('/api/'))return route.fulfill({json:{items:[],has_more:false,total:0}});
  return route.continue();
 });
 await page.goto('/#/assets');
 const account=page.getByRole('button',{name:/^Account(?::|$)/});
 await expect(account).toBeVisible();
 await page.clock.fastForward(61000);
 await expect.poll(()=>reads).toBeGreaterThan(1);
 await page.evaluate(()=>window.dispatchEvent(new KeyboardEvent('keydown',{key:'a'})));
 await page.evaluate(()=>Object.defineProperty(document,'hidden',{value:true,configurable:true}));
 await page.keyboard.press('Tab');
 await page.evaluate(()=>delete document.hidden);
 expect(touches).toEqual([]);
 const before=reads;
 await account.press('Enter');
 await expect.poll(()=>touches).toEqual([['POST','synthetic-token','{}']]);
 if(changed)await expect.poll(()=>reads).toBeGreaterThan(before);
 else {expect(reads).toBe(before);await expect(account).toHaveAttribute('aria-expanded','true');}
 await expect(page).toHaveURL(/#\/assets$/);
 await expect(account).toBeVisible();
 expect(touches).toHaveLength(1);
});

for(const width of [1440,390])test('revalidation and fixed sign-in fallback at '+width,async({page,baseURL},info)=>{
 const origin=new URL(baseURL).origin;
 let active=false,need=false;
 await page.setViewportSize({width,height:900});
 await page.addInitScript(()=>Object.defineProperty(document,'cookie',{get:()=>'__Host-fortiwatch-csrf=synthetic-token'}));
 await page.route('**/*',route=>{
  const url=new URL(route.request().url());
  if(url.origin!==origin)return route.abort();
  if(url.pathname==='/auth/session')return route.fulfill({json:active?
   {authenticated:true,auth_mode:'entra',renewable:true,entra_role:'viewer'}:
   {authenticated:false,auth_mode:'entra',local_available:true,renewal_required:need}});
  if(url.pathname==='/auth/entra/activity'){active=true;return route.fulfill({status:204});}
  if(url.pathname.startsWith('/api/'))return route.fulfill({json:{items:[],has_more:false,total:0}});
  return route.continue();
 });
 await page.goto('/?microsoft=renewal-unavailable#/');
 await expect(page.getByText('Microsoft could not authorize session renewal.',{exact:false})).toBeVisible();
 await expect(page.getByRole('link',{name:'Sign in without renewal'})).toHaveAttribute('href','/auth/login?renewal=off');
 await expect(page).not.toHaveURL(/microsoft=renewal-unavailable/);
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('fixed-fallback.png'),animations:'disabled'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.reload();
 await expect(page.getByRole('link',{name:'Sign in with Microsoft'})).toBeVisible();
 await expect(page.getByRole('link',{name:'Sign in without renewal'})).toHaveCount(0);
 need=true;
 await page.goto('/#/assets');
 await page.reload(); // The consumed error query means this hash navigation does not reload the document.
 await expect(page.getByRole('button',{name:'Continue session'})).toBeVisible();
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toHaveClass(/cds--btn--tertiary/);
 await expect(page.getByRole('button',{name:'Continue session'})).toHaveClass(/cds--btn--primary/);
 await page.screenshot({path:info.outputPath('renewal-required.png'),animations:'disabled'});
 if(width===1440)await page.getByRole('button',{name:'Continue session'}).press('Enter');
 else await page.getByRole('button',{name:'Continue session'}).click();
 await expect(page.getByRole('button',{name:/^Account(?::|$)/})).toBeVisible();
 await expect(page).toHaveURL(/#\/assets$/);
});
