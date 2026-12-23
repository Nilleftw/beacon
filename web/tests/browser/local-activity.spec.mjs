import {expect,test} from '@playwright/test';

test('only visible user input renews the current local session',async({page,baseURL})=>{
 const origin=new URL(baseURL).origin;
 let active=true,reads=0;
 const touches=[];
 await page.clock.install();
 await page.addInitScript(()=>{
  Object.defineProperty(document,'cookie',{get:()=>'__Host-fortiwatch-csrf=synthetic-token'});
 });
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  if(url.pathname==='/auth/session'){
   reads++;
   return route.fulfill({json:{authenticated:active,auth_mode:'local'}});
  }
  if(url.pathname==='/auth/local/activity'){
   touches.push([request.method(),request.headers()['x-csrf-token'],request.postData()]);
   return route.fulfill({status:204});
  }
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
 await account.press('Enter');
 await expect.poll(()=>touches).toEqual([['POST','synthetic-token','{}']]);
 await page.keyboard.press('Escape');
 active=false;
 await page.clock.fastForward(31000);
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
 expect(touches).toHaveLength(1);
});
