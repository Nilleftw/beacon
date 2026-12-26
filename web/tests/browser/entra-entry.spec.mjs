import {expect,test} from '@playwright/test';

async function checkLogo(page,logo,kind,theme) {
 const base='/brand/beacon-';
 await expect(logo).toHaveAttribute('src',base+kind+'-on-'+theme+'.svg');
 await expect.poll(()=>logo.evaluate(img=>[img.complete,img.naturalWidth,img.naturalHeight])).toEqual(
  [true,kind==='wordmark'?290:64,64]);
 const box=await logo.boundingBox();
 expect(Math.abs(box.width/box.height-(kind==='wordmark'?290/64:1))).toBeLessThan(0.01);
 for(const rel of ['icon','apple-touch-icon']){
  const href=base+'mark-on-'+theme+'.svg';
  await expect(page.locator('link[rel="'+rel+'"]')).toHaveAttribute('href',href);
 }
 await expect(page.locator('meta[name="application-name"]')).toHaveAttribute('content','Beacon');
}

for(const width of [1512,390,320])test('Hybrid sign-in puts the local form before Microsoft at '+width+'px',async({page},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 await page.route('**/auth/session',route=>route.fulfill({json:{authenticated:false,auth_mode:'entra',local_available:true}}));
 await page.route('**/auth/login',route=>route.fulfill({body:'Synthetic Entra redirect'}));
 await page.route('**/auth/local/login',route=>route.fulfill({status:401,json:{}}));
 await page.goto('/');
 await expect(page).toHaveTitle('Beacon');
 const branding=page.getByRole('heading',{name:'Beacon',exact:true});
 await expect(branding).toBeVisible();
 const logo=branding.getByRole('img',{name:'Beacon',exact:true});
 await checkLogo(page,logo,'wordmark','dark');
 const username=page.getByLabel('Username',{exact:true});
 const password=page.getByLabel('Password',{exact:true});
 const local=page.getByRole('button',{name:'Sign in',exact:true});
 const microsoft=page.getByRole('link',{name:'Sign in with Microsoft',exact:true});
 await expect(username).toBeVisible();
 await expect(password).toBeVisible();
 await expect(local).toBeVisible();
 await expect(microsoft).toBeVisible();
 await expect(microsoft).toHaveAttribute('href','/auth/login');
 expect((await microsoft.boundingBox()).y).toBeGreaterThan((await local.boundingBox()).y);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
 await page.screenshot({path:info.outputPath('hybrid-entry.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await checkLogo(page,logo,'wordmark','light');
 await page.screenshot({path:info.outputPath('hybrid-entry-light.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Dark mode',exact:true}).press('Enter');
 await checkLogo(page,logo,'wordmark','dark');
 await username.fill('synthetic-operator');
 await password.fill('synthetic-test-password');
 const localRequest=page.waitForRequest(request=>new URL(request.url()).pathname==='/auth/local/login');
 if(width===1512)await password.press('Enter');else await local.click();
 expect((await localRequest).postDataJSON()).toEqual({username:'synthetic-operator',password:'synthetic-test-password'});
 await expect(page.getByText('Sign-in failed. Check your username and password.')).toBeVisible();
 if(width===1512){
  await local.focus();
  await page.keyboard.press('Tab');
  await expect(microsoft).toBeFocused();
  await page.keyboard.press('Enter');
 }else await microsoft.click();
 await expect(page.getByText('Synthetic Entra redirect')).toBeVisible();
});

for(const width of [1512,390,320])test('Hybrid mode shows a fresh Microsoft failure once at '+width+'px',async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.route('**/auth/session',route=>route.fulfill({json:{authenticated:false,auth_mode:'entra',local_available:true}}));
 await page.route('**/auth/login',route=>route.fulfill({status:303,headers:{location:'/?microsoft=unavailable'}}));
 await page.goto('/?area=servers&keep=other&microsoft=unavailable#/assets');
 const warning=page.getByText('Microsoft sign-in is unavailable. Try again later.');
 await expect(warning).toBeVisible();
 await expect(page).toHaveURL(/\?area=servers&keep=other#\/assets$/);
 await expect(page.getByLabel('Username',{exact:true})).toBeVisible();
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
 await page.screenshot({path:info.outputPath('microsoft-failure.png'),animations:'disabled'});
 await page.reload();
 await expect(page.getByRole('link',{name:'Sign in with Microsoft'})).toBeVisible();
 await expect(warning).toHaveCount(0);
 await page.screenshot({path:info.outputPath('microsoft-after-reload.png'),animations:'disabled'});
 const microsoft=page.getByRole('link',{name:'Sign in with Microsoft'});
 if(width===1512)await microsoft.press('Enter');else await microsoft.click();
 await expect(warning).toBeVisible();
 await expect(page).not.toHaveURL(/microsoft=unavailable/);
});

test('Microsoft-only Entra mode does not offer a local form',async({page})=>{
 await page.route('**/auth/session',route=>route.fulfill({json:{authenticated:false,auth_mode:'entra',local_available:false}}));
 await page.goto('/');
 await expect(page).toHaveTitle('Beacon');
 await expect(page.getByRole('heading',{name:'Beacon',exact:true})).toBeVisible();
 await expect(page.getByRole('link',{name:'Sign in with Microsoft',exact:true})).toBeVisible();
 await expect(page.getByLabel('Username',{exact:true})).toHaveCount(0);
 await expect(page.getByLabel('Password',{exact:true})).toHaveCount(0);
});

test('Local mode keeps the username and password sign-in',async({page})=>{
 await page.route('**/auth/session',route=>route.fulfill({json:{authenticated:false,auth_mode:'local'}}));
 await page.goto('/');
 await expect(page).toHaveTitle('Beacon');
 await expect(page.getByRole('heading',{name:'Beacon',exact:true})).toBeVisible();
 await expect(page.getByLabel('Username',{exact:true})).toBeVisible();
 await expect(page.getByLabel('Password',{exact:true})).toBeVisible();
 await expect(page.getByRole('link',{name:'Sign in with Microsoft'})).toHaveCount(0);
});


for(const width of [1512,390,320])test('Signed-in Beacon name and navigation at '+width+'px',async({page},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 await page.route('**/auth/session',route=>route.fulfill({json:{authenticated:true,auth_mode:'local',
  username:'synthetic-operator',can_manage_accounts:true}}));
 await page.route('**/auth/local/activity',route=>route.fulfill({status:204}));
 await page.route('**/api/**',route=>route.fulfill({json:{items:[],has_more:false}}));
 await page.goto('/');
 await expect(page).toHaveTitle('Beacon');
 const header=page.getByRole('banner',{name:'Beacon'});
 const brand=header.getByRole('link',{name:'Beacon',exact:true});
 const logo=brand.getByRole('img',{name:'Beacon',exact:true});
 const kind=width===1512?'wordmark':'mark';
 await expect(brand).toBeVisible();
 await checkLogo(page,logo,kind,'dark');
 await brand.press('Enter');
 await page.getByRole('button',{name:'Light mode',exact:true}).press('Enter');
 await checkLogo(page,logo,kind,'light');
 await page.screenshot({path:info.outputPath('workspace-light.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Dark mode',exact:true}).click();
 await checkLogo(page,logo,kind,'dark');
 await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('workspace.png'),animations:'disabled'});
 const nav=page.locator('[aria-label="Beacon navigation"]');
 if(width!==1512){
  const button=page.getByRole('button',{name:'Open navigation'});
  if(width===390)await button.press('Enter');else await button.click();
  await expect(page.getByRole('button',{name:'Close navigation'})).toHaveAttribute('aria-expanded','true');
 }
 await expect(nav.getByText('Overview',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('workspace-navigation.png'),animations:'disabled'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
});
