import {expect,test} from '@playwright/test';
import {readFileSync} from 'node:fs';

const metadata={running_version:'9.8.7',running_build_revision:'a1b2c3d4e5'.repeat(4),interactive_demo:false};
const links=[
 ['Project repository','https://github.com/Nilleftw/beacon','Projektets källkod'],
 ['Documentation','https://github.com/Nilleftw/beacon/blob/main/docs/DOCUMENTATION.md','Dokumentation'],
 ['Release notes','https://github.com/Nilleftw/beacon/releases','Versionsinformation'],
 ['Report an issue','https://github.com/Nilleftw/beacon/issues','Rapportera ett problem'],
];
async function fixture(page,baseURL,{authenticated=true,about=metadata}={}){
 const origin=new URL(baseURL).origin;
 let aboutCalls=0,broken=false;
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin||request.method()!=='GET')return route.abort();
  if(url.pathname==='/auth/session')return route.fulfill({json:{authenticated,auth_mode:'local',username:'synthetic-reader',restricted_features:true,feature_permissions:['advisories_read']}});
  if(url.pathname==='/api/about'){
   aboutCalls++;
   return broken?route.fulfill({status:403,json:{error:{code:'TENANT_ACCESS_DENIED'}}}):route.fulfill({json:about});
  }
  if(/^\/(api|auth)\//.test(url.pathname))return route.fulfill({json:{items:[],has_more:false}});
  return route.continue();
 });
 return {calls:()=>aboutCalls,setBroken:value=>broken=value};
}
for(const width of [1512,1065,390,320])test('About and bilingual Help at '+width,async({page,baseURL,request},info)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 const api=await fixture(page,baseURL);
 await page.goto('/#/help/general');
 const article=page.locator('article'),nav=article.getByRole('navigation',{name:'Help guides'});
 await expect(article).toHaveAttribute('lang','en');
 for(const [name,href] of links)await expect(article.getByRole('link',{name,exact:true})).toHaveAttribute('href',href);
 expect(api.calls()).toBe(0);
 if(width===1512)await article.getByRole('link',{name:'View version and license details'}).press('Enter');
 else await nav.getByRole('link',{name:'About',exact:true}).click();
 await expect(nav.getByRole('link',{name:'About',exact:true})).toHaveAttribute('aria-current','page');
 await expect(article.getByText(metadata.running_version,{exact:true})).toBeVisible();
 await expect(article.getByText(metadata.running_build_revision,{exact:true})).toBeVisible();
 await expect(article.getByText('Installed version',{exact:true})).toBeVisible();
 await expect(article.getByRole('heading',{name:'About Beacon',level:1})).toBeVisible();
 for(const [name,href] of links)await expect(article.getByRole('link',{name,exact:true})).toHaveAttribute('href',href);
 await expect(page.locator('#main-content')).toBeFocused();
 expect(await page.evaluate(()=>window.scrollY)).toBe(0);
 expect(api.calls()).toBe(1);
 await expect(article.getByText('Interactive demo with fictional data.',{exact:false})).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.evaluate(()=>document.fonts.ready);
 await page.screenshot({path:info.outputPath('about-dark.png'),fullPage:true,animations:'disabled'});
 await expect(article.getByRole('link',{name:'Project repository',exact:true})).toHaveAttribute('href',links[0][1]);
 const legal=[
  ['Apache License 2.0','LICENSE','../../../LICENSE'],
  ['Copyright and attribution (NOTICE)','NOTICE','../../../NOTICE'],
  ['Frontend third-party notices','licenses/WEB-THIRD-PARTY-NOTICES.txt','../../../frontend/public/licenses/WEB-THIRD-PARTY-NOTICES.txt'],
  ['IBM Plex font license','licenses/IBM-Plex-OFL.txt','../../../frontend/public/licenses/IBM-Plex-OFL.txt'],
  ['Icon license','licenses/icons-Apache-2.0.txt','../../../frontend/public/licenses/icons-Apache-2.0.txt'],
 ];
 for(const [name,path,source] of legal){
  await expect(article.getByRole('link',{name,exact:true})).toHaveAttribute('href','/'+path);
  const served=await request.get('/'+path);
  expect(served.status()).toBe(200);
  expect(await served.body()).toEqual(readFileSync(new URL(source,import.meta.url)));
 }
 await article.getByRole('combobox',{name:'Language',exact:true}).selectOption('sv');
 await expect(article).toHaveAttribute('lang','sv');
 await expect(article.getByRole('heading',{name:'Om Beacon',exact:true})).toBeVisible();
 await expect(article.getByText('Installerad version',{exact:true})).toBeVisible();
 for(const [,href,name] of links)await expect(article.getByRole('link',{name,exact:true})).toHaveAttribute('href',href);
 expect(api.calls()).toBe(1);
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await page.screenshot({path:info.outputPath('about-light-sv.png'),fullPage:true,animations:'disabled'});
 await article.getByRole('navigation',{name:'Hjälpguider'}).getByRole('link',{name:'Allmänt',exact:true}).press('Enter');
 for(const [,href,name] of links)await expect(article.getByRole('link',{name,exact:true})).toHaveAttribute('href',href);
 await article.getByRole('link',{name:'Visa version och licens'}).click();
 await expect(page).toHaveURL(/#\/help\/about$/);
 await expect(article.getByText(metadata.running_build_revision,{exact:true})).toBeVisible();
 await page.reload();
 await expect(article.getByText(metadata.running_version,{exact:true})).toBeVisible();
 await expect(article.getByRole('combobox',{name:'Språk',exact:true})).toHaveValue('sv');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
test('unrecorded metadata and failed reads never invent a version',async({page,baseURL})=>{
 const api=await fixture(page,baseURL,{about:{running_version:null,running_build_revision:null,interactive_demo:false}});
 api.setBroken(true);
 await page.goto('/#/help/about');
 await expect(page.getByText('Could not load version information.',{exact:true})).toBeVisible();
 api.setBroken(false);
 await page.getByRole('button',{name:'Retry',exact:true}).press('Enter');
 await expect(page.getByText('Not recorded',{exact:true})).toHaveCount(2);
 await expect(page.getByRole('link',{name:'Apache License 2.0'})).toBeVisible();
});
test('signed-out account cannot reach About or read metadata',async({page,baseURL})=>{
 const api=await fixture(page,baseURL,{authenticated:false});
 await page.goto('/#/help/about');
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
 await expect(page.getByRole('heading',{name:'About Beacon',exact:true})).toHaveCount(0);
 expect(api.calls()).toBe(0);
});

for(const width of [1512,1065,390,320])test('About directly reachable from the account menu at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 const api=await fixture(page,baseURL);
 await page.goto('/#/help/general');
 const account=page.getByRole('button',{name:'Account: synthetic-reader',exact:true});
 await account.press('Enter');
 const menu=page.getByRole('region',{name:'Account',exact:true});
 const about=menu.getByRole('button',{name:'About Beacon',exact:true});
 await expect(about).toBeVisible();
 await page.screenshot({path:info.outputPath('account-about.png'),animations:'disabled'});
 await about.press('Enter');
 await expect(menu).toHaveCount(0);
 await expect(page.getByRole('heading',{name:'About Beacon',level:1})).toBeVisible();
 await expect(page.getByText(metadata.running_version,{exact:true})).toBeVisible();
 await expect(page.locator('#main-content')).toBeFocused();
 expect(api.calls()).toBe(1);
 await page.getByRole('link',{name:'Back to Help',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Help',level:1})).toBeVisible();
 await account.click();
 await menu.getByRole('button',{name:'About Beacon',exact:true}).click();
 await expect(page.getByRole('heading',{name:'About Beacon',level:1})).toBeVisible();
 await account.press('Enter');
 await menu.getByRole('button',{name:'About Beacon',exact:true}).press('Enter');
 await expect(page.locator('#main-content')).toBeFocused();
});
