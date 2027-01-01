import {expect,test} from '@playwright/test';

async function fixture(page,{admin,available=true}){
 const forbidden=[];
 await page.route(/\/(?:auth|api)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',username:'synthetic.user',can_manage_accounts:admin,
   api_tokens_available:available,restricted_features:!admin,feature_permissions:['advisories_read','devices_read']}});
  if(/\/api-(tokens|access)(?:\/|$)/.test(path)||(!admin&&path==='/api/system/accounts')){forbidden.push(path);return route.fulfill({status:403,json:{}});}
  if(path==='/api/system/accounts')return route.fulfill({json:{items:[{id:'member',username:'lab-account',status:'Active',roles:['viewer'],api_access:true}],has_more:false}});
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 return forbidden;
}

for(const width of [1440,390,320])test('deferred API entry points and deep links are absent at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const forbidden=await fixture(page,{admin:true});
 await page.goto('/#/account/api-tokens');
 await expect(page).toHaveURL(/#\/settings$/);
 await expect(page.getByRole('heading',{name:'Settings',exact:true})).toBeVisible();
 const account=page.getByRole('button',{name:'Account: synthetic.user'});
 await account.press('Enter');
 await expect(page.getByRole('button',{name:'API tokens',exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Notification settings',exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('account-menu.png'),animations:'disabled'});
 await page.goto('/#/system/users/api-tokens/member');
 await expect(page).toHaveURL(/#\/system\/users$/);
 await expect(page.getByRole('heading',{name:'Users & roles',exact:true})).toBeVisible();
 const menu=page.getByRole('button',{name:'Actions for lab-account'});
 if(width<600)await menu.click();else await menu.press('Enter');
 await expect(page.getByRole('menuitem',{name:'Assign roles',exact:true})).toBeVisible();
 await expect(page.getByRole('menuitem',{name:'API tokens',exact:true})).toHaveCount(0);
 await expect(page.getByRole('menuitem',{name:'API access',exact:true})).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('account-actions.png'),animations:'disabled'});
 expect(forbidden).toEqual([]);
});

test('restricted users never load token or account data from old deep links',async({page})=>{
 const forbidden=await fixture(page,{admin:false});
 for(const route of ['/#/account/api-tokens','/#/system/users/api-tokens/member']){
  await page.goto(route);
  await expect(page).toHaveURL(/#\/advisories$/);
  await expect(page.getByRole('heading',{name:'Advisories',exact:true})).toBeVisible();
 }
 expect(forbidden).toEqual([]);
});
