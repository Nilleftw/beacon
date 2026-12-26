import {expect,test} from '@playwright/test';

async function fixture(page,operator,emergency=false){
 let policy={failed_attempts:5,initial_seconds:60,maximum_minutes:15};
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',can_manage_accounts:operator,can_manage_security:operator||emergency}});
  if(path==='/api/settings/security'){
   expect(operator||emergency).toBe(true);
   if(request.method()==='PUT'){
    policy=request.postDataJSON();
    expect(policy).toEqual({failed_attempts:3,initial_seconds:90,maximum_minutes:10});
   }
   return route.fulfill({json:policy});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
}

for(const width of [1440,390,320])test('Local password protection at '+width+'px',async({page})=>{
 await page.setViewportSize({width,height:900});
 await fixture(page,true);
 await page.goto('/#/settings');
 await page.getByRole('link',{name:'Security',exact:true}).press('Enter');
 const attempts=page.getByLabel('Failed attempts',{exact:true});
 const save=page.getByRole('button',{name:'Save changes'});
 await expect(attempts).toHaveValue('5');
 await attempts.fill('2');
 await expect(save).toBeDisabled();
 await attempts.fill('3');
 await attempts.press('Tab');
 const initial=page.getByLabel('Initial lockout (seconds)');
 await expect(initial).toBeFocused();
 await initial.fill('90');
 const maximum=page.getByLabel('Maximum lockout (minutes)');
 await maximum.fill('1');
 await expect(save).toBeDisabled();
 await maximum.fill('10');
 await save.click();
 await expect(page.getByText('Security settings saved.')).toBeVisible();
 await page.reload();
 await expect(attempts).toHaveValue('3');
 await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

test('Viewer cannot open local password policy',async({page})=>{
 await fixture(page,false);
 await page.goto('/#/settings');
 await expect(page.getByRole('heading',{name:'Integrations',exact:true})).toBeVisible();
 await expect(page.getByRole('link',{name:'Security',exact:true})).toHaveCount(0);
 await page.goto('/#/settings/security');
 await expect(page.getByText('Only Operators can manage security settings.')).toBeVisible();
});

test('Local password protection for the emergency Operator without account management',async({page})=>{
 await fixture(page,false,true);
 await page.goto('/#/settings');
 await page.getByRole('link',{name:'Security',exact:true}).click();
 await expect(page.getByLabel('Failed attempts',{exact:true})).toHaveValue('5');
 await expect(page.getByRole('link',{name:'Users & roles',exact:true})).toHaveCount(0);
});
