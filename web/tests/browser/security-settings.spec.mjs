import {expect,test} from '@playwright/test';

async function fixture(page,operator,emergency=false){
 let policy={failed_attempts:5,initial_seconds:60,maximum_minutes:15};
 const writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',can_manage_accounts:operator,can_manage_security:operator||emergency}});
  if(path==='/api/settings/session-policy'){expect(operator||emergency).toBe(true);return route.fulfill({json:{idle_minutes:30,maximum_minutes:480,effective_idle_minutes:30,effective_maximum_minutes:480,deployment_maximum_minutes:null}});}
  if(path==='/api/settings/security'){
   expect(operator||emergency).toBe(true);
   if(request.method()==='PUT'){
    policy=request.postDataJSON();writes.push(policy);
    expect(policy).toEqual({failed_attempts:3,initial_seconds:90,maximum_minutes:10});
   }
   return route.fulfill({json:policy});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 return writes;
}

for(const width of [1512,1065,390,320])test('Local password protection at '+width+'px',async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const writes=await fixture(page,true);
 await page.goto('/#/settings');
 await page.getByRole('link',{name:'Security',exact:true}).press('Enter');
 const attempts=page.getByLabel('Failed attempts',{exact:true});
 const save=page.getByRole('button',{name:'Save changes'});
 await expect(attempts).toHaveValue('5');
 await expect(page.getByText('After the first lockout, each further failure doubles the wait up to the maximum.',{exact:false})).toBeVisible();
 await expect(page.getByText('Password reset required after 100 consecutive failures. Saving does not clear an existing lockout.')).toBeVisible();
 const controls=[attempts,page.getByLabel('Initial lockout (seconds)'),page.getByLabel('Maximum lockout (minutes)')];
 const boxes=await Promise.all(controls.map(control=>control.boundingBox()));
 const heading=await page.getByRole('heading',{name:'Local sign-in',exact:true}).boundingBox();
 expect(Math.abs(boxes[0].x-heading.x)).toBeLessThan(1);
 if(width>=1065){expect(boxes.every(box=>Math.abs(box.y-boxes[0].y)<1)).toBe(true);expect(boxes[1].x).toBeGreaterThan(boxes[0].x+boxes[0].width);expect(boxes[2].x).toBeGreaterThan(boxes[1].x+boxes[1].width);}
 else{expect(boxes[1].y).toBeGreaterThan(boxes[0].y+boxes[0].height);expect(boxes[2].y).toBeGreaterThan(boxes[1].y+boxes[1].height+16);expect(boxes[1].y).toBeGreaterThan(boxes[0].y+boxes[0].height+16);}
 await page.screenshot({path:info.outputPath('local-policy.png'),fullPage:true,animations:'disabled'});

 await expect(save).toBeDisabled();
 await attempts.press('Enter');expect(writes).toHaveLength(0);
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
 await expect(save).toBeDisabled();await attempts.press('Enter');expect(writes).toHaveLength(1);
 await page.reload();
 await expect(attempts).toHaveValue('3');await expect(save).toBeDisabled();
 await attempts.fill('4');await expect(save).toBeEnabled();await attempts.fill('3');await expect(save).toBeDisabled();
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
