import {expect,test} from '@playwright/test';

const oneTime='synthetic-initial-password';
const replacement='synthetic-new-password';
for(const width of [1512,390])test('one-time credential is retained and locked during password setup at '+width,async({page})=>{
 const writes=[];
 await page.setViewportSize({width,height:width===1512?982:844});
 await page.route('**/auth/session',route=>route.fulfill({json:{authenticated:false,auth_mode:'local'}}));
 await page.route('**/auth/local/recovery',route=>route.fulfill({json:{available:false}}));
 await page.route('**/auth/local/login',async route=>{
  const body=route.request().postDataJSON();writes.push(body);
  if(!body.new_password)return route.fulfill({json:{login_state:'PASSWORD_SETUP_REQUIRED'}});
  if(body.new_password===oneTime)return route.fulfill({json:{login_state:'CHOOSE_DIFFERENT_PASSWORD'}});
  return route.fulfill({status:204});
 });
 await page.goto('/');
 await page.getByLabel('Username',{exact:true}).fill('synthetic-user');
 await page.getByLabel('Password',{exact:true}).fill(oneTime);
 await page.getByRole('button',{name:'Sign in',exact:true}).press('Enter');
 const old=page.getByLabel('One-time password',{exact:true});
 const next=page.getByLabel('Choose a password (at least 16 characters)');
 await expect(next).toBeFocused();
 await expect(old).toHaveAttribute('readonly','');
 await expect(page.getByLabel('Username',{exact:true})).toHaveAttribute('readonly','');
 await old.focus();await page.keyboard.press('End');await page.keyboard.press('Backspace');
 await expect(old).toHaveValue(oneTime);await expect(next).toBeVisible();
 if(process.env.RECOVERY_SHOTS)await page.screenshot({path:process.env.RECOVERY_SHOTS+'/password-setup-'+width+'.png'});
 await page.getByRole('button',{name:'Back to sign in'}).click();
 await expect(page.getByLabel('Password',{exact:true})).toHaveValue(oneTime);
 await expect(page.getByLabel('Password',{exact:true})).not.toHaveAttribute('readonly','');
 await page.getByRole('button',{name:'Sign in',exact:true}).click();
 await next.fill(oneTime);await page.getByRole('button',{name:'Set password and sign in'}).click();
 await expect(page.getByText('Choose a different password from the one-time password.')).toBeVisible();
 await next.fill(replacement);await page.getByRole('button',{name:'Set password and sign in'}).click();
 await expect.poll(()=>writes.length).toBe(4);
 expect(writes.at(-1)).toEqual({username:'synthetic-user',password:oneTime,new_password:replacement});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

for(const width of [1512,390])test('local user changes own password from Account at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const requests=[];
 await page.route(/\/(?:auth|api)\//,route=>{
  const r=route.request(),path=new URL(r.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',username:'lab-user',can_change_password:true}});
  if(path==='/auth/local/recovery')return route.fulfill({json:{available:true,can_enroll:true}});
  if(path==='/auth/local/password'){
   requests.push(r.postDataJSON());
   return route.fulfill({status:requests.length===1?401:204,json:requests.length===1?{error:{code:'LOGIN_FAILED'}}:undefined});
  }
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/');
 const account=page.getByRole('button',{name:/^Account/});
 await account.press('Enter');
 await page.getByRole('button',{name:'Change password'}).click();
 const form=page.getByRole('dialog',{name:'Change password'});
 const current=form.getByLabel('Current password',{exact:true}),next=form.getByLabel('New password (at least 16 characters)'),repeat=form.getByLabel('Confirm new password');
 await expect(form.getByRole('button',{name:'Change password'})).toBeDisabled();
 await current.fill('wrong-current-password');
 await next.fill('synthetic-new-password');
 await repeat.fill('synthetic-mismatch-password');
 await form.getByRole('button',{name:'Change password'}).press('Enter');
 await expect(form.getByText('The new passwords do not match.')).toBeVisible();
 expect(requests).toHaveLength(0);
 await repeat.fill('synthetic-new-password');
 await form.getByRole('button',{name:'Change password'}).click();
 await expect(form.getByText(/Password change failed/)).toBeVisible();
 await current.fill('synthetic-current-password');
 await page.screenshot({path:info.outputPath('change-password.png')});
 await form.getByRole('button',{name:'Change password'}).press('Enter');
 await expect(page.getByRole('dialog',{name:'Password changed'})).toBeVisible();
 expect(requests.at(-1)).toEqual({password:'synthetic-current-password',new_password:'synthetic-new-password'});
 await page.screenshot({path:info.outputPath('changed.png')});
 await page.getByRole('button',{name:'Done'}).click();
 await expect(account).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

for(const width of [1512,390,320])test('compact account disclosure keeps identity and actions accessible at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const username='A-very-long-synthetic-user-name-to-check-truncation@example.test';
 await page.route(/\/(?:auth|api)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',username,can_change_password:true}});
  if(path==='/auth/local/recovery')return route.fulfill({json:{available:true,can_enroll:true}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/');
 const account=page.getByRole('button',{name:/^Account/});
 await account.press('Enter');
 const panel=page.getByRole('region',{name:'Account'});
 await expect(panel.getByText(username,{exact:true})).toBeVisible();
 const change=panel.getByRole('button',{name:'Change password'});
 const recovery=panel.getByRole('button',{name:'Recovery email'});
 const logout=panel.getByRole('button',{name:'Log out'});
 await expect(change).toBeFocused();
 await page.keyboard.press('ArrowDown');await expect(recovery).toBeFocused();
 await page.keyboard.press('End');await expect(logout).toBeFocused();
 await page.keyboard.press('Home');await expect(change).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('account.png')});
 await page.keyboard.press('Escape');
 await expect(account).toBeFocused();await expect(panel).toHaveCount(0);
 await account.click();await expect(panel).toBeVisible();
 await page.getByRole('heading',{name:'Priority advisories'}).click();await expect(panel).toHaveCount(0);
});
test('Entra account shows only logout with no empty account actions',async({page},info)=>{
 await page.setViewportSize({width:320,height:900});
 await page.route(/\/(?:auth|api)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'entra',username:'lab-entra@example.test',account_label:'L. Entra'}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/');
 await page.getByRole('button',{name:/^Account/}).press('Enter');
 const panel=page.getByRole('region',{name:'Account'});
 await expect(panel.getByRole('button',{name:'Log out'})).toBeFocused();
 await expect(panel.getByRole('button',{name:'Change password'})).toHaveCount(0);
 await expect(panel.getByRole('button',{name:'Recovery email'})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('entra-account.png')});
});
