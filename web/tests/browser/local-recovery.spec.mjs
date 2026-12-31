import {expect,test} from '@playwright/test';

const recovery='/auth/local/recovery';
const token='A'.repeat(43);
const password='synthetic-recovery-password';

async function fixture(page,{mode='local',localAvailable=false,signedIn=false,available=true,eligible=false,reject=[],reuseOnce=false,blockedOnce=false}={}) {
 const writes=[];
 await page.route('**/auth/**',async route=>{
  const request=route.request(),name=new URL(request.url()).pathname;
  if(name==='/auth/session')return route.fulfill({json:{authenticated:signedIn,auth_mode:mode,
   ...(localAvailable?{local_available:true}:{}),...(signedIn?{username:'synthetic-operator'}:{})}});
  if(name===recovery)return route.fulfill({json:{available,...(eligible?{can_enroll:true}:{})}});
  if(name==='/auth/local/activity')return route.fulfill({status:204});
  const action=name.split('/').at(-1);
  writes.push({name,action,body:request.postDataJSON(),csrf:request.headers()['x-csrf-token'],
   referrer:request.headers().referer,search:new URL(request.url()).search});
  if(reuseOnce&&action==='redeem'&&writes.filter(w=>w.action==='redeem').length===1)return route.fulfill({status:422,json:{error:{code:'PASSWORD_REUSE'}}});
  if(blockedOnce&&action==='redeem'&&writes.filter(w=>w.action==='redeem').length===1)return route.fulfill({status:422,json:{error:{code:'PASSWORD_BLOCKED'}}});
  if(reject.includes(action))return route.fulfill({status:400});
  if(action==='request'||action==='enroll')return route.fulfill({status:202,json:{accepted:true}});
  return route.fulfill({status:204});
 });
 await page.route('**/api/**',route=>route.fulfill({json:{items:[],has_more:false}}));
 return writes;
}

async function shot(page,name) {
 if(process.env.RECOVERY_SHOTS)await page.screenshot({path:process.env.RECOVERY_SHOTS+'/'+name+'.png',fullPage:true});
}
async function fit(page) {
 const width=await page.evaluate(()=>({body:document.documentElement.scrollWidth,window:innerWidth}));
 expect(width.body).toBe(width.window);
}

test('hybrid local sign-in stays first; reset request accepts only a username and stays neutral',async ({page})=>{
 const writes=await fixture(page,{mode:'entra',localAvailable:true});
 await page.setViewportSize({width:1512,height:982});await page.goto('/');
 const forgot=page.getByRole('button',{name:'Forgot password?'});
 await expect(forgot).toBeVisible();
 const primary=await page.getByRole('button',{name:'Sign in',exact:true}).boundingBox();
 const microsoft=await page.getByRole('link',{name:'Sign in with Microsoft'}).boundingBox();
 expect(primary.y).toBeLessThan(microsoft.y);
 await shot(page,'desktop-hybrid');
 await forgot.focus();await page.keyboard.press('Enter');
 await expect(page.getByRole('heading',{name:'Reset password'})).toBeFocused();
 await expect(page.getByText('Local account recovery requires a verified email.')).toBeVisible();
 const send=page.getByRole('button',{name:'Send reset link'});
 await expect(send).toBeDisabled();
 await page.getByLabel('Username').fill('x'.repeat(80));
 await shot(page,'desktop-request');
 await page.keyboard.press('Enter');
 await expect(page.getByText('If this account has a verified recovery email, a reset link will be sent.')).toBeVisible();
 expect(writes).toEqual([{name:recovery+'/request',action:'request',body:{username:'x'.repeat(80)},csrf:undefined,referrer:undefined,search:''}]);
 await shot(page,'desktop-request-accepted');
 await expect(page.getByRole('button',{name:'Back to sign in'}).locator('svg')).toHaveAttribute('aria-hidden','true');
 await page.getByRole('button',{name:'Back to sign in'}).click();
 await expect(page.getByLabel('Username')).toBeFocused();
});

for (const width of [390,320]) {
 test(`reset link is removed before interaction and can be redeemed without signing in at ${width}px`,async ({page})=>{
  const writes=await fixture(page);
  await page.setViewportSize({width,height:820});
  await page.goto('/#/local-recovery/reset/'+token);
  await expect(page.getByRole('heading',{name:'Set a new password'})).toBeVisible();
  expect(new URL(page.url()).hash).toBe('');
  await expect(page.getByRole('button',{name:'Change password'})).toBeDisabled();
  await shot(page,'phone-reset-empty-'+width);
  await page.getByLabel('New password',{exact:true}).fill(password);
  await page.getByLabel('Confirm new password').fill(password+' mismatch');
  await expect(page.getByText('Passwords do not match.')).toBeVisible();
  await fit(page);await shot(page,'phone-mismatch-'+width);
  await page.getByLabel('Confirm new password').fill(password);
  await page.getByRole('button',{name:'Change password'}).click();
  await expect(page.getByText('Password changed. Sign in with your new password.')).toBeVisible();
  expect(writes).toEqual([{name:recovery+'/redeem',action:'redeem',body:{token,new_password:password},csrf:undefined,referrer:undefined,search:''}]);
  expect(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage,history.state]))).not.toContain(token);
  await fit(page);await shot(page,'phone-reset-complete-'+width);
  await expect(page.getByRole('button',{name:'Back to sign in'}).locator('svg')).toHaveAttribute('aria-hidden','true');
  await page.getByRole('button',{name:'Back to sign in'}).click();
  await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
 });
}

test('Account enrolls and confirms only an advertised eligible local session',async ({page})=>{
 const writes=await fixture(page,{signedIn:true,eligible:true});
 await page.addInitScript(()=>{document.cookie='__Host-beacon-csrf=synthetic-csrf; Secure; Path=/; SameSite=Lax';});
 await page.setViewportSize({width:1512,height:982});await page.goto('/');
 const account=page.getByRole('button',{name:'Account'});
 await account.focus();await page.keyboard.press('Enter');
 await page.getByRole('button',{name:'Recovery email'}).click();
 const form=page.getByRole('dialog',{name:'Recovery email'});
 await expect(form).toBeVisible();
 await expect(form.getByText('Verify your address before it can be used for recovery.')).toBeVisible();
 await expect(form.getByRole('button',{name:'Send link'})).toBeDisabled();
 await form.getByLabel('Recovery email address').fill('synthetic.fixture@example.test');
 await form.getByLabel('Current password').fill(password);
 await shot(page,'desktop-enroll');
 await form.getByRole('button',{name:'Send link'}).click();
 await expect(form.getByText(/Check your email/)).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(account).toBeFocused();
 await page.goto('/#/local-recovery/verify/'+token);
 await expect(page.getByRole('heading',{name:'Verify recovery email'})).toBeVisible();
 expect(new URL(page.url()).hash).toBe('');
 await page.getByRole('button',{name:'Verify recovery email'}).click();
 await expect(page.getByText('Your recovery email is verified.')).toBeVisible();
 expect(writes.map(({action,body,csrf,referrer,search})=>({action,body,csrf,referrer,search}))).toEqual([
  {action:'enroll',body:{email:'synthetic.fixture@example.test',current_password:password},csrf:'synthetic-csrf',referrer:undefined,search:''},
  {action:'confirm',body:{token},csrf:undefined,referrer:undefined,search:''},
 ]);
 await shot(page,'desktop-verification-complete');
});

test('disabled recovery is visible with an explanation and direct links fail closed',async ({page})=>{
 const writes=await fixture(page,{available:false});
 await page.goto('/');
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
 await page.getByRole('button',{name:'Forgot password?'}).press('Enter');
 await expect(page.getByText('Password recovery is not available right now. Contact your administrator.')).toBeVisible();
 await shot(page,'desktop-recovery-unavailable');
 await expect(page.getByRole('button',{name:'Send reset link'})).toHaveCount(0);
 await page.goto('/#/local-recovery/reset/'+token);
 await expect(page.getByText('Password recovery is not available right now.')).toBeVisible();
 expect(new URL(page.url()).hash).toBe('');
 expect(writes).toHaveLength(0);
});

test('ineligible bootstrap shows the enrollment explanation; existing links are independent of sessions',async ({page})=>{
 const writes=await fixture(page,{signedIn:true});
 await page.goto('/');
 await page.getByRole('button',{name:'Account'}).click();
 await page.getByRole('button',{name:'Recovery email'}).click();
 await expect(page.getByText('This local account is not eligible for email recovery. Contact your administrator.')).toBeVisible();
 await shot(page,'desktop-enroll-unavailable');
 await expect(page.getByRole('button',{name:'Send link'})).toHaveCount(0);
 await page.goto('/#/local-recovery/verify/'+token);
 await expect(page.getByRole('button',{name:'Verify recovery email'})).toBeVisible();
 expect(writes).toHaveLength(0);
});

test('bad links and rejected remediation retain useful errors without writes on malformed URLs',async ({page})=>{
 const writes=await fixture(page,{reject:['redeem']});
 await page.setViewportSize({width:320,height:820});
 await page.goto('/#/local-recovery/reset/not-a-token');
 await expect(page.getByText('This recovery link is invalid.')).toBeVisible();
 expect(writes).toHaveLength(0);
 await page.goto('/#/local-recovery/reset/'+token);
 await page.getByLabel('New password',{exact:true}).fill(password);
 await page.getByLabel('Confirm new password').fill(password);
 await page.getByRole('button',{name:'Change password'}).click();
 await expect(page.getByText('This reset link could not be used. Request a new link.')).toBeVisible();
 await fit(page);await shot(page,'phone-redeem-error');
 expect(writes.map(w=>w.action)).toEqual(['redeem']);
});


test('long enrollment input and error fit on a narrow phone',async ({page})=>{
 await fixture(page,{signedIn:true,eligible:true,reject:['enroll']});
 await page.setViewportSize({width:320,height:820});
 await page.goto('/');
 const account=page.getByRole('button',{name:'Account'});
 await account.click();
 await page.getByRole('button',{name:'Recovery email'}).click();
 const form=page.getByRole('dialog',{name:'Recovery email'});
 await form.getByLabel('Recovery email address').fill('x'.repeat(60)+'@example.test');
 await form.getByLabel('Current password').fill(password);
 await fit(page);await shot(page,'phone-enroll-320');
 await form.getByRole('button',{name:'Send link'}).click();
 await expect(form.getByText(/verification request could not be submitted/)).toBeVisible();
 await fit(page);await shot(page,'phone-enroll-error-320');
});

test('Entra sign-in never opens local enrollment even when recovery is available on the stack',async ({page})=>{
 const writes=await fixture(page,{mode:'entra',signedIn:true,available:true,eligible:true});
 await page.goto('/');
 await page.getByRole('button',{name:'Account'}).click();
 await expect(page.getByRole('button',{name:'Recovery email'})).toHaveCount(0);
 await page.goto('/#/local-recovery/verify/'+token);
 await expect(page.getByRole('button',{name:'Verify recovery email'})).toBeVisible();
 expect(new URL(page.url()).hash).toBe('');
 expect(writes).toHaveLength(0);
});

test('a verification link works in a fresh phone browser without login',async ({page})=>{
 const writes=await fixture(page);
 await page.setViewportSize({width:390,height:820});
 await page.goto('/#/local-recovery/verify/'+token);
 await expect(page.getByRole('heading',{name:'Verify recovery email'})).toBeFocused();
 await fit(page);await shot(page,'phone-verification');
 await page.getByRole('button',{name:'Verify recovery email'}).press('Enter');
 await expect(page.getByText('Your recovery email is verified.')).toBeVisible();
 expect(writes).toEqual([{name:recovery+'/confirm',action:'confirm',body:{token},csrf:undefined,referrer:undefined,search:''}]);
 await shot(page,'phone-verification-complete');
});

for(const width of [1512,390])test('reused password gets a specific error and the same link remains usable at '+width,async ({page},info)=>{
 const writes=await fixture(page,{reuseOnce:true});
 await page.setViewportSize({width,height:900});
 await page.goto('/#/local-recovery/reset/'+token);
 const next=page.getByLabel('New password',{exact:true}),confirm=page.getByLabel('Confirm new password');
 await next.fill('short');
 await expect(page.getByText('Use at least 16 characters.')).toBeVisible();
 await next.fill(password);
 await confirm.fill(password);
 await page.getByRole('button',{name:'Change password'}).press('Enter');
 await expect(page.getByText('Choose a different password from your current or initial password.')).toBeVisible();
 await expect(next).toBeFocused();
 await expect(next).toHaveValue('');
 await expect(confirm).toHaveValue('');
 expect(new URL(page.url()).hash).toBe('');
 await fit(page);await page.screenshot({path:info.outputPath('reuse-error.png')});
 await next.fill(password+'-different');
 await confirm.fill(password+'-different');
 await page.getByRole('button',{name:'Change password'}).click();
 await expect(page.getByText('Password changed. Sign in with your new password.')).toBeVisible();
 expect(writes.map(w=>w.body)).toEqual([{token,new_password:password},{token,new_password:password+'-different'}]);
});


for(const [width,light] of [[1512,false],[390,false],[1512,true]])test('blocklisted reset candidate keeps its link and specific field error at '+width+' '+(light?'light':'dark'),async({page},info)=>{
 if(light)await page.addInitScript(()=>localStorage.setItem('beacon-theme','light'));
 const writes=await fixture(page,{blockedOnce:true});
 await page.setViewportSize({width,height:900});
 await page.goto('/#/local-recovery/reset/'+token);
 const next=page.getByLabel('New password',{exact:true}),confirm=page.getByLabel('Confirm new password');
 await next.fill('1234567890123456');await confirm.fill('1234567890123456');
 await page.getByRole('button',{name:'Change password'}).press('Enter');
 await expect(page.getByText('Choose a less common or less predictable password. A unique passphrase works well.')).toBeVisible();
 await expect(next).toHaveAttribute('aria-invalid','true');await expect(next).toBeFocused();await expect(next).toHaveValue('');
 await fit(page);await page.screenshot({path:info.outputPath('reset-blocked.png')});
 await next.fill(password+'-different');await confirm.fill(password+'-different');
 await page.getByRole('button',{name:'Change password'}).click();
 await expect(page.getByText('Password changed. Sign in with your new password.')).toBeVisible();
 expect(writes.map(w=>w.body)).toEqual([{token,new_password:'1234567890123456'},{token,new_password:password+'-different'}]);
});

for(const width of [1512,390,320])test('invite link strips token and sets password '+width,async({page},info)=>{
 const writes=await fixture(page,{available:false});
 await page.setViewportSize({width,height:900});await page.goto('/#/local-recovery/invite/'+token);
 await expect(page.getByRole('heading',{name:'Set up your Beacon account'})).toBeVisible();
 expect(new URL(page.url()).hash).toBe('');
 await page.getByLabel('New password',{exact:true}).fill(password);
 await page.getByLabel('Confirm new password').fill(password+' mismatch');
 await expect(page.getByText('Passwords do not match.')).toBeVisible();
 await page.getByLabel('Confirm new password').fill(password);
 await page.screenshot({path:info.outputPath('invite-password.png'),animations:'disabled'});
 if(width===1512)await page.getByRole('button',{name:'Set password'}).press('Enter');else await page.getByRole('button',{name:'Set password'}).click();
 await expect(page.getByText('Account created. Sign in with your new password.')).toBeVisible();
 expect(writes).toEqual([{name:recovery+'/invite',action:'invite',body:{token,new_password:password},csrf:undefined,referrer:undefined,search:''}]);
 await fit(page);
});
