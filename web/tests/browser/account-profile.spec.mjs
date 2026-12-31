import {expect,test} from '@playwright/test';

for(const width of [1512,390,320])test('edit managed account profile at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 let account={id:'local',username:'lab-user',roles:['viewer'],status:'Active',comment:null};
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.pathname==='/api/system/accounts/local/profile'){
   expect(request.method()).toBe('PUT');
   expect(request.postDataJSON()).toEqual({username:'lab-renamed',comment:'Synthetic full name',expected_username:'lab-user',expected_comment:null});
   account={...account,username:'lab-renamed',comment:'Synthetic full name'};
   return route.fulfill({status:204});
  }
  if(u.pathname==='/api/system/accounts')return route.fulfill({json:{items:[account,{id:'protected',username:'operator',protected:true,built_in_admin:true,status:'Protected'},{id:'protected-viewer',username:'observer',protected:true,built_in_admin:false,status:'Protected'}]}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 const accounts=page.getByRole('table',{name:'Local accounts',exact:true});
 await expect(accounts.getByRole('button',{name:'Actions for operator'})).toHaveCount(0);
 const operator=accounts.getByRole('row').filter({hasText:'operator'});
 const observer=accounts.getByRole('row').filter({hasText:'observer'});
 await expect(operator).toContainText('Built-in administrator');
 await expect(observer).toContainText('Configured');
 await expect(observer).not.toContainText('Built-in administrator');
 const menu=accounts.getByRole('button',{name:'Actions for lab-user'});
 if(width===1512)await menu.press('Enter');else await menu.click();
 await expect(page.getByRole('menuitem',{name:'Reset password'})).toBeVisible();
 const edit=page.getByRole('menuitem',{name:'Edit account'});
 if(width===1512)await edit.press('Enter');else await edit.click();
 const dialog=page.getByRole('dialog',{name:'Edit account'});
 await expect(dialog.getByRole('textbox',{name:'Username'})).toHaveValue('lab-user');
 await expect(dialog.getByRole('textbox',{name:'Username'})).toHaveAttribute('maxlength','20');
 await expect(dialog.getByRole('textbox',{name:'Comment (optional)'})).toHaveAttribute('maxlength','80');
 await dialog.getByRole('textbox',{name:'Username'}).fill('lab-renamed');
 await dialog.getByRole('textbox',{name:'Comment (optional)'}).fill('Synthetic full name');
 await page.screenshot({path:info.outputPath('dialog.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Save'}).press('Enter');
 await expect(page.getByText('Synthetic full name',{exact:true})).toBeVisible();
 await expect(page.getByText('lab-renamed',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('saved.png'),animations:'disabled'});
});

for(const width of [1512,390,320])test('show field-specific account errors at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 let writes=0,account={id:'local',username:'lab-user',roles:['viewer'],status:'Active',comment:null};
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.pathname==='/api/system/accounts/local/profile'){
   writes++;
   const body=request.postDataJSON();
   if(writes===1)return route.fulfill({status:409,json:{detail:{code:'ACCOUNT_USERNAME_TAKEN'}}});
   if(writes===2)return route.fulfill({status:422,json:{detail:{code:'ACCOUNT_COMMENT_INVALID'}}});
   expect(body.username).toBe('lab.new_01');
   expect(body.comment).toBe('Åsa Andersson (Network & Security)');
   account={...account,username:body.username,comment:body.comment};
   return route.fulfill({status:204});
  }
  if(u.pathname==='/api/system/accounts')return route.fulfill({json:{items:[account]}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 await page.getByRole('button',{name:'Actions for lab-user'}).press('Enter');
 await page.getByRole('menuitem',{name:'Edit account'}).press('Enter');
 const dialog=page.getByRole('dialog',{name:'Edit account'});
 const name=dialog.getByRole('textbox',{name:'Username'});
 const note=dialog.getByRole('textbox',{name:'Comment (optional)'});
 const save=dialog.getByRole('button',{name:'Save',exact:true});
 await expect(dialog.getByText('3–20 characters: A–Z, 0–9, dots (.), underscores (_) or hyphens (-). No spaces; saved lowercase.',{exact:false})).toBeVisible();
 await name.fill('bad@name');
 await expect(name).toHaveAttribute('aria-invalid','true');
 await expect(note).not.toHaveAttribute('aria-invalid','true');
 await expect(save).toBeDisabled();
 await expect(dialog.getByText('No spaces.',{exact:false})).toBeVisible();
 await page.screenshot({path:info.outputPath('username-format.png'),animations:'disabled'});
 expect(writes).toBe(0);
 await name.fill('taken-name');await save.press('Enter');
 await expect(dialog.getByText('This username is already in use or reserved. Choose another.')).toBeVisible();
 await expect(name).toHaveAttribute('aria-invalid','true');
 await expect(name).toBeFocused();
 await expect(note).not.toHaveAttribute('aria-invalid','true');
 await page.screenshot({path:info.outputPath('username-duplicate.png'),animations:'disabled'});
 await name.fill('lab.new_01');
 await expect(name).not.toHaveAttribute('aria-invalid','true');
 await note.fill('Previous invalid value');
 await save.click();
 await expect(note).toHaveAttribute('aria-invalid','true');
 await expect(note).toBeFocused();
 await expect(name).not.toHaveAttribute('aria-invalid','true');
 await expect(save).toBeDisabled();
 await page.screenshot({path:info.outputPath('comment-invalid.png'),animations:'disabled'});
 await note.fill('Åsa Andersson (Network & Security)');
 await expect(save).toBeEnabled();
 await save.press('Enter');
 await expect(dialog).toHaveCount(0);
 await expect(page.getByText('Åsa Andersson (Network & Security)',{exact:true})).toBeVisible();
 expect(writes).toBe(3);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});


for(const width of [1512,390,320])test('legacy account can keep longer fields at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const oldName='synthetic-legacy-account-name',oldComment='Synthetic existing comment '+ 'x'.repeat(90);
 let account={id:'local',username:oldName,roles:['viewer'],status:'Active',comment:oldComment};
 let writes=0;
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.pathname==='/api/system/accounts/local/profile'){
   writes++;
   expect(request.postDataJSON()).toEqual({username:'short-legacy',comment:oldComment,
    expected_username:oldName,expected_comment:oldComment});
   account={...account,username:'short-legacy'};
   return route.fulfill({status:204});
  }
  if(u.pathname==='/api/system/accounts')return route.fulfill({json:{items:[account]}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 await page.getByRole('button',{name:'Actions for '+oldName}).press('Enter');
 await page.getByRole('menuitem',{name:'Edit account'}).press('Enter');
 const dialog=page.getByRole('dialog',{name:'Edit account'}),user=dialog.getByRole('textbox',{name:'Username'}),
  note=dialog.getByRole('textbox',{name:'Comment (optional)'}),save=dialog.getByRole('button',{name:'Save'});
 await expect(user).toHaveValue(oldName);
 await expect(note).toHaveValue(oldComment);
 await expect(dialog.getByText('You may keep the existing longer username.',{exact:false})).toBeVisible();
 await expect(dialog.getByText('You may keep the existing longer comment.',{exact:false})).toBeVisible();
 await expect(save).toBeEnabled();
 await user.fill('x'.repeat(21));
 await expect(user).toHaveAttribute('aria-invalid','true');
 await expect(save).toBeDisabled();
 await user.fill('short-legacy');
 await note.fill('x'.repeat(81));
 await expect(note).toHaveAttribute('aria-invalid','true');
 await expect(save).toBeDisabled();
 await note.fill(oldComment);
 await expect(note).not.toHaveAttribute('aria-invalid','true');
 await expect(save).toBeEnabled();
 await page.screenshot({path:info.outputPath('legacy-retained.png'),animations:'disabled'});
 await save.press('Enter');
 await expect(dialog).toHaveCount(0);
 await expect(page.getByText('short-legacy',{exact:true})).toBeVisible();
 await expect(page.getByText(oldComment,{exact:true})).toBeVisible();
 expect(writes).toBe(1);
 await page.getByRole('button',{name:'Create account',exact:true}).click();
 const create=page.getByRole('dialog',{name:'Create account'});
 await expect(create.getByRole('textbox',{name:'Username'})).toHaveAttribute('maxlength','20');
 await page.screenshot({path:info.outputPath('create-limit.png'),animations:'disabled'});
});

for(const width of [1512,390])test('operator recovery keeps verified links private at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.context().grantPermissions(['clipboard-read','clipboard-write']);
 const rows=[
  {id:'fallback',username:'lab-fallback',roles:['viewer'],status:'Active',recovery_email:null,recovery_email_verified:false},
  {id:'email',username:'lab-email',roles:['viewer'],status:'Active',recovery_email:'lab@example.test',recovery_email_verified:true},
 ];
 const writes=[];
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.pathname==='/api/system/accounts'&&request.method()==='POST'){
   writes.push(request.postDataJSON());return route.fulfill({status:201,json:{temporary_password:'synthetic-initial-credential'}});
  }
  if(u.pathname.endsWith('/fallback/reset'))return route.fulfill({status:200,json:{temporary_password:'synthetic-fallback-credential'}});
  if(u.pathname.endsWith('/email/reset'))return route.fulfill({status:202,json:{reset_requested:true}});
  if(u.pathname==='/api/system/accounts')return route.fulfill({json:{items:rows,has_more:false}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 await page.getByRole('button',{name:'Create account'}).click();
 const form=page.getByRole('dialog',{name:'Create account'});
 await form.getByLabel('Username').fill('lab-new');
 await form.getByLabel('Recovery email (optional)').fill('new@example.test');
 await page.screenshot({path:info.outputPath('create-email.png')});
 await form.getByRole('button',{name:'Create account'}).press('Enter');
 await expect(page.getByRole('dialog',{name:'One-time password'})).toBeVisible();
 expect(writes).toEqual([{username:'lab-new',recovery_email:'new@example.test'}]);
 await page.getByRole('dialog',{name:'One-time password'}).getByRole('button',{name:'Close',exact:true}).click();
 await page.getByRole('button',{name:'Actions for lab-fallback'}).click();
 await page.getByRole('menuitem',{name:'Reset password'}).press('Enter');
 const fallback=page.getByRole('dialog',{name:'Reset password'});
 await expect(fallback.getByText(/Generate a one-time password/)).toBeVisible();
 await page.screenshot({path:info.outputPath('fallback.png')});
 await fallback.getByRole('button',{name:'Reset password'}).press('Enter');
 await expect(page.getByRole('textbox',{name:'One-time password'})).toHaveValue('synthetic-fallback-credential');
 await page.getByRole('button',{name:'Copy one-time password'}).press('Enter');
 await expect(page.getByText('Password copied.')).toBeVisible();
 expect(await page.evaluate(()=>navigator.clipboard.readText())).toBe('synthetic-fallback-credential');
 await page.screenshot({path:info.outputPath('copied.png')});
 await page.getByRole('dialog',{name:'One-time password'}).getByRole('button',{name:'Close',exact:true}).click();
 await page.getByRole('button',{name:'Actions for lab-email'}).click();
 await page.getByRole('menuitem',{name:'Edit account'}).click();
 await expect(page.getByLabel('Recovery email (optional)')).toHaveAttribute('readonly','');
 await page.getByRole('dialog',{name:'Edit account'}).getByRole('button',{name:'Cancel',exact:true}).click();
 await page.getByRole('button',{name:'Actions for lab-email'}).click();
 await page.getByRole('menuitem',{name:'Reset password'}).click();
 const mailed=page.getByRole('dialog',{name:'Reset password'});
 await expect(mailed.getByText(/verified recovery email/)).toBeVisible();
 await page.screenshot({path:info.outputPath('verified-email.png')});
 await mailed.getByRole('button',{name:'Reset password'}).click();
 await expect(page.getByText('Reset link requested')).toBeVisible();
 await expect(page.getByRole('textbox',{name:'One-time password'})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('requested.png')});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

for(const [width,theme] of [[1512,'dark'],[1512,'light'],[390,'dark'],[320,'dark']])test('email invitation account setup '+width+' '+theme,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 let account=null,writes=[];
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.pathname==='/api/system/accounts/invite'){
   const body=request.postDataJSON();writes.push(body);
   account={id:'invite',username:body.username,roles:[body.role],status:'Invitation queued',invitation_status:'PENDING',recovery_email:body.recovery_email};
   return route.fulfill({status:201,json:{invitation_requested:true,id:'invite'}});
  }
  if(u.pathname==='/api/system/accounts')return route.fulfill({json:{items:account?[account]:[],has_more:false}});
  if(u.pathname.endsWith('/cancel-invitation')){account={...account,status:'Invitation revoked',invitation_status:'CANCELLED'};return route.fulfill({status:204});}
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 if(theme==='light')await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await page.getByRole('button',{name:'Create account',exact:true}).press('Enter');
 const form=page.getByRole('dialog',{name:'Create account'});
 await form.getByLabel('Username',{exact:true}).fill('invite-user');
 await form.getByLabel('Account setup').selectOption('invite');
 const send=form.getByRole('button',{name:'Send invitation'});
 await expect(send).toBeDisabled();
 await form.getByLabel('Recipient email').fill('recipient@example.test');
 await form.getByLabel('Role',{exact:true}).selectOption('technician');
 await page.screenshot({path:info.outputPath('invite-form.png'),animations:'disabled'});
 expect(writes).toEqual([]);
 if(width===1512)await send.press('Enter');else await send.click();
 await expect(page.getByRole('dialog',{name:'Invitation requested'})).toBeVisible();
 expect(writes).toEqual([{username:'invite-user',recovery_email:'recipient@example.test',role:'technician'}]);
 await page.getByRole('dialog',{name:'Invitation requested'}).getByRole('button',{name:'Close',exact:true}).click();
 await expect(page.getByRole('dialog',{name:'Invitation requested'})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Create account',exact:true})).toBeFocused();
 const action=page.getByRole('button',{name:'Actions for invite-user'});
 if(width===1512)await action.press('Enter');else await action.click();
 await expect(page.getByRole('menuitem',{name:'Reset password'})).toHaveCount(0);
 await expect(page.getByRole('menuitem',{name:'Resend invitation'})).toBeVisible();
 await page.getByRole('menuitem',{name:'Revoke invitation'}).press('Enter');
 await page.getByRole('dialog',{name:'Revoke invitation'}).getByRole('button',{name:'Revoke invitation'}).press('Enter');
 await expect(page.getByText('Invitation revoked',{exact:width===1512})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
