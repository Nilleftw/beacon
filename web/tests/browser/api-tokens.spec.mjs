import {expect,test} from '@playwright/test';

const scopeList=[{id:'devices_read',label:'Devices: Read'},{id:'devices_write',label:'Devices: Write'},{id:'advisories_read',label:'Advisories and findings: Read'}];
const exampleSecret='synthetic-not-a-valid-token-only-for-browser-tests';
const exampleName='Synthetic synchronization integration '+('long-name '.repeat(3)).trim();
const item=(id,name,extra={})=>({id,name,scopes:['devices_read','devices_write'],effective_scopes:['devices_read'],
 created_at:'2026-01-01T10:00:00Z',expires_at:'2099-01-01T10:00:00Z',last_used_at:null,revoked_at:null,...extra});

async function fixture(page,{available=true,enabled=true,admin=false,items=[],uncertain=false,mode='local'}={}){
 let state=[...items],gate=enabled;
 const writes=[],reads=[];
 await page.addInitScript(()=>{Object.defineProperty(navigator,'clipboard',{value:{writeText:async value=>{window.syntheticClipboard=value;}}});});
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname,method=request.method();
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:mode,username:'synthetic.user',account_label:'synthetic.user',can_manage_accounts:admin,
   api_tokens_available:available,restricted_features:!admin,feature_permissions:['advisories_read','devices_read']}});
  if(path==='/api/system/accounts')return route.fulfill({json:{items:[{id:'member',username:'lab-account',status:'Active',roles:['viewer'],api_access:gate},
   {id:'protected',username:'bootstrap',status:'Active',roles:['operator'],protected:true}],has_more:false}});
  if(path==='/api/system/accounts/member/api-access'&&method==='PUT'){gate=request.postDataJSON().enabled;state=state.map(row=>({...row,revoked_at:gate?row.revoked_at:'2026-12-29T12:00:00Z',effective_scopes:[]}));return route.fulfill({status:204});}
  const own='/api/account/api-tokens',managed='/api/system/accounts/member/api-tokens';
  if(path===own||path===managed){
   if(method==='GET'){reads.push(path);return route.fulfill({json:{enabled:gate,scopes:scopeList,items:state,...(path===managed?{account_name:'lab-account'}:{})}});}
   expect(path).toBe(own);expect(method).toBe('POST');
   writes.push(request.postDataJSON());
   const row=item('fresh',request.postDataJSON().name,{scopes:request.postDataJSON().scopes,effective_scopes:request.postDataJSON().scopes});
   state=[row,...state];
   return uncertain?route.fulfill({status:500,json:{}}):route.fulfill({status:201,json:{token:exampleSecret,item:row}});
  }
  if(path.startsWith(own+'/')||path.startsWith(managed+'/')){
   expect(method).toBe('DELETE');writes.push(path);
   const id=path.split('/').at(-1);state=state.map(row=>row.id===id?{...row,revoked_at:'2026-12-29T12:00:00Z',effective_scopes:[]}:row);
   return route.fulfill({status:204});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 return {writes,reads};
}
for(const [width,light] of [[1512,false],[1512,true],[390,false],[320,false]])test('token lifecycle and secure one-time copy at '+width+' '+(light?'light':'dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const f=await fixture(page,{items:[item('old',exampleName),item('expired','Expired integration',{expires_at:'2025-01-01T00:00:00Z',effective_scopes:[]})]});
 await page.goto('/#/advisories');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await page.getByRole('button',{name:'Account: synthetic.user'}).press('Enter');
 await page.getByRole('button',{name:'API tokens',exact:true}).press('Enter');
 await expect(page.getByRole('heading',{name:'API tokens',exact:true})).toBeVisible();
 await expect(page.getByText('API tokens are separate from browser sign-in. Permissions cannot exceed your account access. Tokens expire and can be revoked.')).toBeVisible();
 await expect(page.getByText('Create and revoke credentials for programmatic API access.')).toHaveCount(0);
 const table=page.getByRole('table',{name:'API tokens'});
 await expect(table).toContainText('Current access: Devices: Read');
 await expect(table).toContainText('Expired integration');
 await expect(table.getByRole('rowheader',{name:/Expired integration/})).toBeVisible();
 await expect(table.locator('td[scope]')).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('tokens.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Create token',exact:true}).press('Enter');
 const dialog=page.getByRole('dialog',{name:'Create API token'});
 await expect(dialog.getByRole('button',{name:'Create token'})).toBeDisabled();
 await expect(dialog.getByRole('textbox',{name:'Token name'})).toHaveAccessibleDescription('Identify the application using this token.');
 await dialog.getByRole('textbox',{name:'Token name'}).fill('Synthetic inventory');
 await expect(dialog.getByLabel('Expires after')).toHaveValue('30');
 await dialog.getByLabel('Expires after').selectOption('180');
 await dialog.getByRole('checkbox',{name:'Devices: Read'}).press('Space');
 await dialog.locator('label[for=api-token-scope-devices_write]').click();
 await expect(dialog.getByRole('checkbox',{name:'Devices: Write'})).toBeChecked();
 await page.screenshot({path:info.outputPath('create-token.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Create token'}).press('Enter');
 const secret=page.getByRole('dialog',{name:'API token created'});
 await expect(secret).toBeVisible();
 expect(f.writes[0]).toEqual({name:'Synthetic inventory',scopes:['devices_read','devices_write'],days:180});
 await expect(page.locator('body')).not.toContainText(exampleSecret);
 await secret.getByRole('button',{name:'Copy token'}).press('Enter');
 await expect(secret).toContainText('Token copied.');
 expect(await page.evaluate(()=>window.syntheticClipboard)).toBe(exampleSecret);
 await page.screenshot({path:info.outputPath('copy-only.png'),animations:'disabled'});
 await secret.getByRole('button',{name:'Done'}).click();
 await expect(secret).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Create token'})).toBeFocused();
 const fresh=table.getByRole('row').filter({hasText:'Synthetic inventory'});
 await expect(fresh).toContainText('Active');
 await fresh.getByRole('button',{name:'Actions for Synthetic inventory'}).click();
 await page.getByRole('menuitem',{name:'Revoke',exact:true}).click();
 const revoke=page.getByRole('dialog',{name:'Revoke API token'});
 await expect(revoke).toContainText('Revocation cannot be undone.');
 await page.screenshot({path:info.outputPath('revoke-confirmation.png'),animations:'disabled'});
 await revoke.getByRole('button',{name:'Cancel'}).press('Enter');
 await expect(revoke).toHaveCount(0);
 expect(f.writes).toHaveLength(1);
 await fresh.getByRole('button',{name:'Actions for Synthetic inventory'}).press('Enter');
 await page.getByRole('menuitem',{name:'Revoke',exact:true}).press('Enter');
 await revoke.getByRole('button',{name:'Revoke',exact:true}).press('Enter');
 await expect(revoke).toHaveCount(0);
 await expect(fresh).toContainText('Revoked');
 await expect(page.getByRole('region',{name:'API tokens table'})).toBeFocused();
 expect(f.writes[1]).toBe('/api/account/api-tokens/fresh');
 await expect(fresh.getByRole('button',{name:'Actions for Synthetic inventory'})).toHaveCount(0);
 await page.reload();
 await expect(page.getByRole('dialog',{name:'API token created'})).toHaveCount(0);
 expect(await page.evaluate(()=>Object.values(localStorage).some(value=>value.includes('synthetic-not-a-valid-token')))).toBe(false);
});
test('off access shows reason and retained metadata; bootstrap and Entra lack page',async({page},info)=>{
 const f=await fixture(page,{enabled:false,items:[item('old','Old record',{revoked_at:'2026-01-02T10:00:00Z',effective_scopes:[]})]});
 await page.goto('/#/account/api-tokens');
 await expect(page.getByText('API access is off')).toBeVisible();
 await expect(page.getByRole('heading',{name:'API tokens'})).toBeVisible();
 await expect(page.getByRole('button',{name:'Create token'})).toHaveCount(0);
 await expect(page.getByRole('table',{name:'API tokens'})).toContainText('Revoked');
 await page.screenshot({path:info.outputPath('disabled.png'),animations:'disabled'});
 expect(f.writes).toHaveLength(0);
 await page.unrouteAll();
 const other=await fixture(page,{available:false,mode:'entra'});
 await page.reload();
 await expect(page.getByRole('heading',{name:'Access denied'})).toBeVisible();
 await page.getByRole('button',{name:'Account: synthetic.user'}).click();
 await expect(page.getByRole('button',{name:'API tokens'})).toHaveCount(0);
 expect(other.reads).toHaveLength(0);
});
test('Operator can revoke but not mint or read another account secret',async({page,browser},info)=>{
 await page.setViewportSize({width:1512,height:900});
 const f=await fixture(page,{admin:true,available:false,items:[item('other','Automation')]});
 await page.goto('/#/system/users');
 await page.getByRole('button',{name:'Actions for lab-account'}).click();
 await page.getByRole('menuitem',{name:'API tokens'}).click();
 const table=page.getByRole('table',{name:'API tokens'});
 await expect(table).toContainText('Automation');
 await expect(page.getByText('Account: lab-account',{exact:true})).toBeVisible();
 await expect(page.getByRole('navigation',{name:'Settings navigation: Access'}).getByRole('link',{name:'Users & roles'})).toHaveAttribute('aria-current','page');
 await expect(page.getByRole('button',{name:'Create token'})).toHaveCount(0);
 expect(f.reads).toEqual(['/api/system/accounts/member/api-tokens']);
 await page.screenshot({path:info.outputPath('operator-token-list.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Actions for Automation'}).click();
 await page.getByRole('menuitem',{name:'Revoke',exact:true}).click();
 await page.getByRole('dialog',{name:'Revoke API token'}).getByRole('button',{name:'Revoke',exact:true}).click();
 await expect(table).toContainText('Revoked');
 expect(f.writes).toEqual(['/api/system/accounts/member/api-tokens/other']);
 await page.getByRole('link',{name:'Back to Users & roles'}).click();
 await expect(page.getByRole('heading',{name:'Users & roles'})).toBeVisible();
 const other=await browser.newPage();
 try{const denied=await fixture(other,{admin:false});
 await other.goto('http://127.0.0.1:'+new URL(page.url()).port+'/#/system/users/api-tokens/member');
 await expect(other.getByRole('heading',{name:'Access denied'})).toBeVisible();
 expect(denied.reads).toHaveLength(0);
 }finally{await other.close();}
});
test('ambiguous issuance cannot be repeated without checking updated metadata',async({page})=>{
 const f=await fixture(page,{uncertain:true});
 await page.goto('/#/account/api-tokens');
 await page.getByRole('button',{name:'Create token'}).click();
 const dialog=page.getByRole('dialog',{name:'Create API token'});
 await dialog.getByRole('textbox',{name:'Token name'}).fill('Uncertain issuance');
 await dialog.locator('label[for=api-token-scope-devices_read]').click();
 await dialog.getByRole('button',{name:'Create token'}).click();
 await expect(dialog).toContainText('Could not confirm token creation.');
 await expect(dialog.getByRole('button',{name:'Create token'})).toBeDisabled();
 await expect(page.getByRole('table',{name:'API tokens'})).toContainText('Uncertain issuance');
 expect(f.writes).toHaveLength(1);
});

for(const width of [1512,390,320])test('empty and dense token metadata fits at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await fixture(page);
 await page.goto('/#/account/api-tokens');
 const table=page.getByRole('table',{name:'API tokens'});
 await expect(page.getByText('No API tokens recorded.',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('empty.png'),animations:'disabled'});
 await page.unrouteAll();
 const longName='A'.repeat(80);
 await fixture(page,{items:Array.from({length:36},(_,index)=>item('dense-'+index,index===0?longName:index===1||index===2?'Duplicate name':'Synthetic token '+index))});
 await page.reload();
 await expect(table.locator('tbody tr')).toHaveCount(25);
 await expect(table).toContainText('Token ID ending dense-1');
 await expect(table).toContainText('Token ID ending dense-2');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 const search=page.getByRole('searchbox',{name:'Search API tokens'});
 await search.focus();await search.fill(longName);
 await expect(table.locator('tbody tr')).toHaveCount(1);
 await expect(table).toContainText(longName);
 await page.evaluate(()=>Promise.allSettled(document.getAnimations({subtree:true}).filter(animation=>animation instanceof CSSTransition).map(animation=>animation.finished)));
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('dense-long.png'),animations:'disabled'});
});
test('copy failure stays in the one-time modal without exposing the secret',async({page},info)=>{
 await fixture(page);
 await page.goto('/#/account/api-tokens');
 await page.getByRole('button',{name:'Create token'}).click();
 const form=page.getByRole('dialog',{name:'Create API token'});
 await form.getByRole('textbox',{name:'Token name'}).fill('Copy failure fixture');
 await form.locator('label[for=api-token-scope-devices_read]').click();
 await form.getByRole('button',{name:'Create token'}).click();
 const secret=page.getByRole('dialog',{name:'API token created'});
 await page.evaluate(()=>{navigator.clipboard.writeText=async()=>{throw Error('clipboard denied');};});
 await secret.getByRole('button',{name:'Copy token'}).click();
 await expect(secret).toContainText('Could not copy the token.');
 await expect(page.locator('body')).not.toContainText(exampleSecret);
 await page.screenshot({path:info.outputPath('copy-failed.png'),animations:'disabled'});
 await secret.getByRole('button',{name:'Done'}).click();
 await expect(secret).toHaveCount(0);
});
