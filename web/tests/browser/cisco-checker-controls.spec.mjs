import {expect,test} from '@playwright/test';
import {assertBlankToggleArea} from './toggle-hitarea.mjs';

test.use({locale:'en-US',timezoneId:'America/New_York'});

for(const width of [1512,390])test('Cisco Checker is separate, accessible and permission-aware at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const writes=[],errors=[],origin=new URL(baseURL).origin;
 let enabled=false,configured=false,operator=true,saved=false;
 const secrets=[];
 page.on('pageerror',error=>errors.push(String(error)));
 await page.route('**/*',async route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  const send=json=>route.fulfill({json});
  const list=items=>send({items,total:items.length,has_more:false});
  if(url.pathname==='/api/cisco-checker/credentials'&&request.method()==='PUT'){
   secrets.push(request.postDataJSON());saved=true;configured=true;
   return send({enabled:false,requested:false,can_enable:true,can_disable:false,can_manage:true,
    can_configure:true,credentials_saved:true,phase:'disabled'});
  }
  if(url.pathname==='/api/cisco-checker'){
   if(request.method()==='PUT'){const payload=request.postDataJSON();writes.push(payload);enabled=payload.enabled;}
   return send({enabled:configured&&enabled,requested:enabled,can_enable:configured,can_disable:enabled,
    can_manage:operator,can_configure:operator,credentials_saved:saved,phase:!configured?'unconfigured':enabled?'active':'disabled',
    last_lookup_at:'2026-12-10T12:00:37Z',last_lookup_confirmed:false});
  }
  if(request.method()!=='GET')return route.abort();
  switch(url.pathname){
   case '/auth/session':return send({authenticated:true,can_manage_accounts:operator});
   case '/api/context':return send({tenant_id:'a',name:'Synthetic customer',can_assign_team:operator});
   case '/api/msp/workspaces':return list([{id:'a',name:'Synthetic customer',can_manage:operator}]);
   case '/api/fortinet-lifecycle':return send({});
   default:return /^\/(?:api|auth)\//.test(url.pathname)?list([]):route.continue();
  }
 });
 const card=page.getByLabel('Cisco Software Checker',{exact:true});
 const toggle=card.getByRole('switch',{name:'Authenticated Cisco lookups',exact:true});
 const open=()=>page.goto('/#/settings/sources');
 await open();
 await expect(card).toBeVisible();
 await expect(page.locator('html')).toHaveClass('cds--g100');
 await expect(card.getByRole('status')).toHaveText('Credentials required');
 await expect(toggle).toBeDisabled();
 await card.screenshot({path:info.outputPath('unconfigured.png')});
 const details=card.getByRole('button',{name:'Details for Cisco Software Checker',exact:true});
 await expect(details).toHaveAttribute('aria-expanded','false');
 await details.press('Enter');
 await expect(details).toHaveAttribute('aria-expanded','true');
 const edit=card.getByRole('button',{name:'Configure Cisco API credentials',exact:true});
 if(width===1512)await edit.press('Enter');else await edit.click();
 const form=card.getByRole('form',{name:'Cisco API credentials'});
 await form.getByLabel('Client ID',{exact:true}).fill('synthetic-client');
 const secret=form.getByLabel('Client secret',{exact:true});
 await expect(secret).toHaveAttribute('type','password');
 await secret.fill('synthetic-secret');
 await form.getByRole('button',{name:'Save credentials',exact:true}).click();
 await expect(card).toContainText('Cisco API credentials saved.');
 await expect(form).toHaveCount(0);
 await expect(card.getByRole('button',{name:'Replace Cisco API credentials',exact:true})).toBeFocused();
 expect(secrets).toEqual([{client_id:'synthetic-client',client_secret:'synthetic-secret'}]);
 expect(writes).toEqual([]);
 await page.reload();
 await expect(toggle).toBeEnabled();
 await assertBlankToggleArea(page,toggle,{lightReviewPath:width===1512?info.outputPath('checker-switch-light.png'):undefined});
 expect(writes).toEqual([]);
 await toggle.focus();
 await page.keyboard.press('Space');
 await expect(toggle).toBeChecked();
 await expect(toggle).toBeFocused();
 await expect(card.getByRole('status')).toHaveText('Active');
 await expect(card).toContainText('Last successful lookup: 2026-12-10 07:00:37 (fix not confirmed).');
 await card.screenshot({path:info.outputPath('enabled.png')});
 await page.keyboard.press('Space');
 await expect(toggle).not.toBeChecked();
 await expect(card.getByRole('status')).toHaveText('Paused');
 expect(writes).toEqual([{enabled:true},{enabled:false}]);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 operator=false;
 await page.reload();
 await expect(card.getByRole('status')).toHaveText('Paused');
 await expect(toggle).toHaveCount(0);
 await expect(card.getByRole('button',{name:'Replace Cisco API credentials',exact:true})).toHaveCount(0);
 expect(errors).toEqual([]);
});

// Independently exercise the configured compact switch, without depending on
// the separate credential-form submission/focus workflow.
for(const width of [390,320])test('configured compact Cisco switch ignores row whitespace at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 let enabled=false;const writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(path==='/api/cisco-checker'){
   if(request.method()==='PUT'){enabled=request.postDataJSON().enabled;writes.push(enabled);}
   return route.fulfill({json:{enabled,requested:enabled,can_enable:true,can_disable:enabled,can_manage:true,
    can_configure:true,credentials_saved:true,phase:enabled?'active':'disabled'}});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/sources');
 const row=page.getByLabel('Cisco Software Checker',{exact:true});
 const toggle=row.getByRole('switch',{name:'Authenticated Cisco lookups'});
 await expect(toggle).not.toBeChecked();
 for(const theme of ['dark','light']){
  if(theme==='light')await page.getByRole('button',{name:'Light mode',exact:true}).click();
  const count=writes.length;
  await assertBlankToggleArea(page,toggle);
  expect(writes).toHaveLength(count);
  await row.getByText('Off',{exact:true}).click();
  await expect(toggle).toBeChecked();
  await row.screenshot({path:info.outputPath('configured-'+theme+'.png'),animations:'disabled'});
  await toggle.press('Space');await expect(toggle).not.toBeChecked();
  expect(writes.slice(count)).toEqual([true,false]);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 }
});
