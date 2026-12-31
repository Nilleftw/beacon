import {expect,test} from '@playwright/test';
import {assertBlankToggleArea} from './toggle-hitarea.mjs';

const path='/api/account/advisory-subscription';
const defaultState={available:true,reason:null,email_masked:'l•••@example.test',enabled:false,vendors:[],last_result:null};
const token='b'.repeat(43);
async function fixture(page,{state=defaultState,mode='local',username='local-user',failure=false}={}){
 const writes=[];let current={...state};
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:mode,username,can_manage_accounts:false}});
  if(pathname==='/api/account/assignment-notifications')return route.fulfill({json:{items:[],unread:0,preference:{enabled:false,available:true}}});
  if(pathname===path){
   if(request.method()==='PUT'){
    const value=request.postDataJSON();writes.push(value);current={...current,...value,...(value.enabled?{reason:null}:{})};
   }
   if(failure)return route.fulfill({status:503,json:{error:{code:'UNAVAILABLE'}}});
   return route.fulfill({json:current});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 return writes;
}
async function open(page){
 await page.getByRole('button',{name:/^Account(?::.*)?$/}).press('Enter');
 await page.getByRole('button',{name:'Notification settings',exact:true}).press('Enter');
 const dialog=page.getByRole('region',{name:'Advisory notifications',exact:true});
 await expect(dialog).toBeVisible();
 return dialog;
}
const check=(dialog,name)=>dialog.getByRole('checkbox',{name,exact:true});
const mixed=async locator=>expect(await locator.evaluate(el=>el.indeterminate)).toBe(true);
const newVendors=['Juniper','Palo Alto Networks','Ubiquiti','MikroTik','HPE Aruba','Netgate'];
const networkIds=['fortinet','cisco','juniper','palo_alto','ubiquiti','mikrotik','hpe','netgate'];
for(const [width,light] of [[1512,false],[1065,false],[390,false],[320,false],[1512,true],[390,true]])test('own vendor subscription uses derived checkboxes and explicit save '+width+(light?' light':' dark'),async({page},testInfo)=>{
 await page.setViewportSize({width,height:1000});
 const writes=await fixture(page);await page.goto('/#/settings');
 if(light){await page.getByRole('button',{name:'Light mode',exact:true}).click();await expect(page.locator('html')).toHaveClass('cds--white');}
 let dialog=await open(page);
 await expect(dialog).toContainText('l•••@example.test');
 await expect(dialog.getByRole('switch',{name:'Personal advisory notifications'})).toHaveAttribute('aria-checked','false');
 await expect(check(dialog,'All vendors')).toBeDisabled();
 await expect(dialog.getByRole('button',{name:'Save changes',exact:true})).toBeDisabled();
 await dialog.screenshot({path:testInfo.outputPath('subscription-off.png'),animations:'disabled'});
 await assertBlankToggleArea(page,dialog.getByRole('switch',{name:'Personal advisory notifications'}),{lightReviewPath:width===1512&&!light?testInfo.outputPath('advisory-switch-light.png'):undefined});
 await dialog.getByRole('switch',{name:'Personal advisory notifications'}).press('Space');
 await expect(dialog).toContainText('Select at least one vendor');
 await expect(dialog.getByRole('button',{name:'Save changes',exact:true})).toBeDisabled();
 await expect(dialog.getByRole('heading',{name:'Vendors',exact:true})).toBeVisible();
 await check(dialog,'All vendors').press('Space');
 await expect(dialog.getByText('9 vendors selected',{exact:true})).toBeVisible();
 const groupLabel=dialog.locator('label[for="advisory-subscription-network"]');
 const control=dialog.getByRole('button',{name:'Collapse Network & Security',exact:true});
 const cb=await groupLabel.boundingBox(), arrow=await control.boundingBox();
 expect(arrow.x+arrow.width).toBeLessThanOrEqual(cb.x);
 expect(cb.x-arrow.x).toBeLessThan(72);

 for(const name of ['All vendors','Network & Security','Fortinet','Cisco',...newVendors,'Servers','Windows Server'])await expect(check(dialog,name)).toBeChecked();
 if(width===390)await dialog.locator('label[for="advisory-subscription-cisco"]').click();
 else await check(dialog,'Cisco').press('Space');
 await mixed(check(dialog,'All vendors'));await mixed(check(dialog,'Network & Security'));
 const collapse=dialog.getByRole('button',{name:'Collapse Network & Security',exact:true});
 if(width===390)await collapse.click();else await collapse.press('Enter');
 await expect(check(dialog,'Cisco')).toBeHidden();
 await mixed(check(dialog,'Network & Security'));
 await expect(dialog.getByRole('button',{name:'Expand Network & Security',exact:true})).toHaveAttribute('aria-expanded','false');
 await page.mouse.move(1,1);
 await dialog.screenshot({path:testInfo.outputPath('vendor-groups-collapsed.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Expand Network & Security',exact:true}).press('Space');
 await expect(check(dialog,'Cisco')).not.toBeChecked();
 await expect(check(dialog,'Fortinet')).toBeChecked();

 await expect(check(dialog,'Servers')).toBeChecked();
 await check(dialog,'Servers').press('Space');
 await expect(check(dialog,'Windows Server')).not.toBeChecked();
 await dialog.screenshot({path:testInfo.outputPath('subscription-indeterminate.png'),animations:'disabled'});
 await check(dialog,'Network & Security').press('Space');
 await expect(check(dialog,'Cisco')).toBeChecked();await mixed(check(dialog,'All vendors'));
 expect(writes).toEqual([]);
 await dialog.getByRole('button',{name:'Save changes',exact:true}).click();
 await expect(dialog).toContainText('Notification settings saved.');
 expect(writes).toEqual([{enabled:true,vendors:networkIds}]);
 await page.reload();
 await expect(dialog).toBeVisible();
 await expect(check(dialog,'Network & Security')).toBeChecked();
 await expect(check(dialog,'Windows Server')).not.toBeChecked();
 await dialog.getByRole('switch',{name:'Personal advisory notifications'}).press('Space');
 await dialog.getByRole('button',{name:'Save changes',exact:true}).press('Enter');
 await expect(dialog).toContainText('Notification settings saved.');
 expect(writes.at(-1)).toEqual({enabled:false,vendors:networkIds});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await expect(page.getByRole('navigation',{name:'Notification settings'}).getByRole('link',{name:'Recipients'})).toHaveCount(0);
});
test('saved legacy vendor selection does not subscribe newly supported vendors automatically',async({page},info)=>{
 await page.setViewportSize({width:1512,height:950});
 const writes=await fixture(page,{state:{...defaultState,enabled:true,vendors:['fortinet','cisco','microsoft']}});
 await page.goto('/#/settings');const dialog=await open(page);
 await expect(dialog.getByText('3 vendors selected',{exact:true})).toBeVisible();
 await mixed(check(dialog,'All vendors'));await mixed(check(dialog,'Network & Security'));
 for(const name of newVendors)await expect(check(dialog,name)).not.toBeChecked();
 await expect(check(dialog,'Windows Server')).toBeChecked();
 await expect(dialog.getByRole('button',{name:'Save changes',exact:true})).toBeDisabled();expect(writes).toEqual([]);
 await dialog.screenshot({path:info.outputPath('legacy-selection-preserved.png'),animations:'disabled'});
 await check(dialog,'HPE Aruba').press('Space');
 await dialog.getByRole('button',{name:'Save changes',exact:true}).click();
 await expect(dialog).toContainText('Notification settings saved.');
 expect(writes).toEqual([{enabled:true,vendors:['fortinet','cisco','hpe','microsoft']}]);
 await page.reload();await expect(check(dialog,'HPE Aruba')).toBeChecked();await expect(check(dialog,'Netgate')).not.toBeChecked();
});
test('Entra account shows unavailable explanation without writes',async({page},testInfo)=>{
 await page.setViewportSize({width:1440,height:900});
 const writes=await fixture(page,{mode:'entra',state:{...defaultState,available:false,reason:'ENTRA_NOT_SUPPORTED',email_masked:null}});
 await page.goto('/#/settings');const dialog=await open(page);
 await expect(dialog).toContainText('Microsoft Entra ID');
 await expect(dialog.getByRole('switch',{name:'Personal advisory notifications'})).toHaveCount(0);
 await expect(dialog.getByRole('button',{name:'Save changes',exact:true})).toBeDisabled();
 await dialog.screenshot({path:testInfo.outputPath('subscription-entra.png'),animations:'disabled'});expect(writes).toEqual([]);
});
test('formerly eligible account can disable even after losing its verified address',async({page},testInfo)=>{
 await page.setViewportSize({width:320,height:820});
 const writes=await fixture(page,{state:{...defaultState,available:false,reason:'VERIFY_EMAIL',email_masked:null,enabled:true,vendors:['microsoft']}});
 await page.goto('/#/settings');const dialog=await open(page);
 await expect(dialog).toContainText('Verify your recovery email');
 await expect(check(dialog,'Windows Server')).toBeDisabled();
 await dialog.getByRole('switch',{name:'Personal advisory notifications'}).press('Space');
 await dialog.getByRole('button',{name:'Save changes',exact:true}).press('Enter');
 expect(writes).toEqual([{enabled:false,vendors:['microsoft']}]);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(320);
 await dialog.screenshot({path:testInfo.outputPath('subscription-disabled-unavailable.png'),animations:'disabled'});
});
test('long masked address and last result fit narrow dialog',async({page},testInfo)=>{
 await page.setViewportSize({width:320,height:820});
 await fixture(page,{state:{...defaultState,email_masked:'l•••@'+('long-domain-segment.'.repeat(6))+'example.test',enabled:true,vendors:['fortinet'],last_result:{status:'ACCEPTED',created_at:'2026-12-24T11:00:00Z',completed_at:'2026-12-24T11:00:01Z'}}});
 await page.goto('/#/settings');const dialog=await open(page);
 await expect(dialog).toContainText('Accepted by relay');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(320);
 await dialog.getByText(/Last result:/).scrollIntoViewIfNeeded();
 await dialog.screenshot({path:testInfo.outputPath('subscription-long-320.png'),animations:'disabled'});
});
test('failed subscription load differs from off and cannot save',async({page})=>{
 const writes=await fixture(page,{failure:true});await page.goto('/#/settings');const dialog=await open(page);
 await expect(dialog).toContainText('Unable to load your notification settings');
 await expect(dialog.getByRole('button',{name:'Save changes',exact:true})).toBeDisabled();expect(writes).toEqual([]);
});
for(const width of [1440,390])test('public personal unsubscribe requires explicit anonymous POST '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:820});
 const requests=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),pathname=new URL(request.url()).pathname;
  requests.push({pathname,method:request.method(),body:request.postData()?request.postDataJSON():null,cookie:request.headers()['cookie'],referrer:request.headers()['referer']});
  return route.fulfill({status:204});
 });
 await page.addInitScript(()=>{document.cookie='fixture-session=sensitive-synthetic; Path=/';});
 await page.goto('/#/advisory-subscription/unsubscribe/'+token);
 await expect(page.getByRole('heading',{name:'Unsubscribe from advisory notifications'})).toBeVisible();
 if(width===390){await page.getByRole('button',{name:'Light mode',exact:true}).click();await expect(page.locator('html')).toHaveClass('cds--white');}
 expect(new URL(page.url()).hash).toBe('');expect(requests).toEqual([]);
 const logo=page.getByRole('img',{name:'Beacon',exact:true});
 await expect(logo).toHaveAttribute('src',new RegExp('wordmark-on-'+(width===390?'light':'dark')+'\\.svg$'));
 await logo.evaluate(image=>image.decode());
 await page.screenshot({path:testInfo.outputPath('personal-unsubscribe-before.png'),animations:'disabled'});
 const button=page.getByRole('button',{name:'Unsubscribe',exact:true});
 if(width===1440)await button.press('Enter');else await button.click();
 await expect(page.getByText('You are unsubscribed from personal advisory notifications.')).toBeVisible();
 expect(requests).toEqual([{pathname:'/api/public/advisory-subscription/unsubscribe',method:'POST',body:{token},cookie:undefined,referrer:undefined}]);
 expect(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage,history.state]))).not.toContain(token);
 await page.screenshot({path:testInfo.outputPath('personal-unsubscribe-after.png'),animations:'disabled'});
});
test('malformed personal link never loads account or sends request',async({page})=>{
 const requests=[];await page.route(/\/(?:api|auth)\//,route=>{requests.push(route.request().url());return route.fulfill({status:204});});
 await page.goto('/#/advisory-subscription/unsubscribe/invalid');
 await expect(page.getByText('This notification link is invalid.')).toBeVisible();
 expect(new URL(page.url()).hash).toBe('');expect(requests).toEqual([]);
});

test('verified address changed requires deliberate fresh opt-in',async({page},testInfo)=>{
 const writes=await fixture(page,{state:{...defaultState,available:true,reason:'ADDRESS_CHANGED',enabled:false,vendors:['cisco']}});
 await page.goto('/#/settings');const dialog=await open(page);
 await expect(dialog).toContainText('Verified email changed');
 await expect(dialog.getByRole('button',{name:'Save changes',exact:true})).toBeDisabled();
 await dialog.getByRole('switch',{name:'Personal advisory notifications'}).press('Space');
 await expect(check(dialog,'Cisco')).toBeChecked();
 await dialog.getByRole('button',{name:'Save changes',exact:true}).click();
 await expect(dialog).toContainText('Notification settings saved.');
 expect(writes).toEqual([{enabled:true,vendors:['cisco']}]);
 await dialog.screenshot({path:testInfo.outputPath('subscription-email-changed.png'),animations:'disabled'});
});
test('personal unsubscribe entered in an authenticated tab unmounts app',async({page})=>{
 const requests=[];await fixture(page);
 await page.route('**/api/public/advisory-subscription/unsubscribe',route=>{
  const request=route.request();requests.push({body:request.postDataJSON(),cookie:request.headers()['cookie']});return route.fulfill({status:204});
 });
 await page.addInitScript(()=>{document.cookie='fixture-session=sensitive-synthetic; Path=/';});
 await page.goto('/#/settings');await expect(page.getByRole('heading',{name:'Settings',exact:true})).toBeVisible();
 await page.evaluate(value=>{location.hash='/advisory-subscription/unsubscribe/'+value;},token);
 await expect(page.getByRole('heading',{name:'Unsubscribe from advisory notifications'})).toBeVisible();
 await expect(page.getByRole('navigation',{name:'Beacon navigation'})).toHaveCount(0);
 expect(new URL(page.url()).hash).toBe('');expect(requests).toEqual([]);
 await page.getByRole('button',{name:'Unsubscribe',exact:true}).press('Enter');
 await expect(page.getByText('You are unsubscribed from personal advisory notifications.')).toBeVisible();
 expect(requests).toEqual([{body:{token},cookie:undefined}]);
});
for(const width of [1440,320])test('Entra verifies a mailbox before enabling via keyboard '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const state={...defaultState,available:false,reason:'ENTRA_VERIFY',email_masked:null,entra:true,
  pending:false};
 const writes=await fixture(page,{mode:'entra',state});
 await page.route('**/api/account/advisory-subscription/mailbox',route=>{
  const data=route.request().postDataJSON();writes.push(data);
  return route.fulfill({json:data.email?{...state,pending:true}:{...state,...defaultState,verification:'proof'}});
 });
 await page.goto('/#/settings');
 const dialog=await open(page);
 await expect(dialog.getByText('Verify your email',{exact:true})).toBeVisible();
 await dialog.screenshot({path:info.outputPath('entra-verify-email.png'),animations:'disabled'});
 await expect(dialog.getByRole('switch')).toHaveCount(0);
 await dialog.getByLabel('Notification email').fill('lab@example.test');
 await page.keyboard.press('Tab');await page.keyboard.press('Enter');
 await expect(dialog.getByText('Check your email',{exact:true})).toBeVisible();
 await dialog.getByLabel('Verification code').fill('a'.repeat(32));
 await dialog.screenshot({path:info.outputPath('entra-proof.png'),animations:'disabled'});
 await page.keyboard.press('Tab');await page.keyboard.press('Enter');
 await dialog.getByRole('switch').press('Space');
 await check(dialog,'Servers').press('Space');
 await dialog.screenshot({path:info.outputPath('entra-enabled.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Save changes',exact:true}).press('Enter');
 await expect(dialog).toContainText('Notification settings saved');
 expect(writes).toEqual([{email:'lab@example.test'},{code:'a'.repeat(32)},
  {enabled:true,vendors:['microsoft'],verification:'proof'}]);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await expect(page.getByRole('navigation',{name:'Notification settings'}).getByRole('link',{name:'Recipients'})).toHaveCount(0);
});

for(const width of [1440,320])test('Microsoft account requests automatic access check '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 let state={...defaultState,available:false,reason:'ENTRA_SYNC_REQUIRED',email_masked:null,sync_status:'AVAILABLE'};
 const writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const r=route.request(),pathname=new URL(r.url()).pathname;
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'entra',username:'Viewer',can_manage_accounts:false}});
  if(pathname===path)return route.fulfill({json:state});
  if(pathname===path+'/sync'){
   writes.push(r.method());state={...state,reason:'ENTRA_SYNC_PENDING'};return route.fulfill({json:state});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings');const dialog=await open(page);
 await expect(dialog.getByRole('button',{name:'Save changes',exact:true})).toBeDisabled();
 await expect(dialog.getByLabel('Notification email')).toHaveCount(0);
 await dialog.screenshot({path:info.outputPath('entra-sync-required.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Check Microsoft access'}).press('Enter');
 await expect(dialog).toContainText('Your account access is being checked automatically');
 await dialog.screenshot({path:info.outputPath('entra-sync-pending.png'),animations:'disabled'});
 state={...state,entra:true,reason:'ENTRA_VERIFY',pending:false};
 await expect(dialog.getByLabel('Notification email')).toBeVisible({timeout:8000});
 expect(writes).toEqual(['POST']);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await expect(page.getByRole('navigation',{name:'Notification settings'}).getByRole('link',{name:'Recipients'})).toHaveCount(0);
 await dialog.screenshot({path:info.outputPath('entra-sync-ready.png'),animations:'disabled'});
});

for(const width of [1440,390,320])test('own customer scope shares persistent customer selection '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:950});
 const customers=Array.from({length:34},(_,index)=>({id:'00000000-0000-4000-8000-'+String(index+1).padStart(12,'0'),name:index===0?'Northwind Lab':index===33?'Cedar Test Company':'Customer '+String(index+1).padStart(2,'0')}));
 const writes=await fixture(page,{state:{...defaultState,scope:'all',customer_ids:[],customers}});
 await page.goto('/#/settings');const dialog=await open(page);
 await assertBlankToggleArea(page,dialog.getByRole('switch',{name:'Personal advisory notifications'}));
 await dialog.getByRole('switch',{name:'Personal advisory notifications'}).press('Space');
 await dialog.getByRole('checkbox',{name:'Cisco',exact:true}).press('Space');
 const table=dialog.getByRole('table',{name:'Customers',exact:true});
 await expect(table.getByRole('row')).toHaveCount(11);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.mouse.move(1,1);
 await page.screenshot({path:testInfo.outputPath('customer-table-default.png'),animations:'disabled',fullPage:true});
 const pageSize=dialog.getByLabel(/Items per page/i);
 await expect(pageSize).toHaveValue('10');
 await pageSize.selectOption('25');
 await expect(table.getByRole('row')).toHaveCount(26);
 await pageSize.selectOption('50');
 await expect(table.getByRole('row')).toHaveCount(35);
 await pageSize.selectOption('10');
 await expect(table.getByRole('row')).toHaveCount(11);
 await expect(table.getByRole('checkbox',{name:'Deselect all customers'})).toBeChecked();
 await table.getByRole('checkbox',{name:'Deselect all customers'}).press('Space');
 await expect(dialog.getByRole('button',{name:'Save changes',exact:true})).toBeDisabled();
 const search=dialog.getByPlaceholder('Search customers');
 await search.fill('Northwind');await check(dialog,'Northwind Lab').press('Space');
 await search.fill('');
 await expect(table.getByRole('row')).toHaveCount(11);
 await dialog.getByRole('button',{name:'Next page',exact:true}).press('Enter');
 await expect(table.getByRole('row')).toHaveCount(11);
 await dialog.getByRole('button',{name:'Previous page',exact:true}).press('Enter');
 await expect(check(dialog,'Northwind Lab')).toBeChecked();
 await search.fill('Cedar');await check(dialog,'Cedar Test Company').press('Space');
 await expect(dialog.getByText('2 customers selected',{exact:true})).toBeVisible();
 await search.fill('Northwind');await expect(check(dialog,'Northwind Lab')).toBeChecked();
 await page.evaluate(()=>window.scrollTo(0,0));await page.mouse.move(1,1);
 await dialog.screenshot({path:testInfo.outputPath('personal-customer-scope.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Save changes',exact:true}).press('Enter');
 await expect(dialog).toContainText('Notification settings saved.');
 expect(writes.at(-1)).toEqual({enabled:true,vendors:['cisco'],scope:'customers',customer_ids:[customers[0].id,customers[33].id]});
 await table.getByRole('checkbox',{name:'Select all customers'}).press('Space');
 await dialog.getByRole('button',{name:'Save changes',exact:true}).click();
 expect(writes.at(-1)).toEqual({enabled:true,vendors:['cisco'],scope:'all',customer_ids:[]});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await expect(page.getByRole('navigation',{name:'Notification settings'}).getByRole('link',{name:'Recipients'})).toHaveCount(0);
});

test('restricted Viewer notification entry cannot open recipients or call administrator APIs',async({page})=>{
 const requests=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),pathname=new URL(request.url()).pathname;requests.push(pathname);
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',username:'Reader',restricted_features:true,feature_permissions:['advisories_read']}});
  if(pathname===path)return route.fulfill({json:defaultState});
  if(pathname==='/api/account/assignment-notifications')return route.fulfill({json:{items:[],unread:0,preference:{enabled:false,available:true}}});
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/notifications/recipients');
 await expect(page.getByRole('region',{name:'Advisory notifications',exact:true})).toBeVisible();
 await expect(page.getByRole('link',{name:'Recipients',exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Add recipient',exact:true})).toHaveCount(0);
 expect(requests).not.toContain('/api/settings/advisory-recipients');
 expect(requests).not.toContain('/api/settings/smtp');
 await page.getByRole('button',{name:'Notifications',exact:true}).click();
 await page.getByRole('region',{name:'Notifications',exact:true}).getByRole('link',{name:'Notification settings'}).click();
 await expect(page).toHaveURL(/#\/settings\/notifications$/);
});

test('all-customer scope can exclude one customer without silently selecting future customers',async({page})=>{
 const customers=Array.from({length:12},(_,i)=>({id:'c'+i,name:'Customer '+i}));
 const writes=await fixture(page,{state:{...defaultState,enabled:true,vendors:['cisco'],scope:'all',customer_ids:[],customers}});
 await page.goto('/#/settings/notifications');
 const section=page.getByRole('region',{name:'Advisory notifications',exact:true});
 const table=section.getByRole('table',{name:'Customers',exact:true});
 await expect(table.getByRole('checkbox',{name:'Customer 0',exact:true})).toBeChecked();
 await table.getByRole('checkbox',{name:'Customer 0',exact:true}).press('Space');
 await expect(section.getByText('11 customers selected',{exact:true})).toBeVisible();
 await section.getByRole('button',{name:'Save changes'}).click();
 expect(writes.at(-1)).toEqual({enabled:true,vendors:['cisco'],scope:'customers',customer_ids:customers.slice(1).map(row=>row.id)});
 await expect(section.getByText('Notification settings saved.',{exact:true})).toBeVisible();
 await expect(section.getByRole('checkbox',{name:'Select all customers'})).toBeEnabled();
 await section.getByRole('checkbox',{name:'Select all customers'}).press('Space');
 await section.getByRole('button',{name:'Save changes'}).click();
 expect(writes.at(-1)).toEqual({enabled:true,vendors:['cisco'],scope:'all',customer_ids:[]});
});
test('large all-customer subscriptions preserve the explicit selection cap',async({page})=>{
 const customers=Array.from({length:502},(_,i)=>({id:'c'+i,name:'Customer '+i}));
 const writes=await fixture(page,{state:{...defaultState,enabled:true,vendors:['cisco'],scope:'all',customer_ids:[],customers}});
 await page.goto('/#/settings/notifications');
 const section=page.getByRole('region',{name:'Advisory notifications',exact:true});
 const table=section.getByRole('table',{name:'Customers'});
 await expect(table.getByRole('checkbox',{name:'Customer 0',exact:true})).toBeDisabled();
 await expect(section.getByText('Clear all to select up to 500 individual customers.')).toBeVisible();
 await table.getByRole('columnheader',{name:'Deselect all customers'}).locator('label').click();
 await expect(table.getByRole('checkbox',{name:'Customer 0',exact:true})).toBeEnabled();
 await table.getByRole('checkbox',{name:'Customer 0',exact:true}).press('Space');
 await section.getByRole('button',{name:'Save changes'}).click();
 expect(writes.at(-1)).toEqual({enabled:true,vendors:['cisco'],scope:'customers',customer_ids:['c0']});
});
