import {expect,test} from '@playwright/test';

const customer='00000000-0000-0000-0000-000000000001';
const contact='00000000-0000-0000-0000-000000000002';
const path='/api/settings/notification-contacts';
const publicPath='/api/public/notification-contacts';
const token='a'.repeat(43);

async function fixture(page,seed=[]) {
 const writes=[];let items=seed;
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname,searchParams}=new URL(request.url());
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(pathname==='/api/settings/smtp')return route.fulfill({json:{managed:true,can_manage:true,source:'settings',enabled:true,worker_ready:true,host:'smtp.example.test',sender:'beacon@example.test'}});
  if(pathname==='/api/msp/workspaces')return route.fulfill({json:{items:[{id:customer,name:'Synthetic Customer',can_manage:true}],has_more:false}});
  if(pathname==='/api/settings/vulnerability-notifications')return route.fulfill({json:{subscription:null,recipients:[],last_result:null}});
  if(pathname.startsWith(path)){
   expect(searchParams.get('workspace_id')).toBe(customer);
   const method=request.method();
   if(method==='GET')return route.fulfill({json:{items}});
   const body=request.postData()?request.postDataJSON():null;
   writes.push({method,pathname,body});
   if(method==='POST'&&pathname===path)items=[{id:contact,...body,email_masked:'c***@example.test',verified:false,enabled:false,verification_status:'PENDING',last_result:null}];
   else if(pathname.endsWith('/verify'))items=items.map(row=>({...row,verification_status:'ACCEPTED'}));
   else if(pathname.endsWith('/disable'))items=items.map(row=>({...row,enabled:false,verification_status:row.verified?row.verification_status:'CANCELLED'}));
   else if(method==='DELETE')items=[];
   else if(method==='PUT')items=items.map(row=>({...row,...body,...(body.email?{email_masked:'n***@example.test',verified:false,enabled:false,verification_status:'NOT_REQUESTED'}:{}),...(body.high&&!row.high?{verified:false,enabled:false,verification_status:'NOT_REQUESTED'}:{})}));
   return route.fulfill({status:204});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 return {writes,confirm:()=>{items=items.map(row=>({...row,verified:true,verification_status:'VERIFIED'}));}};
}
async function menu(page,name) {
 await page.getByRole('button',{name:'Actions for Customer contact',exact:true}).click();
 await page.getByText(name,{exact:true}).click();
}
for(const width of [1512,1440,1065,390,320])test('external contact consent and separate subscription '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:1000});
 const {writes,confirm}=await fixture(page);
 await page.goto('/#/settings/notifications/recipients');
 if(width===390){await page.getByRole('button',{name:'Light mode',exact:true}).click();await expect(page.locator('html')).toHaveClass('cds--white');}
 const panel=page.getByRole('region',{name:'Single-customer notification contacts',exact:true});
 await page.getByLabel('Customer',{exact:true}).selectOption(customer);
 await expect(panel).toBeVisible();
 await expect(panel).toContainText('No external contacts for this customer.');
 const controls=panel.getByRole('group',{name:'Contacts controls',exact:true});
 const add=controls.getByRole('button',{name:'Add contact',exact:true});
 await expect(add).toBeVisible();
 const search=controls.getByRole('searchbox',{name:'Search contacts',exact:true});
 await expect(search).toHaveCount(0);
 await expect(panel.getByRole('table',{name:'Contacts',exact:true})).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await panel.screenshot({path:testInfo.outputPath('contact-empty.png'),animations:'disabled'});
 await panel.getByRole('button',{name:'Add contact'}).press('Enter');
 let dialog=page.getByRole('dialog',{name:'Add contact'});
 await dialog.getByLabel('Name',{exact:true}).fill('Customer contact');
 await dialog.getByLabel('Role (optional)').fill('Security coordinator');
 await dialog.getByLabel('Email address',{exact:true}).fill('contact@example.test');
 await expect(dialog).toContainText('The contact will receive a confirmation email. Enable notifications only after confirmation.');
 await expect(dialog).toContainText('Emails include the customer name, CVE IDs and match counts, never hostnames or IP addresses.');
 await expect(dialog).not.toContainText('Confirmation is requested separately after saving.');
 const addEmail=dialog.getByRole('button',{name:'Add & send link'});
 await expect(addEmail).toBeEnabled();await addEmail.focus();await expect(addEmail).toBeFocused();
 expect(await addEmail.evaluate(el=>{const b=el.getBoundingClientRect(),r=document.createRange();r.selectNodeContents(el);return [...r.getClientRects()].every(x=>x.bottom<=b.bottom&&x.right<=b.right&&x.top>=b.top&&x.left>=b.left);})).toBe(true);
 await dialog.screenshot({path:testInfo.outputPath('contact-add.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Add & send link'}).press('Enter');
 await expect(panel).toContainText('Contact added. Confirmation email queued.');
 await expect(panel).toContainText('Confirmation queued');
 expect(writes).toEqual([{method:'POST',pathname:path,body:{name:'Customer contact',role:'Security coordinator',critical:true,high:false,kev:true,email:'contact@example.test'}}]);
 await expect(panel).toContainText('Disabled');
 confirm();await page.reload();await page.getByLabel('Customer',{exact:true}).selectOption(customer);
 await expect(panel).toContainText('Confirmed');
 await expect(search).toBeVisible();
 if(width>=1065){
  const [a,b]=await Promise.all([search.boundingBox(),add.boundingBox()]);
  expect(Math.abs(a.y-b.y)).toBeLessThan(1);
  expect(Math.abs(a.height-b.height)).toBeLessThan(1);
 }
 await expect(panel).toContainText('Disabled');
 await menu(page,'Enable notifications');
 await page.getByRole('dialog',{name:'Enable notifications'}).getByRole('button',{name:'Enable notifications'}).press('Enter');
 await expect(panel).toContainText('Notifications enabled for this contact.');
 await expect(panel).toContainText('Enabled');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await panel.getByRole('button',{name:'Add contact'}).focus();await page.mouse.move(1,1);
 await panel.screenshot({path:testInfo.outputPath('contact-settings.png'),animations:'disabled'});
 await menu(page,'Edit contact');
 dialog=page.getByRole('dialog',{name:'Edit contact'});
 await expect(dialog.getByLabel('New email address (optional)')).toHaveValue('');
 await expect(dialog).toContainText('Editing sends no email.');
 await expect(dialog).toContainText('A new address disables notifications until confirmed and enabled again.');
 await dialog.screenshot({path:testInfo.outputPath('contact-edit.png'),animations:'disabled'});
 await dialog.getByLabel('Role (optional)').fill('Security engineer');
 await dialog.getByRole('button',{name:'Save contact'}).click();
 await expect(panel).toContainText('Contact saved. No email was sent.');
 expect(writes.at(-1).body.email).toBeUndefined();
 expect(writes.at(-1).body.enabled).toBe(true);
 await menu(page,'Edit contact');
 dialog=page.getByRole('dialog',{name:'Edit contact'});
 await expect(dialog.getByRole('checkbox',{name:'High severity'})).not.toBeChecked();
 await dialog.getByRole('checkbox',{name:'High severity'}).press('Space');
 await expect(dialog).toContainText('Adding High severity requires a new confirmation.');
 await dialog.getByRole('button',{name:'Save contact'}).press('Enter');
 await expect(panel).toContainText('Contact saved. Request confirmation for High severity.');
 await expect(panel).toContainText('Not confirmed');
 expect(writes.at(-1).body.high).toBe(true);
 expect(writes.at(-1).body.enabled).toBe(false);
 confirm();await page.reload();await page.getByLabel('Customer',{exact:true}).selectOption(customer);
 await expect(panel).toContainText('Confirmed');
 await menu(page,'Edit contact');
 dialog=page.getByRole('dialog',{name:'Edit contact'});
 await dialog.getByLabel('New email address (optional)').fill('new@example.test');
 await dialog.getByRole('button',{name:'Save contact'}).click();
 await expect(panel).toContainText('n***@example.test');
 expect(writes.at(-1).body.enabled).toBe(false);
 expect(writes.at(-1).body.email).toBe('new@example.test');
 await expect(panel).toContainText('Not confirmed');
 await menu(page,'Request confirmation');
 await page.getByRole('dialog',{name:'Request confirmation'}).getByRole('button',{name:'Request confirmation'}).click();
 await expect(panel).toContainText('Confirmation requested');
 await menu(page,'Cancel confirmation');
 await page.getByRole('dialog',{name:'Cancel confirmation'}).getByRole('button',{name:'Cancel confirmation'}).click();
 await expect(panel).toContainText('Confirmation cancelled');
 confirm();await page.reload();await page.getByLabel('Customer',{exact:true}).selectOption(customer);
 await expect(panel).toContainText('Confirmed');
 await menu(page,'Enable notifications');
 await page.getByRole('dialog',{name:'Enable notifications'}).getByRole('button',{name:'Enable notifications'}).click();
 await expect(panel).toContainText('Enabled');
 await menu(page,'Disable notifications');
 await page.getByRole('dialog',{name:'Disable notifications'}).getByRole('button',{name:'Disable notifications'}).click();
 await expect(panel).toContainText('Notifications disabled for this contact.');
 await menu(page,'Remove contact');
 await page.getByRole('dialog',{name:'Remove contact'}).screenshot({path:testInfo.outputPath('contact-remove.png'),animations:'disabled'});
 await page.getByRole('dialog',{name:'Remove contact'}).getByRole('button',{name:'Remove contact'}).click();
 await expect(panel).toContainText('No external contacts for this customer.');
});
for(const [purpose,width] of [['verify',1440],['unsubscribe',390]])test('anonymous contact link '+purpose,async({page},testInfo)=>{
 await page.setViewportSize({width,height:820});
 const requests=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request();const {pathname}=new URL(request.url());
  requests.push({pathname,method:request.method(),body:request.postData()?request.postDataJSON():null,cookie:request.headers()['cookie'],referrer:request.headers()['referer']});
  return route.fulfill({status:204});
 });
 await page.goto('/#/contact-notifications/'+purpose+'/'+token);
 const verifying=purpose==='verify';
 await expect(page.getByRole('heading',{name:verifying?'Confirm vulnerability notifications':'Unsubscribe from vulnerability notifications'})).toBeVisible();
 if(width===390){await page.getByRole('button',{name:'Light mode',exact:true}).click();await expect(page.locator('html')).toHaveClass('cds--white');}
 expect(new URL(page.url()).hash).toBe('');
 expect(requests).toEqual([]);
 const logo=page.getByRole('img',{name:'Beacon',exact:true});
 await expect(logo).toHaveAttribute('src',new RegExp('wordmark-on-'+(width===390?'light':'dark')+'\\.svg$'));
 await logo.evaluate(image=>image.decode());
 await page.screenshot({path:testInfo.outputPath('contact-link-before.png'),animations:'disabled'});
 const action=page.getByRole('button',{name:verifying?'Confirm notifications':'Unsubscribe',exact:true});
 if(verifying)await action.press('Enter');else await action.click();
 await expect(page.getByText(verifying?/Your consent to receive vulnerability notifications is confirmed/:/You are unsubscribed/)).toBeVisible();
 expect(requests).toEqual([{pathname:publicPath+'/'+purpose,method:'POST',body:{token},cookie:undefined,referrer:undefined}]);
 expect(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage,history.state]))).not.toContain(token);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath('contact-link-after.png'),animations:'disabled'});
});
test('malformed public link never mounts authenticated workspace',async({page})=>{
 const requests=[];await page.route(/\/(?:api|auth)\//,route=>{requests.push(route.request().url());return route.fulfill({status:204});});
 await page.goto('/#/contact-notifications/verify/invalid');
 await expect(page.getByText('This notification link is invalid.')).toBeVisible();
 expect(new URL(page.url()).hash).toBe('');
 expect(requests).toEqual([]);
});

test('public link entered in a signed-in tab drops private UI and omits credentials',async({page})=>{
 const privateRequests=[];
 await fixture(page);
 await page.route('**'+publicPath+'/**',route=>{
  const request=route.request();
  privateRequests.push({path:new URL(request.url()).pathname,cookie:request.headers()['cookie'],body:request.postDataJSON()});
  return route.fulfill({status:204});
 });
 await page.addInitScript(()=>{document.cookie='fixture-session=sensitive-synthetic; Path=/';});
 await page.goto('/#/settings/notifications/recipients');
 await expect(page.getByRole('heading',{name:'Notifications',exact:true})).toBeVisible();
 await page.evaluate(value=>{location.hash='/contact-notifications/verify/'+value;},token);
 await expect(page.getByRole('heading',{name:'Confirm vulnerability notifications'})).toBeVisible();
 await expect(page.getByRole('navigation',{name:'Beacon navigation'})).toHaveCount(0);
 expect(new URL(page.url()).hash).toBe('');
 expect(privateRequests).toEqual([]);
 await page.getByRole('button',{name:'Confirm notifications'}).click();
 await expect(page.getByText(/Your consent to receive vulnerability notifications is confirmed/)).toBeVisible();
 expect(privateRequests).toEqual([{path:publicPath+'/verify',cookie:undefined,body:{token}}]);
});

test('dense compact list with long contact names fits 320px',async({page},testInfo)=>{
 await page.setViewportSize({width:320,height:820});
 const seed=Array.from({length:8},(_,index)=>({id:contact.slice(0,-1)+String(index),name:index===0?'Security coordinator for '+('long-name '.repeat(9)).trim():'Contact '+(index+1),role:index===0?'Responsible for vulnerability mitigation and customer communications':'Coordinator',email_masked:'c•••@'+('long-domain-segment.'.repeat(4))+'example.test',verified:index%2===0,enabled:index%4===0,critical:true,kev:true,verification_status:index%2===0?'VERIFIED':'PENDING',last_result:null}));
 await fixture(page,seed);
 await page.goto('/#/settings/notifications/recipients');
 await page.getByLabel('Customer',{exact:true}).selectOption(customer);
 const panel=page.getByRole('region',{name:'Single-customer notification contacts',exact:true});
 await expect(panel).toContainText('8 contacts');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(320);
 await panel.screenshot({path:testInfo.outputPath('contact-dense.png'),animations:'disabled'});
});

test('pending contact confirmation refreshes quietly without reselecting customer',async({page})=>{
 await page.clock.install();
 const seed=[{id:contact,name:'Customer contact',role:'Coordinator',email_masked:'c•••@example.test',verified:false,enabled:false,critical:true,kev:true,verification_status:'ACCEPTED',last_result:null}];
 const {confirm,writes}=await fixture(page,seed);
 await page.goto('/#/settings/notifications/recipients');
 await page.getByLabel('Customer',{exact:true}).selectOption(customer);
 const panel=page.getByRole('region',{name:'Single-customer notification contacts',exact:true});
 await expect(panel).toContainText('Confirmation requested');
 confirm();
 await page.clock.fastForward(11000);
 await expect(panel).toContainText('Confirmed');
 await expect(panel).toContainText('Disabled');
 expect(writes).toEqual([]);
 await expect(page.getByLabel('Customer',{exact:true})).toHaveValue(customer);
});
