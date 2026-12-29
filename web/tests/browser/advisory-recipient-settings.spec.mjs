import {expect,test} from '@playwright/test';

const path='/api/settings/advisory-recipients';
const publicPath='/api/public/advisory-recipients';
const token='a'.repeat(43);
const customerId=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');
const customers=Array.from({length:34},(_,index)=>({id:customerId(index+1),name:index===0?'Northwind Lab':index===33?'Cedar Test Company':'Customer '+String(index+1).padStart(2,'0')}));
const accounts=[{id:customerId(101),name:'Demo viewer',email_masked:'v•••@example.test',subscribed:false,invitation_status:null},{id:customerId(102),name:'Demo technician',email_masked:'t•••@example.test',subscribed:false,invitation_status:null}];
const externalId=customerId(1000);
async function fixture(page){
 let items=[];const writes=[];
 const response=()=>({items,customers});
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),pathname=new URL(request.url()).pathname,method=request.method();
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(pathname==='/api/settings/smtp')return route.fulfill({json:{managed:true,can_manage:true,source:'settings',enabled:true,worker_ready:true}});
  if(pathname==='/api/msp/workspaces')return route.fulfill({json:{items:customers.map(row=>({...row,can_manage:true})),has_more:false}});
  if(pathname==='/api/settings/vulnerability-notifications')return route.fulfill({json:{subscription:null,recipients:[],last_result:null}});
  if(pathname.startsWith(path)){
   if(method==='GET')return route.fulfill({json:response()});
   const body=request.postData()?request.postDataJSON():null;writes.push({method,pathname,body});
   if(method==='POST'&&pathname===path&&body.kind==='external')items=[{...body,id:externalId,email_masked:'e•••@example.test',verification_status:'PENDING',enabled:false,last_result:null}];
   else if(method==='PUT')items=items.map(row=>({...row,...body}));
   else if(method==='DELETE')items=[];
   else if(pathname.endsWith('/verify'))items=items.map(row=>({...row,verification_status:'PENDING'}));
   return route.fulfill({json:response()});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 return {writes,confirm:()=>{items=items.map(row=>({...row,verification_status:'VERIFIED',enabled:true}));}};
}
for(const width of [1512,1440,1065,390,320])test('external recipient exact selected scope persists across searches '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:950});
 const {writes,confirm}=await fixture(page);
 await page.goto('/#/settings/notifications/recipients');
 const table=page.getByRole('table',{name:'Advisory recipients',exact:true});
 await expect(table).toBeVisible();
 await expect(page.getByText('No advisory recipients configured.')).toBeVisible();
 const toolbar=page.getByRole('group',{name:'Advisory recipients controls',exact:true});
 const add=toolbar.getByRole('button',{name:'Add recipient',exact:true});
 const searchInput=toolbar.getByRole('searchbox',{name:'Search advisory recipients',exact:true});
 await expect(add).toBeVisible();
 await expect(searchInput).toBeVisible();
 if(width>=1065){
  const [searchBox,buttonBox]=await Promise.all([searchInput.boundingBox(),add.boundingBox()]);
  expect(Math.abs(searchBox.y-buttonBox.y)).toBeLessThan(1);
  expect(Math.abs(searchBox.height-buttonBox.height)).toBeLessThan(1);
 }
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await toolbar.scrollIntoViewIfNeeded();
 await page.screenshot({path:testInfo.outputPath('recipient-toolbar.png'),animations:'disabled'});
 await add.press('Enter');
 const dialog=page.getByRole('dialog',{name:'Add recipient',exact:true});
 await expect(dialog.getByRole('radio',{name:'External email address',exact:true})).toHaveCount(0);
 await dialog.getByLabel('Email address',{exact:true}).fill('external@example.test');
 await expect(dialog.getByRole('button',{name:'Add and send confirmation'})).toBeDisabled();
 await expect(dialog.getByRole('heading',{name:'Customers',exact:true})).toBeVisible();
 await expect(dialog.getByRole('heading',{name:'Vendors',exact:true})).toBeVisible();
 await expect(dialog.getByText('3 vendors selected',{exact:true})).toBeVisible();
 const customerTable=dialog.getByRole('table',{name:'Customers',exact:true});
 await expect(customerTable.getByRole('row')).toHaveCount(11);
 const search=dialog.getByPlaceholder('Search customers');
 await search.fill('Northwind');
 await dialog.getByRole('checkbox',{name:'Northwind Lab',exact:true}).press('Space');
 await search.fill('Cedar');
 await dialog.getByRole('checkbox',{name:'Cedar Test Company',exact:true}).press('Space');
 await expect(dialog.getByText('2 customers selected',{exact:true})).toBeVisible();
 await search.fill('Northwind');
 await expect(dialog.getByRole('checkbox',{name:'Northwind Lab',exact:true})).toBeChecked();
 await expect(dialog.getByRole('table',{name:'Customers',exact:true})).toBeVisible();
 await dialog.getByRole('radio',{name:'Selected priorities',exact:true}).press('Space');
 await dialog.getByRole('checkbox',{name:'High',exact:true}).press('Space');
 await dialog.getByRole('checkbox',{name:'CISA KEV',exact:true}).press('Space');
 await dialog.getByRole('checkbox',{name:'Windows Server',exact:true}).press('Space');
 await dialog.getByRole('button',{name:'Collapse Servers',exact:true}).press('Enter');
 await expect(dialog.getByRole('checkbox',{name:'Windows Server',exact:true})).toBeHidden();
 await expect(dialog.getByRole('checkbox',{name:'Servers',exact:true})).not.toBeChecked();
 await dialog.getByRole('button',{name:'Expand Servers',exact:true}).press('Space');
 await expect(dialog.getByRole('checkbox',{name:'Windows Server',exact:true})).not.toBeChecked();
 await page.evaluate(()=>document.fonts.ready);
 const submit=dialog.getByRole('button',{name:'Add and send confirmation'});
 await dialog.locator('.cds--modal-content').evaluate(el=>el.scrollTop=0);
 await page.mouse.move(1,1);
 await dialog.screenshot({path:testInfo.outputPath('recipient-add.png'),animations:'disabled'});
 await submit.click();
 await expect(dialog).toHaveCount(0);
 await expect(table).toContainText('Confirmation queued');
 expect(writes[0].body).toEqual({kind:'external',email:'external@example.test',vendors:['fortinet','cisco'],critical:true,high:true,kev:false,scope:'customers',customer_ids:[customers[0].id,customers[33].id]});
 confirm();await page.reload();
 await expect(table).toContainText('Active');
 await expect(table).toContainText('Northwind Lab, Cedar Test Company');
 await expect(table).toContainText('Critical, High');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath('recipient-list.png'),animations:'disabled',fullPage:true});
 await table.getByRole('button',{name:'Actions for e•••@example.test',exact:true}).press('Enter');
 await page.getByRole('menuitem',{name:'Disable notifications',exact:true}).press('Enter');
 await page.getByRole('dialog',{name:'Disable notifications'}).getByRole('button',{name:'Disable notifications'}).click();
 await expect(table).toContainText('Disabled');
 expect(writes.at(-1).body.enabled).toBe(false);
});
for(const purpose of ['verify','unsubscribe'])test('anonymous advisory recipient '+purpose,async({page})=>{
 const requests=[];
 await page.route(/\/(?:api|auth)\//,route=>{const request=route.request();requests.push({path:new URL(request.url()).pathname,method:request.method(),body:request.postDataJSON(),cookie:request.headers()['cookie']});return route.fulfill({status:204});});
 await page.goto('/#/advisory-recipients/'+purpose+'/'+token);
 const action=page.getByRole('button',{name:purpose==='verify'?'Confirm notifications':'Unsubscribe',exact:true});
 await expect(action).toBeVisible();expect(requests).toEqual([]);expect(new URL(page.url()).hash).toBe('');
 await action.press('Enter');
 await expect(page.getByText(purpose==='verify'?/subscription is confirmed/:/You are unsubscribed/)).toBeVisible();
 expect(requests).toEqual([{path:publicPath+'/'+purpose,method:'POST',body:{token},cookie:undefined}]);
});

test('Recipients never renders account subscriptions even from a legacy response',async({page})=>{
 await page.route(/\/(?:api|auth)\//,route=>{
  const {pathname}=new URL(route.request().url());
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true,username:'Demo operator'}});
  if(pathname==='/api/settings/smtp')return route.fulfill({json:{can_manage_alerts:true,source:'settings',enabled:true}});
  if(pathname===path)return route.fulfill({json:{items:[],customers,accounts:accounts.map((row,index)=>({...row,subscribed:true,is_self:index===0}))}});
  if(pathname==='/api/account/advisory-subscription')return route.fulfill({json:{available:true,enabled:false,vendors:[],email_masked:'v•••@example.test'}});
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/notifications/recipients');
 const table=page.getByRole('table',{name:'Advisory recipients',exact:true});
 await expect(table).toBeVisible();
 for(const account of accounts)await expect(table.getByText(account.name,{exact:true})).toHaveCount(0);
 await expect(table.getByText('User-managed',{exact:true})).toHaveCount(0);
 await expect(table.getByRole('link',{name:'Edit preferences',exact:true})).toHaveCount(0);
 await page.getByRole('button',{name:'Add recipient',exact:true}).click();
 const dialog=page.getByRole('dialog',{name:'Add recipient',exact:true});
 await expect(dialog.getByLabel('Email address',{exact:true})).toBeVisible();
 await expect(dialog.getByRole('radio',{name:'Beacon accounts',exact:true})).toHaveCount(0);
 await dialog.getByRole('button',{name:'Cancel',exact:true}).click();
 await page.getByRole('navigation',{name:'Notification settings'}).getByRole('link',{name:'My notifications',exact:true}).click();
 await expect(page.getByRole('region',{name:'Advisory notifications',exact:true})).toBeVisible();
});
