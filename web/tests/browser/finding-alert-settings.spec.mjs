import {expect,test} from '@playwright/test';
import {assertBlankToggleArea} from './toggle-hitarea.mjs';

for(const width of [1440,390,320])test('notification settings opt in and save '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:1000});
 const customer='00000000-0000-0000-0000-000000000001',recipient='00000000-0000-0000-0000-000000000002';
 let subscription=null,saves=0;
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname,searchParams}=new URL(request.url());
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(pathname==='/api/settings/smtp')return route.fulfill({json:{managed:true,can_manage:true,source:'settings',enabled:true,host:'smtp.example.test',sender:'beacon@example.test'}});
  if(pathname==='/api/msp/workspaces')return route.fulfill({json:{items:[{id:customer,name:'Synthetic Customer',can_manage:true}],has_more:false}});
  if(pathname==='/api/settings/vulnerability-notifications'){
   expect(searchParams.get('workspace_id')).toBe(customer);
   if(request.method()==='PUT'){
    const form=request.postDataJSON();
    expect(form.recipient).toBe(recipient);expect(form.critical).toBe(false);expect(form.high).toBe(true);expect(form.kev).toBe(false);
    subscription={...form,recipient_id:form.recipient,recipient_valid:true};saves++;
   }
   return route.fulfill({json:{subscription,recipients:[{principal_id:recipient,name:'demo-operator'}],last_result:subscription?{status:'ACCEPTED',completed_at:'2026-12-29T11:00:00Z'}:null}});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/notifications/legacy-internal');
 if(width===390){await page.getByRole('button',{name:'Light mode',exact:true}).click();await expect(page.locator('html')).toHaveClass('cds--white');}
 const panel=page.getByRole('region',{name:'Vulnerability notifications'}).or(page.locator('[aria-label="Vulnerability notifications"]')).first();
 await expect(panel).toBeVisible();
 await panel.getByLabel('Customer',{exact:true}).selectOption(customer);
 await expect(panel.getByRole('switch',{name:'Email notifications'})).toHaveAttribute('aria-checked','false');
 await assertBlankToggleArea(page,panel.getByRole('switch',{name:'Email notifications'}),{lightReviewPath:width===1440?testInfo.outputPath('legacy-switch-light.png'):undefined});
 await panel.getByRole('switch',{name:'Email notifications'}).press('Space');
 await panel.getByLabel('Recipient',{exact:true}).selectOption(recipient);
 await panel.getByRole('checkbox',{name:'Critical severity'}).press('Space');
 await expect(panel.getByRole('checkbox',{name:'Critical severity'})).not.toBeChecked();
 await expect(panel.getByRole('checkbox',{name:'High severity'})).not.toBeChecked();
 await panel.getByRole('checkbox',{name:'CISA KEV'}).press('Space');
 await expect(panel.getByRole('button',{name:'Save notifications'})).toBeDisabled();
 await panel.getByRole('checkbox',{name:'High severity'}).press('Space');
 await panel.getByRole('button',{name:'Save notifications'}).press('Enter');
 await expect(panel).toContainText('Notification settings saved.');
 expect(saves).toBe(1);
 await expect(panel.getByText(/^Last result: Accepted by relay, /)).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await panel.screenshot({path:testInfo.outputPath('finding-alert-settings.png'),animations:'disabled'});
 await panel.getByRole('switch',{name:'Email notifications'}).press('Space');
 await panel.getByRole('button',{name:'Save notifications'}).click();
 await expect(panel).toContainText('Notification settings saved.');
 expect(saves).toBe(2);
});

for(const width of [1440,390])test('synthetic notification requires an explicit recipient '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const requests=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(path==='/api/settings/smtp')return route.fulfill({json:{can_manage:true,can_manage_alerts:true,source:'settings',enabled:true,worker_ready:true}});
  if(path==='/api/settings/smtp/test'){requests.push(request.postDataJSON());return route.fulfill({json:{id:'synthetic',status:'QUEUED'}});}
  if(path==='/api/settings/smtp/test/synthetic')return route.fulfill({json:{status:'ACCEPTED'}});
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/notifications/recipients');
 const button=page.getByRole('button',{name:'Send test notification'});
 await expect(button).toBeDisabled();
 await page.getByLabel('Recipient email address').fill('recipient@example.test');
 await button.press('Enter');
 await expect(page.getByText('The relay accepted the test notification.',{exact:false})).toBeVisible();
 expect(requests).toHaveLength(1);
 expect(requests[0]).toMatchObject({kind:'notification',recipient:'recipient@example.test'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.getByRole('main').screenshot({path:info.outputPath('notification-test.png')});
});

test('Recipients only loads external customer contact settings',async({page})=>{
 const requests=[];
 const customer='00000000-0000-0000-0000-000000000001';
 await page.route(/\/(?:api|auth)\//,route=>{
  const path=new URL(route.request().url()).pathname;requests.push(path);
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(path==='/api/settings/smtp')return route.fulfill({json:{can_manage:true,can_manage_alerts:true,source:'settings',enabled:true,worker_ready:true}});
  if(path==='/api/msp/workspaces')return route.fulfill({json:{items:[{id:customer,name:'Synthetic Customer',can_manage:true}],has_more:false}});
  if(path==='/api/settings/advisory-recipients')return route.fulfill({json:{items:[],customers:[]}});
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/notifications/recipients');
 await page.getByLabel('Customer',{exact:true}).selectOption(customer);
 await expect(page.getByRole('heading',{name:'Single-customer notification contacts',exact:true})).toBeVisible();
 await expect(page.getByRole('heading',{name:'Internal notifications',exact:true})).toHaveCount(0);
 expect(requests).not.toContain('/api/settings/vulnerability-notifications');
});
