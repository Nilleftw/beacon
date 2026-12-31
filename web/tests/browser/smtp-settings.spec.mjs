import {expect,test} from '@playwright/test';
import {assertBlankToggleArea} from './toggle-hitarea.mjs';

for(const width of [1512,390,320])test('SMTP save and explicit test email at '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:982});
 await page.clock.install();
 let state={managed:true,can_manage:true,source:'deployment'};
 let posts=0,saves=0;
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  switch(pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/settings/smtp':
    if(request.method()==='PUT'){
     const {password,...saved}=request.postDataJSON();
     if(saves===0)expect(password).toBe('synthetic-token');
     else expect(password).toBeUndefined();
     state={...state,...saved,source:'settings',secret_set:true};saves++;
    }
    return route.fulfill({json:state});
   case '/api/settings/smtp/test':
    expect(request.method()).toBe('POST');
    expect(request.postDataJSON().recipient).toBe('recipient@example.net');
    posts++;return route.fulfill({json:{id:request.postDataJSON().id,status:'QUEUED'}});
   default:
    if(pathname.startsWith('/api/settings/smtp/test/'))return route.fulfill({json:{status:'ACCEPTED'}});
    return route.fulfill({json:{items:[],total:0,has_more:false}});
  }
 });
 await page.goto('/#/settings');
 const main=page.getByRole('main');
 const link=main.getByRole('link',{name:'SMTP',exact:true});
 if(width===1512)await link.press('Enter');else await link.click();
 await expect(page).toHaveURL(/#\/settings\/smtp$/);
 await expect(main.getByRole('heading',{name:'SMTP',level:1})).toBeVisible();
 const smtp=page.locator('[aria-label="SMTP"]');
 await expect(smtp).toContainText('No settings saved here.');
 await expect(main).not.toContainText('Configure email delivery and send a test email.');
 await expect(smtp.getByText('Leave blank if the relay does not require sign-in.')).toHaveCount(0);
 await expect(page.locator('html')).toHaveClass('cds--g100');
 await assertBlankToggleArea(page,smtp.getByRole('switch',{name:'SMTP delivery'}),{lightReviewPath:width===1512?testInfo.outputPath('smtp-switch-light.png'):undefined});
 expect(saves).toBe(0);expect(posts).toBe(0);
 await smtp.getByRole('switch',{name:'SMTP delivery'}).press('Space');
 await smtp.getByLabel('SMTP server').fill('smtp.example.net');
 await smtp.getByLabel('Encryption').selectOption('implicit');
 await expect(smtp.getByLabel('Port',{exact:true})).toHaveValue('465');
 await smtp.getByLabel('From address').fill('beacon@example.net');
 await smtp.getByLabel('Username (optional)').fill('relay');
 await smtp.getByLabel('Password or SMTP token').fill('synthetic-token');
 await expect(smtp.getByRole('button',{name:'Send test email'})).toHaveCount(0);
 if(width===1512)await smtp.getByRole('button',{name:'Save SMTP settings'}).press('Enter');
 else await smtp.getByRole('button',{name:'Save SMTP settings'}).click();
 await expect(smtp).toContainText('SMTP settings saved. You can now send a test email.');
 await expect(smtp).toContainText('Saved status: SMTP delivery is on.');
 await expect(smtp.getByLabel('Password or SMTP token')).toHaveValue('');
 expect(saves).toBe(1);expect(posts).toBe(0);
 await expect(smtp.getByRole('button',{name:'Send test email'})).toBeEnabled();
 await expect(smtp.getByText('Leave blank to keep the saved credential if the server, port, encryption and username are unchanged.')).toBeVisible();
 await expect(smtp.getByText('Send a Beacon test message to the address below using the saved SMTP settings.')).toHaveCount(0);
 await smtp.locator('label[for="smtp-enabled"] .cds--toggle__switch').click({timeout:4000});
 await expect(smtp).toContainText('Save your changes before sending a test email.');
 await expect(smtp.getByRole('button',{name:'Send test email'})).toBeDisabled();
 await smtp.getByRole('switch',{name:'SMTP delivery'}).press('Space');
 await smtp.getByLabel('Recipient email address').fill('recipient@example.net');
 await smtp.getByRole('button',{name:'Send test email'}).click();
 await expect(smtp).toContainText('Test email queued.');
 await page.clock.fastForward(3500);
 await expect(smtp).toContainText('The relay accepted the test email.');
 expect(posts).toBe(1);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await smtp.screenshot({path:testInfo.outputPath('smtp-settings.png'),animations:'disabled'});
 await smtp.locator('label[for="smtp-enabled"] .cds--toggle__switch').click({timeout:4000});
 await smtp.getByRole('button',{name:'Save SMTP settings'}).click();
 await expect(smtp).toContainText('SMTP settings saved with delivery off.');
 await expect(smtp.getByRole('button',{name:'Send test email'})).toHaveCount(0);
 expect(saves).toBe(2);expect(posts).toBe(1);
 await main.getByRole('link',{name:'Back to Settings',exact:true}).click();
 await main.getByRole('link',{name:'Sources',exact:true}).click();
 await expect(main.getByRole('heading',{name:'Sources',level:1})).toBeVisible();
 await expect(smtp).toHaveCount(0);
});

test('SMTP cannot queue while the diagnostic worker is absent and recovers on heartbeat',async({page})=>{
 await page.clock.install();
 let ready=false,posts=0;
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  if(request.method()==='POST')posts++;
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(pathname==='/api/settings/smtp')return route.fulfill({json:{
   managed:true,can_manage:true,source:'settings',enabled:true,worker_ready:ready,
   host:'relay.example.test',sender:'sender@example.test',tls:'implicit',port:465,
  }});
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/smtp');
 const panel=page.locator('[aria-label="SMTP"]');
 const send=panel.getByRole('button',{name:'Send test email'});
 await expect(panel).toContainText('The SMTP diagnostic service is unavailable.');
 await expect(send).toBeDisabled();
 await panel.getByLabel('Recipient email address').fill('recipient@example.test');
 ready=true;
 await page.clock.fastForward(11000);
 await expect(send).toBeEnabled();
 await expect(panel.getByLabel('Recipient email address')).toHaveValue('recipient@example.test');
 expect(posts).toBe(0);
});
