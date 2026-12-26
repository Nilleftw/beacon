import {expect,test} from '@playwright/test';

const sections=[
 ['Teams','They do not control access'],
 ['Users & roles','Manage accounts, local roles and team membership.'],
 ['Single sign-on','Saving a draft does not change the active sign-in settings'],
 ['Sources','Check vendor advisory sync in System status'],
 ['SMTP','Beacon uses the SMTP configuration on the server, if one is set'],
 ['Notifications','Manage email and assignment notifications.'],
 ['System status','see Settings → Sources'],
 ['Audit log','Custom date ranges use the same time zone.'],
 ['Region settings','These preferences apply to this browser'],
];

async function settingsFixture(page,operator=true,authMode="local"){
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  if(request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,auth_mode:authMode,can_manage_accounts:operator,can_manage_sso:operator}});
   case '/api/settings/teams':return route.fulfill({json:{items:['Synthetic network operations'],counts:{'Synthetic network operations':{customers:2,devices:3,retained_customers:1,retained_devices:0}}}});
   case '/api/system/accounts':return items([{id:'synthetic-viewer',username:'synthetic.viewer',roles:['viewer'],status:'Active',comment:'Synthetic account'}]);
   case '/api/system/team-memberships':return route.fulfill({json:{items:[{id:'synthetic-entra',provider:'entra',name:'Synthetic Microsoft user',handle:'synthetic@example.test',role:'Viewer',team:null}],teams:[]}});
   case '/api/settings/entra':return route.fulfill({json:{available:true,active:false,managed:false,redirect_uri:'https://beacon.example.test/auth/callback'}});
   case '/api/sources/msrc':return route.fulfill({json:{available:true,can_manage:true,automatic_enabled:false,status:'COMPLETE',month:'2026-Dec',known_months:36,confirmed_months:1}});
   case '/api/account/advisory-subscription':return route.fulfill({json:{available:false,enabled:false,vendors:[]}});
   case '/api/account/assignment-notifications':return route.fulfill({json:{preference:{available:false,enabled:false},items:[],unread:0,total:0}});
   case '/api/settings/smtp':return route.fulfill({json:{source:'deployment',managed:true,can_manage:operator}});
   case '/api/context':return route.fulfill({json:{running_build_revision:'0123456789abcdef',fortinet_history_enabled:false}});
   case '/api/kev/sync':return route.fulfill({json:{phase:'ready',enabled:true,can_manage:operator}});
   case '/api/fortios-releases/sync':return route.fulfill({json:{phase:'disabled',enabled:false,can_manage:operator}});
   case '/api/audit':return operator?items([]):route.fulfill({status:403,json:{}});
   default:return /\/(?:kev|releases|cisco-checker)\b/.test(pathname)?route.fulfill({json:{phase:'not_configured'}}):items([]);
  }
 });
}
for(const [width,light] of [[1512,false],[390,false],[1512,true]])test('settings copy fits each section at '+width+'px in '+(light?'light':'dark')+' mode',async({page},info)=>{
 await page.setViewportSize({width,height:960});
 await settingsFixture(page,true,light?"local":"entra");
 await page.goto('/#/settings');
 const main=page.getByRole('main');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
 await main.screenshot({path:info.outputPath('settings.png'),animations:'disabled'});
 for(const [section,phrase] of sections){
  // The subpages also contain these links. Wait for the hub to render
  // before choosing a destination, rather than activating a stale local nav.
  await expect(main.getByRole('heading',{name:'Settings',level:1,exact:true})).toBeVisible();
  const destination=main.locator('.settings-directory').getByRole('link',{name:section,exact:true});
  const href=await destination.getAttribute('href');
  if(width===1512)await destination.press('Enter');else await destination.click();
  await expect(main.getByRole('heading',{name:section,level:1,exact:true})).toBeVisible();
  await expect.poll(()=>new URL(page.url()).hash).toBe(href);
  await expect(main).toBeFocused();
  await expect(main).toContainText(phrase);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await main.screenshot({path:info.outputPath(section.replaceAll(/[^a-zA-Z0-9]+/g,'-')+'.png'),animations:'disabled'});
  if(section==='Sources'){
   const details=main.getByRole('button',{name:'Details for CISA KEV'});
   await expect(main.getByText('2026-12 · Synced',{exact:true})).toBeVisible();
   await details.press('Enter');
   await expect(main.getByText('No verified CISA KEV catalog is available.',{exact:false})).toBeVisible();
   await main.screenshot({path:info.outputPath('source-expanded.png'),animations:'disabled'});
   await details.click();
  }
  if(section==='Users & roles'){
   const account=main.getByRole('button',{name:'Create account',exact:true});
   const roleButton=main.getByRole('button',{name:'Create role',exact:true});
   await expect(account).toHaveClass(/cds--btn--primary/);
   await expect(roleButton).toHaveClass(/cds--btn--secondary/);
   const [accountBox,roleBox]=await Promise.all([account.boundingBox(),roleButton.boundingBox()]);
   expect(roleBox.y).toBeGreaterThanOrEqual(accountBox.y+accountBox.height);
   expect(roleBox.x).toBe(accountBox.x);expect(roleBox.width).toBe(accountBox.width);
   await expect(main.getByRole('heading',{name:'Local accounts',level:2})).toBeVisible();
   await expect(main.getByRole('heading',{name:'Microsoft accounts',level:2})).toBeVisible();
   expect(await main.locator('.settings-section-description').first().evaluate(el=>{
    const ref=document.createElement('span');ref.style.color='var(--cds-text-secondary)';el.append(ref);
    const match=getComputedStyle(el).color===getComputedStyle(ref).color;ref.remove();return match;
   })).toBe(true);
   await main.getByRole('button',{name:'Create role'}).click();
   const role=page.getByRole('dialog',{name:'Create role'});
   await expect(role.getByText('Custom-only roles grant just the selected areas.',{exact:false})).toBeVisible();
   await role.screenshot({path:info.outputPath('create-role.png'),animations:'disabled'});
   await role.getByRole('button',{name:'Cancel'}).press('Escape');
   await expect(role).toHaveCount(0);
   await expect(roleButton).toBeFocused();
  }
  expect(await main.locator('.settings-section-description,.page-description').evaluateAll(nodes=>nodes.every(el=>{
   const ref=document.createElement('span');ref.style.color='var(--cds-text-secondary)';el.append(ref);
   const match=getComputedStyle(el).color===getComputedStyle(ref).color;ref.remove();return match;
  }))).toBe(true);
  await main.getByRole('link',{name:'Back to Settings',exact:true}).press('Enter');
  await expect(main.getByRole('heading',{name:'Settings',level:1,exact:true})).toBeVisible();
 }
});

test('read-only SMTP and denied audit do not imply access or delivery state',async({page})=>{
 await settingsFixture(page,false);
 await page.goto('/#/settings');
 const main=page.getByRole('main');
 await expect(main.getByRole('link',{name:'Users & roles',exact:true})).toHaveCount(0);
 await main.getByRole('link',{name:'SMTP',exact:true}).click();
 await expect(main).toContainText('Your account cannot edit SMTP settings or send a test email.');
 await expect(main.getByRole('button',{name:'Save SMTP settings',exact:true})).toHaveCount(0);
 await expect(main.getByRole('button',{name:'Send test email',exact:true})).toHaveCount(0);
 await expect(main).not.toContainText('SMTP delivery is off.');
 await main.getByRole('link',{name:'Audit log',exact:true}).click();
 await expect(main).toContainText('Your account cannot view the audit log.');
});
