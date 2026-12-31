import {expect,test} from '@playwright/test';

const sections=[
 ['Teams','Teams indicate responsibility, not access.'],
 ['Users & roles','Local accounts'],
 ['Single sign-on','Saving a draft does not change the active sign-in settings'],
 ['Sources','Detailed sync and catalog status in System status'],
 ['SMTP','Beacon uses the SMTP configuration on the server, if one is set'],
 ['NetBox','NetBox is not available in this deployment'],
 ['Notifications','My notifications'],
 ['HTTPS certificate','Host-managed; this page is read-only.'],
 ['System status','Settings → Sources'],
 ['Audit log','Timestamps and custom ranges use'],
 ['Region settings','These preferences apply to this browser'],
];

async function settingsFixture(page,operator=true,authMode="local",sessionFields={}){
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  if(request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,auth_mode:authMode,can_manage_accounts:operator,can_manage_sso:operator,...sessionFields}});
   case '/api/settings/teams':return route.fulfill({json:{items:['Synthetic network operations'],counts:{'Synthetic network operations':{customers:2,devices:3,retained_customers:1,retained_devices:0}}}});
   case '/api/system/accounts':return items([{id:'synthetic-viewer',username:'synthetic.viewer',roles:['viewer'],status:'Active',comment:'Synthetic account'}]);
   case '/api/system/team-memberships':return route.fulfill({json:{items:[{id:'synthetic-entra',provider:'entra',name:'Synthetic Microsoft user',handle:'synthetic@example.test',role:'Viewer',team:null}],teams:[]}});
   case '/api/settings/entra':return route.fulfill({json:{available:true,active:false,managed:false,redirect_uri:'https://beacon.example.test/auth/callback'}});
   case '/api/sources/msrc':return route.fulfill({json:{available:true,can_manage:true,automatic_enabled:false,status:'COMPLETE',month:'2026-Dec',known_months:36,confirmed_months:1}});
   case '/api/account/advisory-subscription':return route.fulfill({json:{available:false,enabled:false,vendors:[]}});
   case '/api/account/assignment-notifications':return route.fulfill({json:{preference:{available:false,enabled:false},items:[],unread:0,total:0}});
   case '/api/settings/netbox':return route.fulfill({json:{available:false}});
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
 await expect(main).not.toContainText('Manage access and integrations, and check system status.');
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
  const removed={'Users & roles':'Manage accounts, local roles and team membership.','SMTP':'Configure email delivery and send a test email.','Notifications':'Manage email and assignment notifications.'};
  if(removed[section])await expect(main).not.toContainText(removed[section]);
  if(section==='Notifications')await expect(main.getByRole('heading',{name:'Advisory notifications',exact:true})).toBeVisible();
  if(section==='SMTP')await expect(main.getByRole('switch',{name:'SMTP delivery'})).toBeVisible();
  if(section==='System status')await expect(main.getByRole('link',{name:'Settings → Sources',exact:true})).toHaveAttribute('href','#/settings/sources');
  if(section==='HTTPS certificate')await expect(main.getByRole('heading',{name:'Native listener certificate',exact:true})).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await main.screenshot({path:info.outputPath(section.replaceAll(/[^a-zA-Z0-9]+/g,'-')+'.png'),animations:'disabled'});
  if(section==='Sources'){
   const details=main.getByRole('button',{name:'Details for CISA KEV'});
   await expect(main.getByText('2026-12: Synced',{exact:true})).toBeVisible();
   await details.press('Enter');
   await expect(main.getByText('No verified CISA KEV catalog is available.',{exact:false})).toBeVisible();
   await main.screenshot({path:info.outputPath('source-expanded.png'),animations:'disabled'});
   await details.click();
  }
  if(section==='Teams'){
   await expect(main.getByRole('heading',{name:'Teams',exact:true})).toHaveCount(1);
   await expect(main.getByRole('region',{name:'Team assignments',exact:true})).toContainText('Assign users in Users & roles');
  }
  if(section==='Users & roles'){
   const account=main.getByRole('button',{name:'Create account',exact:true});
   const roleButton=main.getByRole('button',{name:'Create role',exact:true});
   await expect(account).toHaveClass(/cds--btn--primary/);
   await expect(roleButton).toHaveClass(/cds--btn--primary/);
   await expect(main.locator('.page-head').getByRole('button',{name:'Create account',exact:true})).toBeVisible();
   await expect(main.locator('.page-head').getByRole('button',{name:'Create role',exact:true})).toHaveCount(0);
   await expect(main.getByRole('region',{name:'Roles',exact:true}).getByRole('button',{name:'Create role',exact:true})).toBeVisible();
   await expect(main.getByRole('table',{name:'Roles',exact:true}).locator('tbody tr')).toHaveCount(3);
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
 await main.getByRole('link',{name:'Back to Settings',exact:true}).click();
 await main.locator('.settings-directory').getByRole('link',{name:'Audit log',exact:true}).click();
 await expect(main).toContainText('Your account cannot view the audit log.');
});

const categories={
 Access:['Teams','Users & roles','Security','Single sign-on'],
 Integrations:['Sources','SMTP','NetBox','Notifications'],
 Operations:['Maintenance','HTTPS certificate','System status','Audit log','Region settings'],
};
for(const [width,light] of [[1512,false],[1065,false],[390,false],[356,false],[355,false],[320,false],[1512,true]])test('Settings links stay above every heading and within categories at '+width+' '+(light?'light':'dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await settingsFixture(page);
 await page.goto('/#/settings');
 const main=page.getByRole('main');
 const hub=main.locator('.settings-directory');
 const back=main.getByRole('link',{name:'Back to Settings',exact:true});
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
 let baselineY;
 for(const [category,links] of Object.entries(categories)){
  await hub.getByRole('link',{name:links[0],exact:true}).press('Enter');
  const nav=main.getByRole('navigation',{name:'Settings navigation: '+category,exact:true});
  let groupHeight,groupLinkBounds;
  for(const name of links){
   const destination=nav.getByRole('link',{name,exact:true});
   const heading=main.getByRole('heading',{name,level:1,exact:true});
   if(name!==links[0]){
    if(width>=1065)await destination.press('Enter');else await destination.click();
   }
   await expect(heading).toBeVisible();
   await expect.poll(()=>page.evaluate(()=>window.scrollY)).toBe(0);
   await expect(main).toBeFocused();
   await expect(nav.getByRole('link')).toHaveText(links);
   await expect(nav.locator('[aria-current=page]')).toHaveText(name);
   const [navBox,headingBox,backBox]=await Promise.all([nav.boundingBox(),heading.boundingBox(),back.boundingBox()]);
   baselineY??=navBox.y;
   groupHeight??=navBox.height;
   const linkBounds=await nav.getByRole('link').evaluateAll(nodes=>nodes.map(el=>{
    const {x,y,width,height}=el.getBoundingClientRect();return [x,y,width,height];
   }));
   groupLinkBounds??=linkBounds;
   linkBounds.forEach((rect,index)=>rect.forEach((value,k)=>expect(Math.abs(value-groupLinkBounds[index][k])).toBeLessThan(1)));
   if(width<672)expect(linkBounds.every(rect=>rect[3]>=44)).toBe(true);
   expect(Math.abs(navBox.y-baselineY)).toBeLessThan(1);
   expect(Math.abs(navBox.height-groupHeight)).toBeLessThan(1);
   expect(navBox.y).toBeGreaterThan(backBox.y+backBox.height-1);
   expect(headingBox.y).toBeGreaterThan(navBox.y+navBox.height);
   expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
   await page.screenshot({path:info.outputPath(name.replaceAll(/[^a-zA-Z0-9]+/g,'-')+'.png'),animations:'disabled'});
   if(name===links[0]&&width===1512){
    await back.focus();
    await page.keyboard.press('Tab');
    await expect(nav.getByRole('link').first()).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(nav.getByRole('link').nth(1)).toBeFocused();
   }
  }
  await back.click();
  await expect(hub).toBeVisible();
 }
 // Contextual links cross groups deliberately; the category navigation remains local.
 await hub.getByRole('link',{name:'Sources',exact:true}).click();
 await main.locator('.page-description').getByRole('link',{name:'System status',exact:true}).click();
 await expect(main.getByRole('navigation',{name:'Settings navigation: Operations'}).locator('[aria-current=page]')).toHaveText('System status');
 await main.getByRole('link',{name:'Settings → Sources',exact:true}).press('Enter');
 await expect(main.getByRole('navigation',{name:'Settings navigation: Integrations'}).locator('[aria-current=page]')).toHaveText('Sources');
 // Same-document history restores the prior category and active destination.
 await page.goBack();
 await expect(main.getByRole('navigation',{name:'Settings navigation: Operations'}).locator('[aria-current=page]')).toHaveText('System status');
 await page.goForward();
 await expect(main.getByRole('navigation',{name:'Settings navigation: Integrations'}).locator('[aria-current=page]')).toHaveText('Sources');
 await main.getByRole('navigation',{name:'Settings navigation: Integrations'}).getByRole('link',{name:'Notifications',exact:true}).click();
 await main.getByRole('navigation',{name:'Notification settings',exact:true}).getByRole('link',{name:'Recipients',exact:true}).click();
 await expect(main.getByRole('navigation',{name:'Settings navigation: Integrations'}).locator('[aria-current=page]')).toHaveText('Notifications');
 await page.reload();
 await expect(main.getByRole('navigation',{name:'Settings navigation: Integrations'}).locator('[aria-current=page]')).toHaveText('Notifications');
 await expect(main.getByRole('navigation',{name:'Notification settings',exact:true}).locator('[aria-current=page]')).toHaveText('Recipients');
});
for(const role of ['viewer','technician','custom-without-audit'])test('Settings categories enforce '+role+' permission visibility',async({page})=>{
 const custom=role==='custom-without-audit';
 await settingsFixture(page,false,'local',{role,...(custom?{restricted_features:true,feature_permissions:['settings_read']}:{} )});
 await page.goto('/#/settings');
 const main=page.getByRole('main'),hub=main.locator('.settings-directory');
 await expect(hub.getByRole('heading',{level:2})).toHaveText(['Integrations','Operations']);
 const operations=['System status',...(!custom?['Audit log']:[]),'Region settings'];
 await hub.getByRole('link',{name:'System status',exact:true}).click();
 await expect(main.getByRole('navigation',{name:'Settings navigation: Operations'}).getByRole('link')).toHaveText(operations);
 await main.getByRole('link',{name:'Settings → Sources',exact:true}).click();
 await expect(main.getByRole('navigation',{name:'Settings navigation: Integrations'}).getByRole('link')).toHaveText(categories.Integrations.filter(name=>name!=='NetBox'));
 await expect(main.getByRole('navigation',{name:'Settings navigation: Access'})).toHaveCount(0);
});
