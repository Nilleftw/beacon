import {expect,test} from '@playwright/test';

for(const width of [1512,1065,660,390,320])test('header disclosures are compact and keyboard-operable at '+width+'px',async({page,baseURL},info)=>{
 const origin=new URL(baseURL).origin;
 let signedIn=true;
 await page.setViewportSize({width,height:820});
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  if(url.pathname==='/auth/session')return route.fulfill({json:{authenticated:signedIn,auth_mode:'local',username:'synthetic.operator'}});
  if(request.method()==='POST'&&url.pathname.startsWith('/auth/')&&url.pathname.endsWith('/logout')){
   signedIn=false;return route.fulfill({status:204});
  }
  if(request.method()!=='GET')return route.abort();
  if(url.pathname==='/api/context')return route.fulfill({json:{tenant_id:'sample',name:'Synthetic customer'}});
  if(url.pathname.startsWith('/api/')){
   const items=url.pathname==='/api/teams'?['Network & Security East','Network & Security West','Customer operations and incident coordination']:[];
   return route.fulfill({json:{items,has_more:false,total:items.length}});
  }
  return route.continue();
 });
 await page.goto('/#/assets');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const team=page.getByRole('combobox',{name:/^Team(?:$|:)/});
 const options=page.getByRole('listbox');
 await team.click();
 await expect(options.getByRole('option',{name:'Network & Security East',exact:true})).toBeVisible();
 expect(await options.evaluate(el=>getComputedStyle(el,'::before').content)).toContain('Team');
 const menu=await options.boundingBox();
 const titleHeight=await options.evaluate(el=>parseFloat(getComputedStyle(el,'::before').height));
 expect(titleHeight).toBe(48);
 const teamItem=options.getByRole('option',{name:'All teams',exact:true});
 const rowMetrics=node=>node.evaluate(el=>{const style=getComputedStyle(el);return {
  size:el.getBoundingClientRect().height,fontSize:style.fontSize,fontWeight:style.fontWeight,lineHeight:style.lineHeight,
  color:style.color,background:style.backgroundColor,
 };});
 const teamMetrics=await rowMetrics(teamItem.locator('.cds--list-box__menu-item__option'));
 const teamSelected=await rowMetrics(teamItem);
 expect(teamMetrics.size).toBe(40);
 expect(teamMetrics.fontWeight).toBe('400');
 expect(menu.x).toBeGreaterThanOrEqual(0);
 expect(menu.x+menu.width).toBeLessThanOrEqual(width+1);
 await page.screenshot({path:info.outputPath('team.png'),animations:'disabled'});
 await options.getByRole('option',{name:'Network & Security East',exact:true}).click();
 await expect(options).toBeHidden();
 await team.press('Enter');
 await expect(options).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(options).toBeHidden();
 await expect(team).toBeFocused();
 const account=page.getByRole('button',{name:'Account: synthetic.operator',exact:true});
 const theme=page.getByRole('button',{name:'Light mode',exact:true});
 const [themeIcon,accountIcon]=await Promise.all([theme.locator('svg').boundingBox(),account.locator('svg').first().boundingBox()]);
 expect(themeIcon.width).toBe(20);expect(accountIcon.width).toBe(20);
 const notifications=page.getByRole('button',{name:/^Notifications/});
 const workspace=page.getByRole('button',{name:'Workspace: Network & Security',exact:true});
 const order=[team,theme,...(width>=1056?[page.getByRole('link',{name:'Help',exact:true})]:[]),notifications,account,workspace];
 const boxes=await Promise.all(order.map(x=>x.boundingBox()));
 for(let i=1;i<boxes.length;i++)expect(boxes[i].x).toBeGreaterThanOrEqual(boxes[i-1].x+boxes[i-1].width-1);
 expect(Math.abs(boxes.at(-1).x+boxes.at(-1).width-width)).toBeLessThanOrEqual(1);
 await expect(workspace.locator('svg')).toHaveCount(1);
 await expect(workspace).not.toContainText('Network & Security');
 await workspace.hover();
 await expect(page.getByRole('tooltip',{name:'Workspace: Network & Security'})).toBeVisible();
 await workspace.press('Enter');
 const workspaces=page.getByRole('region',{name:'Workspace',exact:true});
 await expect(workspaces).toBeVisible();
 await expect(workspaces.getByRole('link',{name:'Network & Security',exact:true})).toHaveAttribute('aria-current','true');
 await expect(workspaces.getByRole('link',{name:'Network & Security',exact:true})).toBeFocused();
 await expect(workspaces.getByRole('link',{name:'Network & Security',exact:true}).locator('svg')).toHaveCount(1);
 const workspaceMenu=await workspaces.boundingBox();
 expect(Math.abs(workspaceMenu.width-menu.width)).toBeLessThan(2);
 expect((await workspaces.locator('.workspace-header-panel-title').boundingBox()).height).toBe(titleHeight);
 const workspaceMetrics=await rowMetrics(workspaces.getByRole('link',{name:'Network & Security',exact:true}));
 expect(workspaceMetrics.size).toBe(teamMetrics.size);
 expect(workspaceMetrics.fontSize).toBe(teamMetrics.fontSize);
 expect(workspaceMetrics.fontWeight).toBe(teamMetrics.fontWeight);
 expect(workspaceMetrics.lineHeight).toBe(teamMetrics.lineHeight);
 expect(workspaceMetrics.color).toBe(teamMetrics.color);
 expect(workspaceMetrics.background).toBe(teamSelected.background);
 expect(workspaceMenu.x).toBeGreaterThanOrEqual(0);expect(workspaceMenu.x+workspaceMenu.width).toBeLessThanOrEqual(width+1);
 await page.screenshot({path:info.outputPath('workspace.png'),animations:'disabled'});
 await page.keyboard.press('End');
 await expect(workspaces.getByRole('link',{name:'Servers',exact:true})).toBeFocused();
 await page.keyboard.press('Escape');
 await expect(workspace).toBeFocused();
 await expect(workspaces).toHaveCount(0);
 await workspace.click();
 await workspaces.getByRole('link',{name:'Servers',exact:true}).click();
 await expect(page).toHaveURL(/\?area=servers#\/$/);
 const serversWorkspace=page.getByRole('button',{name:'Workspace: Servers',exact:true});
 await serversWorkspace.press('Enter');
 await expect(page.getByRole('link',{name:'Servers',exact:true})).toHaveAttribute('aria-current','true');
 await page.getByRole('link',{name:'Network & Security',exact:true}).click();
 await expect(page).toHaveURL(/\?area=network#\/$/);

 const notificationPanel=page.getByRole('region',{name:'Notifications',exact:true});
 await notifications.click();
 await expect(notificationPanel.getByText('No unread notifications',{exact:true})).toBeVisible();
 const noticeBox=await notificationPanel.boundingBox();
 expect(Math.abs(noticeBox.width-menu.width)).toBeLessThan(2);
 expect((await notificationPanel.locator('.workspace-header-panel-title').boundingBox()).height).toBe(titleHeight);
 const noticeRow=await rowMetrics(notificationPanel.getByRole('link',{name:'View all notifications'}));
 expect(noticeRow.size).toBe(teamMetrics.size);
 expect(noticeRow.fontSize).toBe(teamMetrics.fontSize);
 expect(noticeRow.fontWeight).toBe(teamMetrics.fontWeight);
 expect(noticeRow.color).toBe(teamMetrics.color);
 await page.mouse.move(1,1);
 await page.screenshot({path:info.outputPath('notifications.png'),animations:'disabled'});
 const panel=page.getByRole('region',{name:'Account',exact:true});
 await account.click();
 await expect(notificationPanel).toHaveCount(0);
 await expect(panel.locator('.workspace-header-panel-title')).toBeVisible();
 await expect(panel.getByText('synthetic.operator')).toBeVisible();
 const logout=panel.getByRole('button',{name:'Log out',exact:true});
 await expect(logout).toBeVisible();
 const box=await panel.boundingBox();
 // The new menu option is one standard Carbon medium (40px) button.
 const subscription=panel.getByRole('button',{name:'Advisory notifications',exact:true});
 expect((await subscription.boundingBox()).height).toBe(40);
 const accountMetrics=await rowMetrics(subscription);
 expect(accountMetrics.fontSize).toBe(teamMetrics.fontSize);
 expect(accountMetrics.fontWeight).toBe(teamMetrics.fontWeight);
 expect(accountMetrics.color).toBe(teamMetrics.color);
 expect(Math.abs(box.width-menu.width)).toBeLessThan(2);
 const identityHeight=(await panel.locator('.workspace-header-panel-title').boundingBox()).height;
 expect(identityHeight).toBe(titleHeight);
 const optionCount=await panel.getByRole('button').count();
 expect(box.height).toBeLessThanOrEqual(identityHeight+40*optionCount+2);
 expect(box.x).toBeGreaterThanOrEqual(0);
 expect(box.x+box.width).toBeLessThanOrEqual(width+1);
 expect(await panel.evaluate(el=>getComputedStyle(el).boxShadow)).not.toBe('none');
 await page.mouse.click(10,250);
 await expect(panel).toBeHidden();
 await account.press('Enter');
 await expect(panel.getByRole('button',{name:'Recovery email',exact:true})).toBeFocused();
 await page.keyboard.press('Tab');
 await expect(panel.getByRole('button',{name:'Advisory notifications',exact:true})).toBeFocused();
 await page.keyboard.press('Tab');
 await expect(panel.getByRole('button',{name:'Assignment notifications',exact:true})).toBeFocused();
 await page.keyboard.press('Tab');
 await expect(logout).toBeFocused();
 await page.screenshot({path:info.outputPath('account.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(panel).toBeHidden();
 await expect(account).toBeFocused();
 await account.press('Enter');
 await page.keyboard.press('Tab');
 await page.keyboard.press('Tab');
 await page.keyboard.press('Tab');
 await page.keyboard.press('Enter');
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
});


const entraSession={authenticated:true,auth_mode:'entra',username:'fixture.opaque@example.test'};
const surname='de la Cruz‑Sjöberg och van der Meer-St. Clair';
const accountLabel='F. '+surname;

async function sessionFixture(page,session) {
 await page.route('**/auth/session',route=>route.fulfill({json:session}));
 await page.route('**/auth/local/recovery',route=>route.fulfill({json:{available:false}}));
 await page.route('**/api/**',route=>route.fulfill({json:{items:[],has_more:false}}));
}

for(const width of [1698,1440,1312,1311,1065,1056,390,320])test('verified Entra name stays readable at '+width+'px',async({page},info)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 await sessionFixture(page,{...entraSession,account_label:accountLabel});
 await page.route('**/api/teams?all_workspaces=true',route=>route.fulfill({json:{items:['Synthetic incident response and infrastructure coordination team for central operations']}}));
 await page.goto('/');
 const header=page.getByRole('banner');
 const team=header.getByRole('combobox',{name:/^Team(?:$|:)/});
 await team.click();
 await page.getByRole('option',{name:'Synthetic incident response and infrastructure coordination team for central operations',exact:true}).click();
 const visibleName=width>=1312;
 if(width<=390||(width>=1056&&width<1312))await expect(team.locator('.header-team-trigger svg')).toHaveCount(1);
 const account=header.getByRole('button',{name:'Account: '+accountLabel,exact:true});
 await expect(account).toBeVisible();
 await expect(account).not.toContainText(entraSession.username);
 const label=account.getByText(accountLabel,{exact:true});
 if(visibleName){
  await expect(label).toBeVisible();
  expect(await label.evaluate(el=>el.clientWidth)).toBeGreaterThan(24);
  const elements=await account.locator('svg, .workspace-account-label').evaluateAll(nodes=>nodes.map(el=>el.getBoundingClientRect().toJSON()));
  expect(elements[0].right).toBeLessThan(elements[1].left);
  expect(elements[1].right).toBeLessThan(elements[2].left);
  expect(elements[2].right).toBeLessThan(width);
 }else{
  await expect(label).toHaveCount(0);
  await expect(account.locator('svg')).toHaveCount(1);
 }
 if(width>=1056){
  const nav=await header.getByRole('navigation',{name:'Beacon navigation'}).boundingBox();
  expect(nav.x+nav.width).toBeLessThanOrEqual((await team.boundingBox()).x+1);
 }
 if(width>=1312){
  expect(await team.locator('.header-team-trigger > svg').first().evaluate(icon=>{
   const visible=icon.closest('.cds--list-box__label').getBoundingClientRect();
   const svg=icon.getBoundingClientRect();
   const name=icon.nextElementSibling;
   const text=name.getBoundingClientRect();
   const chevron=name.nextElementSibling.getBoundingClientRect();
   return svg.left>=visible.left-1&&svg.right<text.left&&name.matches('.header-team-name')&&
    text.width>0&&text.right<chevron.left&&chevron.right<=visible.right+1;
  })).toBe(true);
 }
 await page.screenshot({path:info.outputPath('entra-account-closed.png'),animations:'disabled'});
 await account.press('Enter');
 const panel=page.getByRole('region',{name:'Account',exact:true});
 await expect(panel.getByRole('button',{name:'Advisory notifications',exact:true})).toBeFocused();
 await expect(panel.getByRole('button',{name:'Log out',exact:true})).toBeVisible();
 await expect(panel.getByText(entraSession.username,{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('entra-account-open.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(account).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
});

test('missing verified name shows the exact UPN, never a guessed name',async({page})=>{
 await page.setViewportSize({width:1440,height:982});
 await sessionFixture(page,entraSession);
 await page.goto('/');
 const button=page.getByRole('banner').getByRole('button',{name:'Account: '+entraSession.username,exact:true});
 await expect(button.getByText(entraSession.username,{exact:true})).toBeVisible();
 await button.click();
 await expect(page.getByRole('region',{name:'Account',exact:true}).getByText(entraSession.username,{exact:true})).toBeVisible();
});

for(const theme of ['Dark','Light'])test('desktop Team and account use standard header colors in '+theme+' mode',async({page},info)=>{
 await page.setViewportSize({width:1512,height:982});
 await sessionFixture(page,{authenticated:true,auth_mode:'local',username:'fixture-operator'});
 await page.goto('/');
 if(theme==='Light')await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.locator('html')).toHaveClass(theme==='Light'?'cds--white':'cds--g100');
 const team=page.getByRole('combobox',{name:/^Team(?:$|:)/});
 await expect(team).toHaveAttribute('aria-expanded','false');
 await expect(team).toHaveCSS('background-color','rgba(0, 0, 0, 0)');
 const account=page.getByRole('button',{name:'Account: fixture-operator',exact:true});
 const accountLabel=account.getByText('fixture-operator',{exact:true});
 await expect(accountLabel).toBeVisible();
 await expect(account.locator('svg')).toHaveCount(2);
 await expect(team.locator('.header-team-trigger svg')).toHaveCount(2);
 const nav=page.getByRole('navigation',{name:'Beacon navigation'});
 const inactiveLink=nav.getByRole('link',{name:'Customers',exact:true});
 const {neutralColor,activeColor}=await inactiveLink.evaluate(el=>{
  const reference=document.createElement('span');
  el.append(reference);
  const cssColor=token=>{
   reference.style.color='var('+token+')';
   return getComputedStyle(reference).color;
  };
  const neutralColor=cssColor('--cds-text-secondary'),activeColor=cssColor('--cds-text-primary');
  reference.remove();
  return {neutralColor,activeColor};
 });
 await expect(inactiveLink).toHaveCSS('color',neutralColor);
 await expect(accountLabel).toHaveCSS('color',neutralColor);
 await expect(team).toHaveCSS('color',neutralColor);
 await page.screenshot({path:info.outputPath('team-closed.png'),animations:'disabled'});
 await inactiveLink.hover();
 await expect(inactiveLink).toHaveCSS('color',activeColor);
 await account.hover();
 await account.click();
 const panel=page.getByRole('region',{name:'Account',exact:true});
 await expect(panel).toBeVisible();
 await expect(panel.locator('.workspace-header-panel-title')).toBeVisible();
 await page.mouse.move(100,130);
 await page.screenshot({path:info.outputPath('account-open.png'),animations:'disabled'});
 await account.press('Escape');
 await expect(panel).toHaveCount(0);
 await expect(account).toBeFocused();
 const scroll=await page.evaluate(()=>window.scrollY);
 await team.click();
 await expect(page.getByRole('listbox')).toBeVisible();
 await page.screenshot({path:info.outputPath('team-open.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(team).toBeFocused();
 expect(await page.evaluate(()=>window.scrollY)).toBe(scroll);
});


for(const width of [1512,390,320])test('team picker stays in the header across scoped and global routes at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:844});
 await sessionFixture(page,{authenticated:true,auth_mode:'local',username:'synthetic.operator',can_manage_accounts:true});
 await page.route('**/api/teams?all_workspaces=true',r=>r.fulfill({json:{items:['Synthetic network team']}}));
 await page.route('**/api/assets/import/capabilities',r=>r.fulfill({json:{directory:true,single_customer:true}}));
 await page.goto('/#/settings');
 const team=page.getByRole('combobox',{name:/^Team(?:$|:)/});
 await expect(team).toBeEnabled();
 await team.press('Enter');
 await page.getByRole('option',{name:'Synthetic network team',exact:true}).click();
 const top=(await team.boundingBox()).y;
 const paths=[
  ['#/settings','Settings'],['#/assets/models','Inventory'],
  ['#/assets/import','Import devices'],['#/system','System status'],['#/system/audit','Audit log'],
  ['#/settings/teams','Teams'],
 ];
 for(const [hash,title] of paths){
  await page.evaluate(h=>{location.hash=h;},hash);
  await expect(page.getByRole('heading',{name:title,level:1,exact:true})).toBeVisible();
  await expect(team).toBeVisible();
  expect((await team.boundingBox()).y).toBe(top);
  await expect.poll(()=>page.evaluate(()=>JSON.parse(localStorage.getItem('fortiwatch-workspace-team-v2')))).toBe('Synthetic network team');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  if(hash==='#/assets/models')await expect(page.getByRole('tab',{name:'Models',exact:true})).toHaveAttribute('aria-selected','true');
  if(hash==='#/settings'||hash==='#/assets/models')await page.screenshot({path:info.outputPath(title+'.png')});
 }
 await team.press('Enter');
 await expect(page.getByRole('option',{name:'Synthetic network team',exact:true})).toHaveAttribute('aria-selected','true');
 await page.keyboard.press('Escape');
 await expect(team).toBeFocused();
});

test('missing team preferences do not block global Settings',async({page})=>{
 await sessionFixture(page,{authenticated:true,auth_mode:'local',can_manage_accounts:true});
 await page.addInitScript(()=>localStorage.setItem('fortiwatch-workspace-team-v2',JSON.stringify('Offline team')));
 await page.route('**/api/teams?all_workspaces=true',r=>r.fulfill({status:503,json:{}}));
 await page.goto('/#/settings');
 await expect(page.getByRole('heading',{name:'Settings',level:1,exact:true})).toBeVisible();
 const team=page.getByRole('combobox',{name:/^Team(?:$|:)/});
 await expect(team).toBeVisible();
 await expect(team).toBeDisabled();
});
