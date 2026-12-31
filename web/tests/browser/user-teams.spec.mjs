import {test,expect} from '@playwright/test';

for(const width of [1512,390,320])test('assign users to teams and list members at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 const names=['Network operations','Security specialists'];
 const local={id:'local',username:'lab-user',roles:['technician'],status:'Active',comment:'Synthetic account'};
 const entra={id:'entra',provider:'entra',name:'Alex Andersson-Lindgren',display_name:'Alex Andersson-Lindgren',handle:'alex@example.test',team:null,last_verified_role:'analyst',comment:null};
 const user={id:'local',provider:'local',name:'lab-user',team:null};
 const writes=[];
 await page.route(/\/(?:auth|api)\//,route=>{
  const q=route.request(),path=new URL(q.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(path==='/api/system/accounts')return route.fulfill({json:{items:[local],has_more:false}});
  if(path==='/api/settings/teams')return route.fulfill({json:{items:names,counts:Object.fromEntries(names.map(name=>[name,{customers:0,devices:0,retained_customers:0,retained_devices:0}]))}});
  if(path==='/api/system/team-memberships')return route.fulfill({json:{items:[user,entra],teams:names}});
  if(path==='/api/system/microsoft-accounts/entra/comment'&&q.method()==='PUT'){
   const body=q.postDataJSON();
   expect(body.expected_comment).toBe(entra.comment);expect(body.comment).toBe('Synthetic note');
   entra.comment=body.comment;return route.fulfill({status:204});
  }
  if(path.startsWith('/api/system/team-memberships/')&&q.method()==='PUT'){
   const body=q.postDataJSON(),target=path.endsWith('/local')?user:entra;
   expect(body.provider).toBe(target.provider);expect(body.expected_team).toBe(target.team);
   writes.push(body);target.team=body.team;return route.fulfill({status:204});
  }
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 await expect(page.getByRole('table',{name:'Microsoft accounts',exact:true})).toBeVisible();
 await expect(page.getByText('Unassigned',{exact:true})).toHaveCount(2);
 const microsoftTable=page.getByRole('table',{name:'Microsoft accounts'});
 await expect(page.getByRole('searchbox',{name:'Search Microsoft accounts',exact:true})).toBeVisible();
 if(width===1512){
  const localTable=page.getByRole('table',{name:'Local accounts',exact:true});
  const positions=table=>table.locator('thead th').evaluateAll(nodes=>nodes.map(el=>el.getBoundingClientRect().x));
  const [a,b]=await Promise.all([positions(localTable),positions(microsoftTable)]);
  expect(a).toHaveLength(6);expect(b).toHaveLength(6);
  a.forEach((x,i)=>expect(Math.abs(x-b[i])).toBeLessThan(1));
  for(const table of [localTable,microsoftTable]){
   expect(await table.evaluate(el=>{
    const th=el.querySelector('thead th.beacon-column-action'),td=[...el.querySelectorAll('tbody td[data-table-column=action]')].find(cell=>cell.querySelector('button'));
    const label=th.querySelector('.cds--table-header-label'),range=document.createRange();range.selectNodeContents(label);
    const right=th.getBoundingClientRect().right,expected=Number.parseFloat(getComputedStyle(th).paddingInlineEnd);
    return Math.abs(right-range.getBoundingClientRect().right-expected)<1&&
     Math.abs(right-td.querySelector('button').getBoundingClientRect().right-expected)<1;
   })).toBe(true);
  }
 }

 await expect(microsoftTable.getByText(/Technician/)).toBeVisible();
 const editTrigger=page.getByRole('button',{name:'Actions for '+entra.name});
 await (width===1512?editTrigger.press('Enter'):editTrigger.click());
 const edit=page.getByRole('menuitem',{name:'Edit account',exact:true});
 await (width===1512?edit.press('Enter'):edit.click());
 const editDialog=page.getByRole('dialog',{name:'Edit account'});
 await expect(editDialog.getByRole('button',{name:'Save',exact:true})).toBeDisabled();
 await editDialog.getByRole('textbox',{name:'Comment (optional)'}).fill('Synthetic note');
 await page.screenshot({path:info.outputPath('entra-comment.png'),animations:'disabled'});
 await editDialog.getByRole('button',{name:'Save',exact:true}).click();
 await expect(editDialog).toBeHidden();
 await expect(microsoftTable.getByText('Synthetic note',{exact:true})).toBeVisible();

 // The tooltip must not make either scrolling table wider, including long names.
 for(const [tableName,accountName] of [['Local accounts','lab-user'],['Microsoft accounts',entra.name]]){
  const tableRegion=page.getByRole('region',{name:tableName+' table'});
  const trigger=tableRegion.getByRole('button',{name:'Actions for '+accountName});
  await trigger.scrollIntoViewIfNeeded();
  await trigger.hover();
  const tip=page.getByRole('tooltip').filter({hasText:'Actions for '+accountName});
  await expect(tip).toBeVisible();
  expect(await tableRegion.evaluate(el=>el.scrollWidth-el.clientWidth)).toBeLessThanOrEqual(1);
  await page.screenshot({path:info.outputPath(tableName==='Local accounts'?'local-hover.png':'microsoft-hover.png'),animations:'disabled'});
  await page.getByRole('heading',{name:'Users & roles',exact:true}).click();
  await page.mouse.move(1,1);
  await trigger.focus();
  // Programmatic focus after a pointer action is intentionally neutral.
  await expect(tip).toBeHidden();
  await page.keyboard.press('Shift+Tab');
  await page.keyboard.press('Tab');
  await expect(trigger).toBeFocused();
  await expect(tip).toBeVisible();
  expect(await tableRegion.evaluate(el=>el.scrollWidth-el.clientWidth)).toBeLessThanOrEqual(1);
  await trigger.blur();
 }
 async function assign(name,team){
  const button=page.getByRole('button',{name:'Actions for '+name});
  await (width===1512?button.press('Enter'):button.click());
  const item=page.getByRole('menuitem',{name:'Assign team'});
  await (width===1512?item.press('Enter'):item.click());
  const dialog=page.getByRole('dialog',{name:'Assign team'});
  await expect(dialog.getByRole('button',{name:'Save',exact:true})).toBeDisabled();
  await dialog.getByRole('combobox',{name:'Team',exact:true}).selectOption(team);
  await page.screenshot({path:info.outputPath(name==='lab-user'?'local-dialog.png':'entra-dialog.png'),animations:'disabled'});
  await dialog.getByRole('button',{name:'Save',exact:true}).click();
  await expect(dialog).toHaveCount(0);
 }
 await assign('lab-user',names[0]);
 await expect(page.getByRole('table',{name:'Local accounts'}).getByText(names[0],{exact:true})).toBeVisible();
 await assign(entra.name,names[0]);
 await expect(page.getByRole('table',{name:'Microsoft accounts'}).getByText(names[0],{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('users.png'),animations:'disabled'});
 await page.goto('/#/settings/teams');
 const view=page.getByRole('button',{name:'2 users, view members of '+names[0]});
 await expect(view).toHaveText('2 users');
 await expect(page.locator('.settings-team-list li').filter({hasText:names[0]}).getByRole('button',{name:'Delete team'})).toBeDisabled();
 await page.screenshot({path:info.outputPath('teams.png'),animations:'disabled'});
 await (width===1512?view.press('Enter'):view.click());
 const members=page.getByRole('dialog',{name:'Members of '+names[0]});
 await expect(members.getByText(/lab-user, Local/)).toBeVisible();
 await expect(members.getByText(/Alex Andersson-Lindgren.*Microsoft/)).toBeVisible();
 await page.screenshot({path:info.outputPath('members.png'),animations:'disabled'});
 const membership=members.getByRole('link',{name:'Manage membership in Users & roles'});
 const hit=await membership.evaluate(el=>{
  const link=el.getBoundingClientRect(),parent=el.parentElement.getBoundingClientRect();
  return {height:link.height,width:link.width,parent:parent.width};
 });
 expect(hit.height).toBeGreaterThanOrEqual(width<672?44:24);
 expect(hit.width).toBeLessThan(hit.parent);
 if(width===1512)await membership.press('Enter');else await membership.click();
 await expect(page.getByRole('table',{name:'Local accounts'})).toBeVisible();
 await assign('lab-user','');
 await expect(page.getByRole('table',{name:'Local accounts'}).getByText('Unassigned',{exact:true})).toBeVisible();
 expect(writes).toHaveLength(3);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

test('Microsoft account without verified name or effective role is not duplicated',async({page},info)=>{
 await page.setViewportSize({width:1512,height:982});
 await page.route(/\/(?:auth|api)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(path==='/api/system/team-memberships')return route.fulfill({json:{items:[{
   id:'entra',provider:'entra',name:'B.Simon',display_name:'B.Simon',handle:'B.Simon',team:null,
   last_verified_role:null,comment:null}],teams:[]}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 const table=page.getByRole('table',{name:'Microsoft accounts'});
 await expect(table.getByText('B.Simon',{exact:true})).toHaveCount(1);
 await expect(table.locator('[data-table-column="role"]')).toHaveText('Unknown');
 await page.screenshot({path:info.outputPath('unknown-name-role.png'),animations:'disabled'});
 await page.setViewportSize({width:390,height:844});
 const compactName=table.locator('[data-table-column="name"]');
 await expect(compactName.locator('.managed-account-compact')).toBeVisible();
 await expect(table.getByText('B.Simon',{exact:true})).toHaveCount(1);
 await expect(compactName.getByText('Unknown',{exact:true})).toHaveCount(1);
 await expect(compactName.getByText('Unknown',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('unknown-name-role-mobile.png'),animations:'disabled'});
});

for(const width of [1440,320])test('operator sees Microsoft subscription gate '+width,async({page},info)=>{
 await page.setViewportSize({width,height:960});
 const user={id:'11111111-2222-4333-8444-555555555555',provider:'entra',name:'Lab Viewer',display_name:'Lab Viewer',
  handle:'viewer@example.test',last_verified_role:'viewer',advisory_mail:null};
 await page.route(/\/(?:auth|api)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(path==='/api/system/team-memberships')return route.fulfill({json:{items:[user],teams:[]}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system/users');
 await expect(page.getByText(/requires automatic directory authorization/)).toBeVisible();
 await page.getByRole('button',{name:'Actions for Lab Viewer'}).press('Enter');
 await expect(page.getByRole('menuitem',{name:'Allow advisory email'})).toHaveCount(0);
 await page.keyboard.press('Escape');
 await page.screenshot({path:info.outputPath('entra-gate.png'),animations:'disabled'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

for(const width of [1512,320]){
 test('empty Microsoft accounts replaces table and keeps account actions '+width,async({page},info)=>{
  await page.setViewportSize({width,height:900});
  let microsoft=[];
  await page.route(/\/(?:auth|api)\//,route=>{
   const path=new URL(route.request().url()).pathname;
   if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   if(path==='/api/system/accounts')return route.fulfill({json:{items:[{id:'local',username:'lab-user',roles:['operator'],status:'Active'}],has_more:false}});
   if(path==='/api/system/team-memberships')return route.fulfill({json:{items:microsoft,teams:[]}});
   return route.fulfill({json:{items:[],has_more:false}});
  });
  await page.goto('/#/system/users');
  const section=page.getByRole('region',{name:'Microsoft accounts',exact:true});
  await expect(section.getByText('No Microsoft users have signed in yet.',{exact:true})).toBeVisible();
  await expect(section.getByRole('table')).toHaveCount(0);
  await expect(section.getByRole('columnheader')).toHaveCount(0);
  await expect(section.getByRole('searchbox')).toHaveCount(0);
  await expect(page.getByRole('button',{name:'Create account',exact:true})).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await section.screenshot({path:info.outputPath('microsoft-empty-dark.png')});
  await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await section.screenshot({path:info.outputPath('microsoft-empty-light.png')});
  microsoft=[{id:'entra',provider:'entra',name:'Alex Andersson-Lindgren',display_name:'Alex Andersson-Lindgren',handle:'alex@example.test',team:null,last_verified_role:'analyst',comment:null}];
  await page.reload();
  const search=section.getByRole('searchbox',{name:'Search Microsoft accounts'});
  await expect(section.getByRole('table')).toContainText('Alex Andersson-Lindgren');
  await search.fill('nothing-matches');
  await expect(section.getByText('No Microsoft users have signed in yet.',{exact:true})).toHaveCount(0);
  await expect(section.getByText('No records match this view.',{exact:true})).toBeVisible();
  await expect(section.getByRole('table')).toHaveCount(0);
  await expect(search).toBeFocused();
  await search.fill('');
  await expect(section.getByRole('table')).toContainText('Alex Andersson-Lindgren');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
}
