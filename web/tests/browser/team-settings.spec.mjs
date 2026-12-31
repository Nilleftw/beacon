import {expect,test} from '@playwright/test';

const action=(page,name)=>page.getByRole('button',{name,exact:true});
const link=(page,name)=>page.getByRole('link',{name,exact:true});
const exists='Synthetic Network Operations';
const longName='Synthetic exceptional ownership group '+ 'X'.repeat(78);
const emptyCounts={customers:0,devices:0,retained_customers:0,retained_devices:0};
async function fixture(page,{operator=true,initial=[],loadFails=false,used=[],counts:initialCounts={},legacy=false}={}){
 let names=[...initial],reads=0,attempt=0;
 const writes=[],deletes=[],renames=[],counts={...initialCounts};
 await page.route('**/*',route=>{
  const request=route.request();
  const {pathname}=new URL(request.url());
  const items=rows=>route.fulfill({json:{items:rows,has_more:false}});
  if(pathname==='/api/settings/teams'){
   reads++;
   if(!operator)return route.fulfill({status:403,json:{}});
   if(request.method()==='POST'){
    const {name}=request.postDataJSON();
    writes.push(name);
    if(names.some(input=>input.toLowerCase()===name.toLowerCase()))return route.fulfill({status:409,json:{}});
    names=[...names,name];
    return route.fulfill({status:201,json:{name}});
   }
   if(request.method()==='PATCH'){
    const {name,new_name}=request.postDataJSON();renames.push({name,new_name});
    if(!names.includes(name))return route.fulfill({status:404,json:{detail:{code:'TEAM_NOT_REGISTERED'}}});
    if(names.some(input=>input!==name&&input.toLowerCase()===new_name.toLowerCase()))return route.fulfill({status:409,json:{detail:{code:'TEAM_ALREADY_EXISTS'}}});
    names=names.map(input=>input===name?new_name:input);
    counts[new_name]=counts[name]??emptyCounts;
    return route.fulfill({json:{name:new_name}});
   }
   if(request.method()==='DELETE'){
    const {name,confirmation}=request.postDataJSON();
    deletes.push({name,confirmation});
    if(used.includes(name)){
     counts[name]={...emptyCounts,customers:1};
     return route.fulfill({status:409,json:{detail:{code:'TEAM_IN_USE'}}});
    }
    names=names.filter(value=>value!==name);
    return route.fulfill({status:204});
   }
   if(loadFails&&++attempt===1)return route.fulfill({status:503,json:{}});
   return legacy?items(names):route.fulfill({json:{items:names,counts:Object.fromEntries(names.map(name=>[name,counts[name]??emptyCounts]))}});
  }
  switch(pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:operator}});
   case '/api/teams':return items(names);
   case '/api/customers/capabilities':return route.fulfill({json:{can_create:operator}});
   default:return /^\/(?:api|auth)\//.test(pathname)?items([]):route.continue();
  }
 });
 return {writes,deletes,renames,reads:()=>reads};
}
for(const width of [1512,390,320]){
 test('Operator Settings hub and team creation at '+width+'px',async({page},testInfo)=>{
  await page.setViewportSize({width,height:width===1512?982:844});
  const api=await fixture(page,{initial:width===1512?[exists]:[]});
  await page.goto('/#/customers');
  await expect(page.locator('html')).toHaveClass('cds--g100');
  if(width!==1512)await action(page,'Open navigation').click();
  const settings=link(page,'Settings');
  await expect(settings.locator('svg')).toHaveCount(1);
  if(width===1512)await settings.press('Enter');else await settings.click();
  const main=page.getByRole('main');
  await expect(main).toBeFocused();
  if(width!==1512)await expect(action(page,'Open navigation')).toHaveAttribute('aria-expanded','false');
  await expect(main.getByRole('heading',{level:2})).toHaveText(['Access','Integrations','Operations']);
  await expect(main).not.toContainText('Manage access and integrations, and check system status.');
  await expect(main.getByRole('link')).toHaveText([
   'Teams','Users & roles','Security','Single sign-on','Sources','SMTP','NetBox','Notifications','Maintenance','HTTPS certificate','System status','Audit log','Region settings',
  ]);
  await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  const rows=main.locator('.settings-directory li');
  expect(await rows.evaluateAll(items=>items.every(row=>{
   const description=row.querySelector('p').getBoundingClientRect();
   const link=row.querySelector('a').getBoundingClientRect();
   return description.top>=link.bottom&&description.left>=link.left&&description.right<=link.right+1;
  }))).toBe(true);
  if(width!==1512){
   const heading=await main.getByRole('heading',{name:'Settings',exact:true}).boundingBox();
   const first=await rows.first().boundingBox();
   expect(first.x).toBe(heading.x);
  }
  await page.screenshot({path:testInfo.outputPath('hub-dark.png'),animations:'disabled'});
  await link(main,'Teams').press('Enter');
  const launch=action(page,'Create team');
  const list=page.getByRole('region',{name:'Team assignments',exact:true});
  await expect(launch).toBeEnabled();
  await expect(page.getByRole('textbox',{name:'Team name'})).toHaveCount(0);
  if(width!==1512){
   await expect(list).toContainText('No teams have been created.');
   await page.screenshot({path:testInfo.outputPath('teams-empty-dark.png'),animations:'disabled'});
  }
  if(width===1512)await launch.press('Enter');else await launch.click();
  const dialog=page.getByRole('dialog',{name:'Create team',exact:true});
  const field=dialog.getByRole('textbox',{name:'Team name'});
  const create=dialog.getByRole('button',{name:'Create team',exact:true});
  await expect(field).toBeFocused();
  await expect(create).toBeDisabled();
  if(width===1512){
   await field.fill(exists.toLowerCase());
   await field.press('Enter');
   await expect(page.getByText('A team with this name already exists.')).toBeVisible();
   await expect(field).toBeFocused();
   await page.screenshot({path:testInfo.outputPath('teams-error-dark.png'),animations:'disabled'});
  }
  const created=width===320?longName:'Synthetic Fulfilment Team';
  await field.fill(' '+created+' ');
  if(width===1512)await field.press('Enter');else await create.click();
  await expect(list).toContainText(created);
  expect(api.writes.at(-1)).toBe(created);
  await expect(page.getByText('Team created.')).toBeVisible();
  await expect(dialog).toHaveCount(0);
  await expect(launch).toBeFocused();
  await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:testInfo.outputPath('teams-created-dark.png'),animations:'disabled'});
  if(width===1512){
   await action(page,'Light mode').click();
   await expect(page.locator('html')).toHaveClass('cds--white');
   await page.screenshot({path:testInfo.outputPath('teams-light.png'),animations:'disabled'});
  }
  await link(page,'Back to Settings').click();
  if(width!==1512)await action(page,'Open navigation').click();
  await link(page,'Customers').click();
  await expect(page.getByRole('heading',{name:'Customers',exact:true})).toBeVisible();
  if(width!==1512)await expect(page.locator('#main-content')).toBeFocused();
  const picker=page.getByRole('banner').getByRole('combobox',{name:/^Team(?:$|:)/});
  await expect(picker).toBeEnabled();
  await picker.press('Enter');
  await expect(page.getByRole('option',{name:created,exact:true})).toBeVisible();
 });
}
for(const width of [1512,1065,660,390,320])test('Teams shares Settings page width with Users & roles at '+width+'px',async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await fixture(page,{initial:[exists,longName]});
 await page.goto('/#/settings/teams');
 const nav=page.getByRole('navigation',{name:'Settings navigation'});
 const list=page.getByRole('region',{name:'Team assignments',exact:true});
 const create=action(page,'Create team');
 await expect(list).toBeVisible();
 const teamsNav=await nav.boundingBox();
 const teamsList=await list.boundingBox();
 const teamButton=await create.boundingBox();
 expect(Math.abs(teamsList.x-teamsNav.x)).toBeLessThan(2);
 expect(Math.abs(teamsList.width-teamsNav.width)).toBeLessThan(2);
 if(width>=1065)expect(Math.abs(teamButton.x+teamButton.width-teamsNav.x-teamsNav.width)).toBeLessThan(2);
 await expect(page.getByRole('textbox',{name:'Team name'})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('teams-width-dark.png'),animations:'disabled'});
 await nav.getByRole('link',{name:'Users & roles',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Users & roles',exact:true})).toBeVisible();
 const other=await nav.boundingBox();
 expect(Math.abs(teamsNav.x-other.x)).toBeLessThan(2);
 expect(Math.abs(teamsNav.width-other.width)).toBeLessThan(2);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('users-width-dark.png'),animations:'disabled'});
});

test('non-Operators keep status and audit but cannot open team management',async({page})=>{
 const api=await fixture(page,{operator:false});
 await page.goto('/#/settings');
 const main=page.getByRole('main');
 await expect(main.getByRole('heading',{level:2})).toHaveText(['Integrations','Operations']);
 await expect(main.getByRole('link')).toHaveText(['Sources','SMTP','Notifications','System status','Audit log','Region settings']);
 await page.goto('/#/settings/teams');
 await expect(page.getByText('Only Operators can manage teams.')).toBeVisible();
 await expect(action(page,'Create team')).toHaveCount(0);
 expect(api.reads()).toBe(0);
});
test('a failing team list can retry without submitting a create operation',async({page})=>{
 const api=await fixture(page,{initial:[exists],loadFails:true});
 await page.goto('/#/settings/teams');
 await expect(page.getByText('Could not load teams.')).toBeVisible();
 await action(page,'Try again').press('Enter');
 await expect(page.getByText(exists,{exact:true})).toBeVisible();
 expect(api.writes).toEqual([]);
});

for(const width of [1512,390,320]){
 test('Operator can delete an unused team but not one in use at '+width+'px',async({page},testInfo)=>{
  await page.setViewportSize({width,height:width===1512?982:844});
  const api=await fixture(page,{initial:[exists,longName],used:[exists]});
  await page.addInitScript(name=>localStorage.setItem('beacon-workspace-team-v2',JSON.stringify(name)),longName);
  await page.goto('/#/settings/teams');
  await expect(page.locator('html')).toHaveClass('cds--g100');
  const picker=page.getByRole('banner').getByRole('combobox',{name:/^Team(?:$|:)/});
  if(width===1512)await expect(picker).toContainText(longName);
  else await expect(picker).toHaveAccessibleName('Team: '+longName);
  const row=name=>page.getByRole('listitem').filter({has:page.getByText(name,{exact:true})});
  const old=action(row(exists),'Delete team');
  const unused=action(row(longName),'Delete team');
  const confirm=()=>page.getByRole('textbox',{name:'Type the exact team name to confirm'});
  const dialog=page.getByRole('dialog',{name:'Delete team'});
  await old.click();
  await expect(confirm()).toBeFocused();
  await confirm().fill(exists.toLowerCase());
  await expect(action(dialog,'Delete team')).toBeDisabled();
  await confirm().fill(exists);
  await action(dialog,'Delete team').click();
  await expect(dialog.getByText(/^This team has user, customer or device assignments/)).toBeVisible();
  await expect(action(dialog,'Delete team')).toBeDisabled();
  expect(api.deletes).toEqual([{name:exists,confirmation:exists}]);
  await page.screenshot({path:testInfo.outputPath('team-delete-blocked-dark.png'),animations:'disabled'});
  await page.keyboard.press('Escape');
  await expect(old).toBeDisabled();
  await expect(action(page,'Create team')).toBeFocused();
  if(width===1512)await unused.press('Enter');else await unused.click();
  await expect(confirm()).toBeFocused();
  await expect(action(dialog,'Delete team')).toBeDisabled();
  await page.screenshot({path:testInfo.outputPath('team-delete-confirm-dark.png'),animations:'disabled'});
  await confirm().fill(longName);
  if(width===1512)await action(dialog,'Delete team').press('Enter');else await action(dialog,'Delete team').click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText('Team deleted.')).toBeVisible();
  await expect(action(page,'Create team')).toBeFocused();
  await expect(old).toBeVisible();
  await expect(unused).toHaveCount(0);
  if(width===1512)await expect(picker).toContainText('All teams');
  else await expect(picker).toHaveAccessibleName('Team: All teams');
  await expect.poll(()=>page.evaluate(()=>localStorage.getItem('beacon-workspace-team-v2'))).toBe('null');
  await picker.press('Enter');
  await expect(page.getByRole('option',{name:longName,exact:true})).toHaveCount(0);
  await expect(page.getByRole('option',{name:exists,exact:true})).toBeVisible();
  await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
}

for(const width of [1512,390,320])test('Settings Teams shows active and retained assignment counts at '+width+'px',async({page},testInfo)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const archive='Synthetic retained archive operations';
 const free='Synthetic unused team';
 const api=await fixture(page,{initial:[exists,archive,free,longName],counts:{
  [exists]:{...emptyCounts,customers:2,devices:12},
  [archive]:{...emptyCounts,retained_customers:1,retained_devices:2},
  [longName]:{...emptyCounts,devices:1},
 }});
 await page.goto('/#/settings');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const main=page.getByRole('main');
 if(width===1512)await link(main,'Teams').press('Enter');else await link(main,'Teams').click();
 const list=page.getByRole('region',{name:'Team assignments',exact:true});
 const row=name=>list.getByRole('listitem').filter({has:page.getByText(name,{exact:true})});
 await expect(row(exists)).toContainText('2 active customers, 12 active devices');
 await expect(row(archive)).toContainText('0 active customers, 0 active devices');
 await expect(row(archive)).toContainText('Retained assignments: 1 customer, 2 devices');
 await expect(row(longName)).toContainText('0 active customers, 1 active device');
 await expect(action(row(exists),'Delete team')).toBeDisabled();
 await expect(action(row(archive),'Delete team')).toBeDisabled();
 await expect(action(row(longName),'Delete team')).toBeDisabled();
 await expect(action(row(free),'Delete team')).toBeEnabled();
 expect(api.deletes).toEqual([]);
 await list.scrollIntoViewIfNeeded();
 await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath('team-counts-dark.png'),animations:'disabled'});
 if(width===1512){
  await action(page,'Light mode').click();
  await expect(page.locator('html')).toHaveClass('cds--white');
  await page.screenshot({path:testInfo.outputPath('team-counts-light.png'),animations:'disabled'});
 }
});
test('unknown assignment counts do not offer deletion',async({page})=>{
 await fixture(page,{initial:[exists],legacy:true});
 await page.goto('/#/settings/teams');
 await expect(page.getByText('Assignment counts unavailable')).toBeVisible();
 await expect(action(page,'Delete team')).toBeDisabled();
});


for(const width of [1512,390,320])test('Rename assigned team without losing ownership at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 const api=await fixture(page,{initial:[exists,longName],counts:{[exists]:{...emptyCounts,customers:3,devices:8}}});
 await page.addInitScript(name=>localStorage.setItem('beacon-workspace-team-v2',JSON.stringify(name)),exists);
 await page.goto('/#/settings/teams');
 const row=name=>page.getByRole('listitem').filter({has:page.getByText(name,{exact:true})});
 const rename=action(row(exists),'Edit team');
 await expect(rename).toBeEnabled();
 await expect(action(row(exists),'Delete team')).toBeDisabled();
 await page.screenshot({path:info.outputPath('team-list.png'),animations:'disabled'});
 await rename.press('Enter');
 const dialog=page.getByRole('dialog',{name:'Edit team'});
 const field=dialog.getByRole('textbox',{name:'New team name'});
 const submit=action(dialog,'Save');
 await expect(field).toBeFocused();
 await expect(field).toHaveValue(exists);
 await expect(dialog.getByText('Existing assignments are unchanged.',{exact:false})).toBeVisible();
 await expect(submit).toBeDisabled();
 await field.fill(longName);await submit.click();
 await expect(dialog.getByText('A team with this name already exists. Choose a different name.')).toBeVisible();
 await field.fill('Renamed network operations');
 await page.screenshot({path:info.outputPath('rename-dialog.png'),animations:'disabled'});
 await submit.press('Enter');
 await expect(dialog).toHaveCount(0);
 await expect(row('Renamed network operations')).toContainText('3 active customers');
 await expect(row('Renamed network operations')).toContainText('8 active devices');
 await expect(action(row('Renamed network operations'),'Delete team')).toBeDisabled();
 await expect(row(exists)).toHaveCount(0);
 await expect.poll(()=>page.evaluate(()=>JSON.parse(localStorage.getItem('beacon-workspace-team-v2')))).toBe('Renamed network operations');
 expect(api.renames).toEqual([{name:exists,new_name:longName},{name:exists,new_name:'Renamed network operations'}]);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('renamed-team.png'),animations:'disabled'});
});
