import {readFile} from 'node:fs/promises';
import {expect,test} from '@playwright/test';

const defaultTeam='Synthetic Network Team';
const overrideTeam='Synthetic Perimeter Specialists';
const hostname='synthetic-inherited.example.test';
const advisory='FG-IR-26-777';
const device={id:'a',tenant_id:'workspace',site_id:'site',hostname,vendor:'fortinet',product:'fortios',model:'FortiGate 90G',version:'7.4.10'};
const button=(page,name)=>page.getByRole('button',{name,exact:true});
const link=(page,name)=>page.getByRole('link',{name,exact:true});
const teamLabel=name=>name;
const followChoice=name=>'Use customer team ('+name+')';
async function fixture(page,{customerTeam=defaultTeam,storedTeam=null,legacy=false,mixedFindings=false}={}){
 let raw=storedTeam;
 const writes=[],scopes=[];
 const assignment=()=>({...device,responsible_team:raw,...(legacy?{}:{
  effective_team:raw??customerTeam,customer_team:customerTeam,team_inherited:raw===null&&Boolean(customerTeam),
 })});
 await page.route('**/*',route=>{
  const request=route.request(),u=new URL(request.url());
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(request.method()==='PATCH'&&u.pathname==='/api/assets/a/identity'){
   const changes=request.postDataJSON();
   writes.push(changes);
   if(changes.team)raw=changes.team.name;
   return route.fulfill({status:204});
  }
  if(request.method()!=='GET')return route.abort();
  const scope=u.searchParams.get('team_scope');
  const matches=scope===null||scope===((legacy?raw:raw??customerTeam)??'');
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'workspace',name:'Synthetic customer',can_assign_team:true}});
   case '/api/sites':return items([{id:'site',name:'Synthetic site'}]);
   case '/api/msp/workspaces':return items([{id:'workspace',name:'Synthetic customer',can_manage:true,can_record:true}]);
   case '/api/msp/overview':return items([{workspace_id:'workspace',workspace:'Synthetic customer',site_id:'site',site:'Synthetic site',assets:1,can_manage:true,responsible_team:customerTeam}]);
   case '/api/teams':return items([customerTeam,overrideTeam].filter(Boolean));
   case '/api/assets':
    scopes.push(scope);return items(matches?[assignment()]:[]);
   case '/api/advisories':return items([{vendor:'fortinet',advisory_id:advisory,title:'Synthetic managed device advisory',advisory_severity:'HIGH'}]);
   case '/api/findings':{
    const rows=[{...assignment(),asset_id:'a',match_state:'AFFECTED',workflow_state:'NEW'}];
    if(mixedFindings)rows.push(
     {...rows[0],asset_id:'b',hostname:'synthetic-explicit.example.test',responsible_team:customerTeam,team_inherited:false,workflow_state:'RESOLVED'},
     {...rows[0],asset_id:'c',hostname:'synthetic-unassigned.example.test',responsible_team:null,effective_team:null,team_inherited:false,match_state:'UNKNOWN'},
    );
    return items(mixedFindings?rows.filter(row=>scope===null||scope===(row.effective_team??'')):matches?rows:[]);
   }
   default:return /^(?:\/api\/|\/auth\/)/.test(u.pathname)?items([]):route.continue();
  }
 });
 return {writes,scopes};
}
async function capture(page,testInfo,name,width){
 await page.evaluate(()=>document.fonts.ready);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath(name+'.png'),animations:'disabled'});
}
for(const width of [1512,390,320])test('effective assignment and optimistic override at '+width+'px',async({page},testInfo)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const owner=width===320?'Synthetic operations consulting and infrastructure platform team in Central Europe':defaultTeam;
 const {writes,scopes}=await fixture(page,{customerTeam:owner});
 await page.goto('/#/assets');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const row=page.getByRole('table',{name:'Devices',exact:true}).getByRole('row').filter({hasText:hostname});
 const chooser=page.getByRole('button',{name:'Columns',exact:true});
 await expect(row.getByText(teamLabel(owner),{exact:true})).toHaveCount(0);
 await chooser.press('Enter');
 const columns=page.getByRole('dialog',{name:'Visible columns',exact:true});
 await columns.locator('label').filter({hasText:/^Team$/}).click();
 await button(columns,'Apply columns').press('Enter');
 await expect(chooser).toBeFocused();
 await expect(row.getByText(teamLabel(owner),{exact:true})).toBeVisible();
 await expect(row).not.toContainText('(inherited)');
 await capture(page,testInfo,'inherited-inventory-dark',width);
 if(width===1512){
  await button(page,'Filter devices').press('Enter');
  const filters=page.getByRole('complementary',{name:'Devices filters'});
  await filters.getByRole('checkbox',{name:owner,exact:true}).press('Space');
  await expect(filters.getByRole('checkbox',{name:owner+' (inherited)',exact:true})).toHaveCount(0);
  await expect(row).toBeVisible();
  await page.keyboard.press('Escape');
  await button(page,'Import & export').click();
  await page.getByRole('menuitem',{name:'Export visible columns',exact:true}).click();
  const download=page.waitForEvent('download');
  await button(page,'Download CSV').click();
  const output=await readFile(await (await download).path(),'utf-8');
  expect(output).toContain('"'+owner+'"');
  expect(output).not.toContain('(inherited)');
 }
 await link(row,'Open '+hostname).click();
 const info=page.getByRole('region',{name:'Assignment',exact:true});
 await expect(info.getByText(teamLabel(owner),{exact:true})).toBeVisible();
 await expect(page.locator('.page-head').getByRole('link',{name:'Edit device'})).toBeVisible();
 const details=page.getByRole('region',{name:'Device information',exact:true});
 if(width===1512){
  const facts=await details.locator('dl>div').evaluateAll(nodes=>nodes.map(el=>{const r=el.getBoundingClientRect();return [Math.round(r.x),Math.round(r.y)];}));
  expect(new Set(facts.slice(0,3).map(f=>f[1])).size).toBe(1);
  expect(new Set(facts.slice(0,3).map(f=>f[0])).size).toBe(3);
 }
 await capture(page,testInfo,'inherited-record-dark',width);
 if(width===1512)await link(page,'Edit device').press('Enter');else await link(page,'Edit device').click();
 const field=page.getByRole('combobox',{name:'Responsible team',exact:true});
 const save=button(page,'Save changes');
 await expect(field).toHaveValue('unassigned');
 await expect(field.locator('option:checked')).toHaveText(followChoice(owner));
 await expect(save).toBeDisabled();
 await field.scrollIntoViewIfNeeded();
 await capture(page,testInfo,'inherited-edit-dark',width);
 await field.selectOption({label:overrideTeam});
 if(width===1512)await save.press('Enter');else await save.click();
 await expect.poll(()=>writes.length).toBe(1);
 expect(writes[0].team).toEqual({expected:null,name:overrideTeam});
 await expect(row).toContainText(overrideTeam);
 await expect(row).not.toContainText('(inherited)');
 await link(row,'Open '+hostname).press('Enter');
 await expect(info).toContainText(overrideTeam);
 await link(page,'Edit device').click();
 await expect(field.locator('option:checked')).toHaveText(overrideTeam);
 await field.selectOption({label:followChoice(owner)});
 await save.click();
 await expect.poll(()=>writes.length).toBe(2);
 expect(writes[1].team).toEqual({expected:overrideTeam,name:null});
 await expect(row).toContainText(teamLabel(owner));
 const header=page.getByRole('banner').getByRole('combobox',{name:/^Team(?:$|:)/});
 await header.press('Enter');
 await page.getByRole('option',{name:owner,exact:true}).click();
 await expect.poll(()=>scopes.includes(owner)).toBe(true);
 await expect(row).toBeVisible();
 if(width===1512){
  await button(page,'Light mode').click();
  await expect(page.locator('html')).toHaveClass('cds--white');
  await link(row,'Open '+hostname).click();
  await expect(info).toContainText(teamLabel(owner));
  await capture(page,testInfo,'inherited-record-light',width);
 }
});

for(const legacy of [false,true])test('empty assignment does not invent an owner: '+(legacy?'legacy API':'current API'),async({page},testInfo)=>{
 await fixture(page,{customerTeam:legacy?defaultTeam:null,legacy});
 await page.goto('/#/assets/edit/a');
 const field=page.getByRole('combobox',{name:'Responsible team',exact:true});
 await expect(field.locator('option:checked')).toHaveText(legacy?'Unassigned':'Use customer team (unassigned)');
 await expect(page.getByText('No customer team is assigned.',{exact:true})).toHaveCount(0); // Selected option communicates the same fact.
 await expect(button(page,'Save changes')).toBeDisabled();
 await capture(page,testInfo,'empty-team-edit-dark',1280);
});
for(const width of [1512,390])test('advisory Team column uses the effective assignment at '+width+'px',async({page},testInfo)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 await fixture(page);
 await page.goto('/#/advisories/fortinet:'+advisory);
 const devices=page.getByRole('table',{name:'Devices and customers',exact:true});
 await expect(devices).toBeVisible();
 await button(page,'Columns').press('Enter');
 const dialog=page.getByRole('dialog',{name:'Visible columns',exact:true});
 await dialog.locator('label').filter({hasText:/^Team$/}).click();
 await button(dialog,'Apply columns').click();
 await expect(devices.getByText(teamLabel(defaultTeam),{exact:true})).toBeVisible();
 await expect(devices).not.toContainText('(inherited)');
 await capture(page,testInfo,'advisory-team-dark',width);
});

test('progress combines explicit and inherited devices under the effective team',async({page},info)=>{
 await page.setViewportSize({width:1512,height:982});
 await fixture(page,{mixedFindings:true});
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+advisory));
 await expect(page.locator('html')).toHaveClass('cds--g100');
 await page.getByRole('button',{name:'Progress by team',exact:true}).press('Enter');
 const table=page.getByRole('table',{name:'Progress by team',exact:true});
 await expect(table.locator('tbody > tr')).toHaveCount(2);
 await expect(table.getByRole('row').filter({hasText:defaultTeam}).locator('th,td')).toHaveText([defaultTeam,'1','0','1','0','2']);
 await expect(table.getByRole('row').filter({hasText:'Unassigned'}).locator('th,td')).toHaveText(['Unassigned','0','1','0','0','1']);
 await expect(table.getByText(defaultTeam+' (inherited)',{exact:true})).toHaveCount(0);
 await table.scrollIntoViewIfNeeded();
 await capture(page,info,'effective-team-progress-dark',1512);
});
