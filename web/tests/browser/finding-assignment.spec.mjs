import {expect,test} from '@playwright/test';

const customer='00000000-0000-4000-8000-000000000001';
const site='00000000-0000-4000-8000-000000000002';
const asset='00000000-0000-4000-8000-000000000003';
const me={id:'00000000-0000-4000-8000-000000000004',label:'Jordan Andersson'};
const other={id:'00000000-0000-4000-8000-000000000005',label:'Samira Bergström-Lindgren'};
const advisory='FG-IR-26-500';
const title='Synthetic regional gateway advisory';
const host='lab-gateway-01';
const asset2='00000000-0000-4000-8000-000000000006';
const assignmentPath='/api/findings/'+asset+'/fortinet/'+advisory+'/assignment';
const workflowPath='/api/findings/'+asset+'/fortinet/'+advisory+'/workflow';

async function fixture(page,baseURL,{readOnly=false,initialAssignee=null,race=false,missingModel=false,batch=false}={}){
 const row={vendor:'fortinet',vendor_advisory_id:advisory,tenant_id:customer,site_id:site,asset_id:asset,hostname:host,
  advisory_title:title,product:'FortiOS',model:missingModel?null:'FortiGate 101F',version:'7.6.1',workflow_state:'INVESTIGATING',
  match_state:'UNKNOWN',needs_review:true};
 let assignee=initialAssignee,revision=0,history=[];
 let otherAssignee=null,otherRevision=0;
 const batchWrites=[];
 let reads=0,workflowReads=0;
 const writes=[],modelWrites=[];
 let reassessed=false;
 const origin=new URL(baseURL).origin;
 const publicAssignee=()=>assignee&&({...assignee,is_me:assignee.id===me.id});
 const response=()=>({revision,assignee:publicAssignee(),can_assign:!readOnly,viewer_id:me.id,eligible:readOnly?[]:[me,other],history});
 await page.addInitScript(()=>localStorage.setItem('beacon-workspace-team-v2',JSON.stringify('East')));
 await page.route('**/*',async route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.origin!==origin)return route.abort();
  const items=(rows,extra={})=>route.fulfill({json:{items:rows,has_more:false,total:rows.length,...extra}});
  if(request.method()==='PATCH'&&u.pathname==='/api/assets/'+asset+'/identity'){
   expect(readOnly).toBe(false);
   expect(u.searchParams.get('workspace_id')).toBe(customer);
   const payload=request.postDataJSON();
   modelWrites.push(payload);
   row.model=payload.model.name;row.model_display=payload.model.name;
   return route.fulfill({status:204});
  }
  if(request.method()==='POST'&&u.pathname==='/api/findings/assignment/batch'){
   const payload=request.postDataJSON();
   batchWrites.push(payload);
   expect(payload.items).toHaveLength(2);
   expect(u.searchParams.get('workspace_id')).toBe(customer);
   expect(payload.items).toEqual(expect.arrayContaining([
    {asset_id:asset,expected_assignee_id:assignee?.id??null,expected_revision:revision},
    {asset_id:asset2,expected_assignee_id:otherAssignee?.id??null,expected_revision:otherRevision},
   ]));
   if(race)return route.fulfill({status:409,json:{error:{code:'ASSIGNMENT_CONFLICT'}}});
   assignee=otherAssignee=[me,other].find(person=>person.id===payload.assignee_id);
   revision++;otherRevision++;
   return route.fulfill({json:{items:[{asset_id:asset},{asset_id:asset2}]}});
  }
  if(request.method()==='PUT'&&u.pathname===assignmentPath){
   expect(readOnly).toBe(false);
   expect(u.searchParams.get('workspace_id')).toBe(customer);
   const body=request.postDataJSON();
   writes.push(body);
   if(race&&writes.length===1){assignee=other;revision++;return route.fulfill({status:409,json:{error:{code:'FINDING_ASSIGNMENT_CHANGED'}}});}
   if(body.expected_assignee_id!==(assignee?.id??null)||body.expected_revision!==revision)
    return route.fulfill({status:409,json:{error:{code:'FINDING_ASSIGNMENT_CHANGED'}}});
   const previous=assignee;
   assignee=[me,other].find(person=>person.id===body.assignee_id)??null;
   revision++;
   history.unshift({id:revision,previous_label:previous?.label??null,next_label:assignee?.label??null,
    actor_label:me.label,created_at:'2026-12-10T10:00:00Z'});
   return route.fulfill({json:response()});
  }
  if(request.method()!=='GET')return route.abort();
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,auth_mode:'local',username:'jordan'}});
   case '/api/msp/workspaces':return items([{id:customer,name:'Synthetic customer',can_record:!readOnly}]);
   case '/api/teams':return items(['East','West']);
   case '/api/sites':return items([{id:site,name:'Synthetic site',site_code:'LAB-01'}]);
   case '/api/advisories':return items([{vendor:'fortinet',advisory_id:advisory,title,published_date:'2026-12-01',
    cisa_kev:false,cves:['CVE-2026-1234'],severity:'High'}]);
   case '/api/msp/advisory-status':return items([{vendor:'fortinet',advisory_id:advisory,unresolved_assets:1,workflow_review_assets:1}]);
   case '/api/msp/overview':return items([{workspace_id:customer,site_id:site,workspace:'Synthetic customer',site:'Synthetic site',site_code:'LAB-01'}]);
   case '/api/device-models':return items([{id:'catalog-model',name:'FortiGate 90G'}],{can_edit:true});
   case '/api/findings':return items([...(batch?[{...row,asset_id:asset2,hostname:'lab-gateway-02',assignee:otherAssignee}]:[]),{...row,assignee:publicAssignee(),
    ...(modelWrites.length?(reassessed?{match_state:'AFFECTED',workflow_state:'NEW'}:{evaluation_stale:true}):{})}]);
   case assignmentPath:reads++;return route.fulfill({json:response()});
   case assignmentPath.replace(asset,asset2):return route.fulfill({json:{...response(),assignee:otherAssignee,revision:otherRevision}});
   case workflowPath:workflowReads++;return items([{id:'status-1',state:'INVESTIGATING',reason:'Synthetic status reason',actor_label:me.label,created_at:'2026-12-10T10:00:00Z'}]);
   case '/api/my-work':return items(assignee?.id===me.id?[{...row,assignee:publicAssignee(),last_change_at:'2026-12-10T10:00:00Z'}]:[],{needs_review:assignee?.id===me.id?1:0});
   default:return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
  }
 });
 return {writes,batchWrites,modelWrites,completeReassessment:()=>{reassessed=true;},reads:()=>reads,workflowReads:()=>workflowReads};
}
const detail='/#/advisories/fortinet%3A'+advisory+'/home';
const actions=page=>page.getByRole('button',{name:'Actions for '+host,exact:true});
async function openAction(page,label,keyboard=false){
 if(keyboard)await actions(page).press('Enter');else await actions(page).click();
 const item=page.getByRole('menuitem',{name:label,exact:true});
 if(keyboard)await item.press('Enter');else await item.click();
}
const widthCheck=async(page,width)=>expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
for(const width of [1512,390])test('assign and show My work, then reassign and unassign at '+width,async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 const state=await fixture(page,baseURL);
 await page.goto(detail);
 const table=page.getByRole('table',{name:'Devices and customers'});
 await expect(table.getByText('Unassigned',{exact:true})).toBeVisible();
 if(width===1512){
  await expect(table.getByRole('columnheader',{name:'Assignee'})).toBeVisible();
  const headerGeometry=await table.locator('thead .cds--table-header-label').evaluateAll(labels=>labels.filter(el=>el.textContent.trim()).map(el=>({
   label:el.textContent.trim(),padding:getComputedStyle(el).paddingBlockStart,y:el.getBoundingClientRect().top+parseFloat(getComputedStyle(el).paddingBlockStart),
  })));
  expect(headerGeometry.length).toBeGreaterThan(2);
  expect(headerGeometry.every(header=>header.padding==='16px')).toBe(true);
  expect(Math.max(...headerGeometry.map(h=>h.y))-Math.min(...headerGeometry.map(h=>h.y))).toBeLessThan(2);
 }
 expect(state.reads()).toBe(0);
 await page.screenshot({path:testInfo.outputPath('finding-before-assignment.png'),animations:'disabled'});
 await openAction(page,'Assign',width===1512);
 let dialog=page.getByRole('dialog',{name:'Assign finding'});
 await expect(dialog.getByText('Current assignee:',{exact:false})).toBeVisible();
 await page.screenshot({path:testInfo.outputPath('assign-dialog.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Assign to me'}).press('Enter');
 await expect(table.getByText(me.label,{exact:true})).toBeVisible();
 expect(state.writes[0]).toEqual({assignee_id:me.id,expected_assignee_id:null,expected_revision:0});
 await table.getByRole('button',{name:'Details for '+host}).press('Enter');
 expect(state.workflowReads()).toBe(0);
 await openAction(page,'View work history',true);
 const historyDialog=page.getByRole('dialog',{name:'Work history'});
 await expect(historyDialog.getByText('Assigned to '+me.label,{exact:true})).toBeVisible();
 await expect(historyDialog.locator('li small').first()).not.toContainText(' · ');
 await expect(historyDialog.locator('li small').first()).toContainText(', ');
 await expect(historyDialog.getByText('Synthetic status reason',{exact:true})).toBeVisible();
 await widthCheck(page,width);
 await page.screenshot({path:testInfo.outputPath('finding-history.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(historyDialog).toBeHidden();
 await expect(actions(page)).toBeFocused();
 await page.goto('/#/');
 await expect(page.getByRole('heading',{name:'Priority advisories'})).toBeVisible();
 const myWorkLink=page.getByRole('link',{name:'My work: 1 open finding, 1 needs review',exact:true});
 const myWorkMetric=page.locator('.overview-metric').filter({has:myWorkLink});
 await expect(myWorkLink).toBeVisible();
 await expect(myWorkLink).toHaveAttribute('href','#/my-work');
 await expect(myWorkMetric.locator('dt')).toHaveText('My work');
 await expect(myWorkMetric.locator('.overview-metric-value')).toBeVisible();
 await expect(myWorkMetric.locator('.overview-metric-value')).toHaveText('1');
 await myWorkLink.press('Enter');
 await expect(page.getByRole('heading',{name:'My work',exact:true})).toBeVisible();
 const summary=page.getByRole('status',{name:'My work summary'});
 await expect(summary.locator('dd')).toHaveText(['1','1','All teams']);
 const personalTable=page.getByRole('table',{name:'My work findings'});
 await expect(personalTable.getByText('Needs verification',{exact:true})).toBeVisible();
 await expect(personalTable.getByText('Investigating',{exact:true})).toBeVisible();
 await expect(personalTable.getByText('Needs review',{exact:true})).toHaveCount(0);
 if(width===1512)await expect(personalTable.getByRole('columnheader',{name:'Last change'})).toBeVisible();
 const lastChange=personalTable.locator('time[datetime="2026-12-10T10:00:00Z"]');
 await expect(lastChange).toBeVisible();
 expect((await lastChange.textContent()).trim()).toMatch(/2026-12-10/);

 await widthCheck(page,width);
 await page.screenshot({path:testInfo.outputPath('my-work.png'),animations:'disabled'});
 const workBack=page.getByRole('link',{name:'Back to Overview',exact:true});
 await expect(workBack.locator('svg')).toHaveAttribute('aria-hidden','true');
 await workBack.press('Enter');
 await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
 await page.getByRole('link',{name:'My work: 1 open finding, 1 needs review',exact:true}).click();
 await page.getByRole('link',{name:title,exact:true}).press('Enter');
 await expect(page.getByRole('link',{name:'Back to My work'})).toBeVisible();
 await expect(page.getByRole('button',{name:'Show all devices',exact:true})).toBeVisible();
 await openAction(page,'Change assignee');
 dialog=page.getByRole('dialog',{name:'Reassign finding'});
 const combo=dialog.getByRole('combobox',{name:'Assignee'});
 await combo.fill('Samira');
 await combo.press('ArrowDown');
 await combo.press('Enter');
 await dialog.getByRole('button',{name:'Reassign',exact:true}).click();
 await expect(table.getByText(other.label,{exact:true})).toBeVisible();
 expect(state.writes[1]).toEqual({assignee_id:other.id,expected_assignee_id:me.id,expected_revision:1});
 await openAction(page,'Change assignee');
 await dialog.getByRole('button',{name:'Unassign',exact:true}).click();
 await expect(table.getByText('Unassigned',{exact:true})).toBeVisible();
 expect(state.writes[2]).toEqual({assignee_id:null,expected_assignee_id:other.id,expected_revision:2});
 await page.getByRole('link',{name:'Back to My work'}).press('Enter');
 await expect(page.getByText('No open findings are assigned to you.',{exact:true})).toBeVisible();
});

test('compare and swap refreshes the current assignee without taking over',async({page,baseURL})=>{
 const state=await fixture(page,baseURL,{race:true});
 await page.goto(detail);
 await openAction(page,'Assign');
 await page.getByRole('button',{name:'Assign to me',exact:true}).click();
 const dialog=page.getByRole('dialog',{name:'Reassign finding'});
 await expect(dialog.getByText('The assignment changed. Check the current assignee before trying again.')).toBeVisible();
 await expect(dialog.getByText(other.label,{exact:true})).toBeVisible();
 expect(state.writes).toHaveLength(1);
 await dialog.getByRole('button',{name:'Cancel',exact:true}).press('Enter');
 await expect(dialog).toHaveCount(0);
 await expect(page.getByRole('table',{name:'Devices and customers'}).getByText(other.label,{exact:true})).toBeVisible();
});

test('read-only assignee and history open without assignment actions',async({page,baseURL})=>{
 const state=await fixture(page,baseURL,{readOnly:true,initialAssignee:other});
 await page.goto(detail);
 const table=page.getByRole('table',{name:'Devices and customers'});
 await expect(table.getByText(other.label,{exact:true})).toBeVisible();
 await expect(table.getByRole('button',{name:/^(Assign|Reassign) /})).toHaveCount(0);
 await table.getByRole('button',{name:'Details for '+host}).press('Enter');
 expect(state.reads()).toBe(0);
 await actions(page).press('Enter');
 await expect(page.getByRole('menuitem')).toHaveText(['View work history']);
 await page.getByRole('menuitem',{name:'View work history',exact:true}).press('Enter');
 const historyDialog=page.getByRole('dialog',{name:'Work history'});
 await expect(historyDialog.getByText('No assignment changes recorded.',{exact:true})).toBeVisible();
 await historyDialog.getByRole('button',{name:'Close',exact:true}).click();
 await expect(actions(page)).toBeFocused();
 expect(state.reads()).toBe(1);
 expect(state.writes).toHaveLength(0);
});

for (const width of [1512,390,320])test('row menu changes inventory model and preserves the advisory at '+width,async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width,height:width>400?982:844});
 const state=await fixture(page,baseURL,{initialAssignee:other,missingModel:true});
 await page.goto(detail);
 const table=page.getByRole('table',{name:'Devices and customers'});
 await expect(table.getByText(other.label,{exact:true})).toBeVisible();
 await expect(table.getByRole('combobox',{name:'Change status for '+host})).toBeVisible();
 const trigger=actions(page);
 await trigger.scrollIntoViewIfNeeded();
 if(width>400)await trigger.press('Enter');else await trigger.click();
 const menu=page.getByRole('menu',{name:'Actions for '+host});
 const choices=menu.getByRole('menuitem');
 await expect(choices.filter({hasText:/^(Change model|Change assignee|View work history)$/})).toHaveText(['Change model','Change assignee','View work history']);
 const bounds=await menu.boundingBox();
 expect(bounds.x).toBeGreaterThanOrEqual(0);
 expect(bounds.x+bounds.width).toBeLessThanOrEqual(width+1);
 await widthCheck(page,width);
 await page.screenshot({path:testInfo.outputPath('device-action-menu.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(menu).toBeHidden();
 await expect(trigger).toBeFocused();
 await openAction(page,'Change model',width>400);
 const dialog=page.getByRole('dialog',{name:'Change model for '+host});
 const picker=dialog.getByRole('combobox',{name:'Model',exact:true});
 await expect(picker).toBeFocused();
 await expect(dialog.getByRole('button',{name:'Save model',exact:true})).toBeDisabled();
 await picker.fill('FortiGate 90G');
 await dialog.getByRole('option',{name:'FortiGate 90G',exact:true}).click();
 await expect(dialog.getByRole('button',{name:'Add model to catalog',exact:true})).toHaveCount(0);
 await page.screenshot({path:testInfo.outputPath('change-model-dialog.png'),animations:'disabled'});
 if(width>400)await dialog.getByRole('button',{name:'Save model',exact:true}).press('Enter');
 else await dialog.getByRole('button',{name:'Save model',exact:true}).click();
 await expect(dialog).toBeHidden();
 await expect(table.getByText('FortiGate 90G',{exact:true})).toBeVisible();
 await expect(table.getByText('Reassessment pending',{exact:true})).toBeVisible();
 expect(state.modelWrites).toEqual([{expected_hostname:host,hostname:host,expected_site_id:site,site_id:site,
  model:{expected:null,name:'FortiGate 90G'}}]);
 expect(state.writes).toEqual([]);
 state.completeReassessment();
 await page.getByRole('button',{name:'Reload device status',exact:true}).click();
 await expect(table.getByText('Reassessment pending',{exact:true})).toHaveCount(0);
 await expect(table.getByRole('combobox',{name:'Change status for '+host})).toBeVisible();
 await expect(page).toHaveURL(new RegExp(advisory));
});

test('advisory detail landscape header and rotation',async({page,baseURL},info)=>{
 await page.setViewportSize({width:1512,height:950});
 await fixture(page,baseURL,{initialAssignee:other});
 await page.goto(detail);
 const table=page.getByRole('table',{name:'Devices and customers'});
 await expect(table.getByText(other.label,{exact:true})).toBeVisible();
 await expect(table.getByRole('columnheader',{name:'Installed firmware'})).toBeVisible();
 for(const [width,height] of [[844,390],[932,430],[390,844],[1512,950]]){
  await page.setViewportSize({width,height});
  await expect(table.getByRole('columnheader',{name:width<1056?'Hostname and status':'Installed firmware'})).toBeVisible();
  await expect(table.getByText(other.label,{exact:true})).toBeVisible();
  if(width<1056){
   await expect(table.getByRole('columnheader',{name:'Installed firmware'})).toHaveCount(0);
   await expect(table.getByText('7.6.1',{exact:true})).toBeVisible();
   await expect(table.getByText('FortiGate 101F',{exact:true})).toBeVisible();
   await expect(table.getByRole('columnheader',{name:'Hostname and status'})).toBeVisible();
   await widthCheck(page,width);
  }
  await table.scrollIntoViewIfNeeded();
  await page.screenshot({path:info.outputPath('detail-'+width+'.png'),animations:'disabled'});
  if(width===844){
   await openAction(page,'Change assignee',true);
   await expect(page.getByRole('dialog',{name:'Reassign finding'})).toBeVisible();
   await page.screenshot({path:info.outputPath('landscape-dialog.png'),animations:'disabled'});
   await page.keyboard.press('Escape');
   await expect(actions(page)).toBeFocused();
   await table.getByRole('button',{name:'Details for '+host}).click();
   await table.locator('.advisory-row-details').first().getByRole('button',{name:'Technical details'}).press('Enter');
   await expect(table.getByRole('region',{name:'Assessment basis'})).toBeVisible();
   await page.screenshot({path:info.outputPath('detail-expanded.png'),animations:'disabled'});
   await table.getByRole('button',{name:'Details for '+host}).click();
  }
 }
});

for(const width of [1512,390])test('batch assignment to self and colleague '+width,async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 const state=await fixture(page,baseURL,{batch:true});
 await page.goto(detail);
 const table=page.getByRole('table',{name:'Devices and customers'});
 await expect(table.getByText('Unassigned',{exact:true})).toHaveCount(2);
 async function selectBoth(){
  const filter=page.getByRole('button',{name:'Filter devices and customers',exact:true});
  // Support the shared direct toolbar control as well as the older filter path.
  const select=page.getByRole('button',{name:'Select devices',exact:true});
  const rows=table.getByRole('checkbox',{name:/Select.*lab-gateway-0[12]/i});
  if(!await rows.first().isVisible()){
   if(!await select.isVisible())await filter.press('Enter');
   await select.press('Enter');
  }
  await rows.first().press('Space');
  await rows.last().press('Space');
  await page.getByRole('button',{name:'Change assignee',exact:true}).press('Enter');
 }
 await selectBoth();
 let dialog=page.getByRole('dialog',{name:'Change assignee'});
 await expect(dialog.getByRole('button',{name:'Assign to me'})).toBeVisible();
 await page.screenshot({path:testInfo.outputPath('batch-assignment.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Assign to me'}).press('Enter');
 await dialog.getByRole('button',{name:'Assign',exact:true}).press('Enter');
 await expect(table.getByText(me.label,{exact:true})).toHaveCount(2);
 expect(state.batchWrites[0].assignee_id).toBe(me.id);
 const hide=page.getByRole('button',{name:'Hide selection',exact:true});
 if(await hide.isVisible())await hide.click();
 await selectBoth();
 dialog=page.getByRole('dialog',{name:'Change assignee'});
 const combo=dialog.getByRole('combobox',{name:'Assignee'});
 await combo.fill('Samira');
 await combo.press('ArrowDown');await combo.press('Enter');
 const assign=dialog.getByRole('button',{name:'Assign',exact:true});
 await expect(assign).toBeEnabled();
 await assign.click();
 await expect(table.getByText(other.label,{exact:true})).toHaveCount(2);
 expect(state.batchWrites[1].assignee_id).toBe(other.id);
 await widthCheck(page,width);
});
