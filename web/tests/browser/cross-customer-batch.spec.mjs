import {expect,test} from '@playwright/test';

const uuid=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');
const workspaces=[1,2,3,4].map(n=>({id:uuid(n),name:'Synthetic customer '+n,can_record:n!==4}));
const me={id:uuid(10),label:'Jordan Andersson'},other={id:uuid(11),label:'Samira Bergström-Lindgren'};
const advisory='FG-IR-26-500',vendor='fortinet',title='Synthetic cross-customer gateway advisory';
const rows=workspaces.map((workspace,i)=>({vendor,vendor_advisory_id:advisory,tenant_id:workspace.id,
 site_id:uuid(21+i),asset_id:uuid(31+i),hostname:'lab-gateway-0'+(i+1),advisory_title:title,
 product:'FortiOS',model:'FortiGate 101F',version:'7.6.1',workflow_state:'INVESTIGATING',
 match_state:'AFFECTED',latest_revision_sha256:'revision',latest_asset_fingerprint:'fingerprint',assignee:null}));
async function fixture(page,baseURL,{failure=null,failureAt=1,longNames=false,extraCustomers=0}={}){
 const extra=Array.from({length:extraCustomers},(_,i)=>({id:uuid(100+i),name:'Synthetic customer extra '+(i+1),can_record:true}));
 const scope=[...workspaces,...extra];
 const data=structuredClone([...rows,...extra.map((workspace,i)=>({...rows[0],tenant_id:workspace.id,site_id:uuid(200+i),asset_id:uuid(300+i),hostname:'lab-extra-'+String(i+1).padStart(2,'0')}))]),writes=[];
 const visible=scope.map(w=>({...w,name:longNames?w.name+' International distribution and logistics operations':w.name}));
 const origin=new URL(baseURL).origin;
 await page.route('**/*',async route=>{
  const request=route.request(),u=new URL(request.url()),workspace=u.searchParams.get('workspace_id');
  if(u.origin!==origin)return route.abort();
  const items=list=>route.fulfill({json:{items:list,has_more:false,total:list.length}});
  const finding=data.find(row=>u.pathname.includes('/'+row.asset_id+'/'));
  if(request.method()==='POST'&&u.pathname.endsWith('/batch')){
   const body=request.postDataJSON();
   writes.push({workspace,body,path:u.pathname});
   expect(body.items).toHaveLength(1);
   const target=data.find(row=>row.asset_id===body.items[0].asset_id);
   expect(workspace).toBe(target.tenant_id);
   expect(scope.find(w=>w.id===workspace).can_record).toBe(true);
   if(workspace===workspaces[failureAt].id&&failure)return route.fulfill({status:failure,json:{error:{code:'SYNTHETIC'}}});
   if(u.pathname.includes('/assignment/')){
    expect(body.items[0].expected_revision).toBe(0);
    target.assignee=body.assignee_id===me.id?me:other;
   }else{
    expect(body.items[0].expected_revision_sha256).toBe('revision');
    target.workflow_state=body.state;
   }
   return items(body.items.map(item=>({asset_id:item.asset_id})));
  }
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,auth_mode:'local',username:'jordan'}});
   case '/api/msp/workspaces':return items(visible);
   case '/api/teams':return items([]);
   case '/api/sites':return items(data.filter(row=>row.tenant_id===workspace).map(row=>({id:row.site_id,name:'Synthetic site',site_code:'LAB'})));
   case '/api/msp/overview':return items(data.map((row,i)=>({workspace_id:row.tenant_id,site_id:row.site_id,workspace:visible[i].name,site:'Synthetic site',site_code:'LAB'})));
   case '/api/advisories':return items([{vendor,advisory_id:advisory,title,published_date:'2026-12-01',cves:['CVE-2026-1234'],severity:'High'}]);
   case '/api/msp/advisory-status':return items([{vendor,advisory_id:advisory,affected_assets:1,unresolved_assets:1,open_decisions:1}]);
   case '/api/findings':return items(data.filter(row=>row.tenant_id===workspace));
   default:
    if(finding){
     expect(workspace).toBe(finding.tenant_id);
     if(u.pathname.endsWith('/assignment'))return route.fulfill({json:{revision:0,assignee:finding.assignee,can_assign:true,viewer_id:me.id,eligible:workspace===workspaces[1].id?[me]:[me,other],history:[]}});
     if(u.pathname.endsWith('/workflow'))return items([{id:'status-'+finding.asset_id}]);
    }
    return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
  }
 });
 return {writes};
}
async function select(page){
 await page.goto('/#/advisories/fortinet%3A'+advisory+'/home');
 const table=page.getByRole('table',{name:'Devices and customers'});
 await expect(table.getByText('lab-gateway-04',{exact:true})).toBeVisible();
 await page.getByRole('button',{name:'Select devices',exact:true}).click();
 const first=table.getByRole('checkbox',{name:'Select lab-gateway-01',exact:true});
 await first.press('Space');
 const second=table.getByRole('checkbox',{name:'Select lab-gateway-02',exact:true});
 await expect(second).toBeEnabled();
 await second.press('Space');
 const third=table.getByRole('checkbox',{name:'Select lab-gateway-03',exact:true});
 await table.locator('label').filter({hasText:'Select lab-gateway-03'}).click();
 await expect(table.getByRole('checkbox',{name:'Select lab-gateway-04',exact:true})).toBeDisabled();
 await expect(first).toBeChecked();
 await expect(second).toBeChecked();
 await expect(third).toBeChecked();
 return table;
}
test('cross-customer assignment selects three devices and uses shared eligible assignees',async({page,baseURL},info)=>{
 await page.setViewportSize({width:1512,height:950});
 const {writes}=await fixture(page,baseURL);
 const table=await select(page);
 await page.getByRole('button',{name:'Change assignee',exact:true}).press('Enter');
 const dialog=page.getByRole('dialog',{name:'Change assignee',exact:true});
 await expect(dialog.getByText('3 customers',{exact:true})).toBeVisible();
 const combo=dialog.getByRole('combobox',{name:'Assignee'});
 await combo.fill('Samira');
 await expect(dialog.getByRole('option',{name:other.label})).toHaveCount(0);
 await dialog.getByRole('button',{name:'Assign to me'}).click();
 await page.screenshot({path:info.outputPath('cross-assignment.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Assign',exact:true}).click();
 await expect(table.getByText(me.label,{exact:true})).toHaveCount(3);
 expect(writes.map(write=>write.workspace)).toEqual(workspaces.slice(0,3).map(w=>w.id));
});
for(const failure of [null,403,409,500])test('cross-customer status records exact results '+failure,async({page,baseURL},info)=>{
 await page.setViewportSize({width:1512,height:950});
 const {writes}=await fixture(page,baseURL,{failure});
 const table=await select(page);
 await page.getByRole('button',{name:'Change status',exact:true}).click();
 const dialog=page.getByRole('dialog',{name:'Change status',exact:true});
 await dialog.getByLabel('New status').selectOption('PLANNED');
 await dialog.getByLabel('Reason (required)').fill('Synthetic batch review');
 await expect(dialog.getByText('3 customers',{exact:true})).toBeVisible();
 await dialog.getByRole('button',{name:'Save statuses'}).click();
 if(failure){
  await expect(dialog.getByText(/Status update confirmed for 1 of 3 devices/)).toBeVisible();
  const results=dialog.getByRole('table',{name:'Customer results'});
  await expect(results.getByRole('row').filter({hasText:'Synthetic customer 1'})).toContainText('Saved');
  const failed=results.getByRole('row').filter({hasText:'Synthetic customer 2'});
  await expect(failed).toContainText({403:'Not permitted or invalid; nothing saved',409:'Changed since review; nothing saved',500:'Update could not be confirmed'}[failure]);
  await expect(results.getByRole('row').filter({hasText:'Synthetic customer 3'})).toContainText('Not attempted');
  await expect(dialog.getByRole('region',{name:'Batch results'})).toBeFocused();
  await expect(dialog.getByRole('button',{name:'Save statuses'})).toHaveCount(0);
  await page.screenshot({path:info.outputPath('cross-status-partial.png'),animations:'disabled'});
  await dialog.getByRole('button',{name:'Close and reload'}).click();
  expect(writes).toHaveLength(2);
 }else{
  await expect(dialog).toHaveCount(0);
  expect(writes).toHaveLength(3);
 }
});

for(const {width,light,failure,failureAt,action} of [
 {width:1512,light:false,failure:409,failureAt:0,action:'assignment'},
 {width:390,light:true,failure:403,failureAt:1,action:'status'},
 {width:320,light:true,failure:500,failureAt:1,action:'assignment'},
 {width:320,light:false,failure:409,failureAt:0,action:'status'},
])test(`structured ${action} ${failure} at ${width} ${light?'light':'dark'}`,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});const {writes}=await fixture(page,baseURL,{failure,failureAt,longNames:true});
 const table=await select(page);if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const status=action==='status',title=status?'Change status':'Change assignee',save=status?'Save statuses':'Assign';
 await page.getByRole('button',{name:title,exact:true}).press('Enter');
 const dialog=page.getByRole('dialog',{name:title,exact:true});
 if(status){await dialog.getByLabel('New status').selectOption('PLANNED');await dialog.getByLabel('Reason (required)').fill('Synthetic batch review');}
 else await dialog.getByRole('button',{name:'Assign to me'}).click();
 await dialog.getByRole('button',{name:save,exact:true}).press('Enter');
 const result=dialog.getByRole('region',{name:'Batch results'}),list=result.getByRole('table',{name:'Customer results'});
 await expect(result.getByText((status?'Status update':'Assignment')+' confirmed for '+failureAt+' of 3 devices.',{exact:true})).toBeVisible();
 await expect(list.getByRole('row')).toHaveCount(4);
 const row=index=>list.getByRole('row').filter({hasText:'Synthetic customer '+(index+1)});
 for(let i=0;i<3;i++){
  await expect(row(i)).toContainText('1 device');
  await expect(row(i)).toContainText(i<failureAt?'Saved':i>failureAt?'Not attempted':({403:'Not permitted or invalid; nothing saved',409:'Changed since review; nothing saved',500:'Update could not be confirmed'}[failure]));
 }
 await expect(result.getByText('Close and reload the device list before retrying.',{exact:true})).toBeVisible();
 await expect(dialog.getByRole('button',{name:save,exact:true})).toHaveCount(0);await expect(result).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(await dialog.evaluate(node=>node.scrollWidth<=node.clientWidth+1)).toBe(true);
 await page.screenshot({path:info.outputPath('structured-outcome.png')});
 await page.keyboard.press('Tab');await expect(dialog.getByRole('button',{name:'Close and reload',exact:true})).toBeFocused();
 await page.keyboard.press('Enter');await expect(dialog).toHaveCount(0);
 expect(writes.map(write=>write.workspace)).toEqual(workspaces.slice(0,failureAt+1).map(w=>w.id));
 await expect(table).toBeVisible();
});

test('dense partial batch results remain scrollable at 320 dark',async({page,baseURL},info)=>{
 await page.setViewportSize({width:320,height:844});
 const {writes}=await fixture(page,baseURL,{failure:500,longNames:true,extraCustomers:8});
 const table=await select(page);
 for(let i=1;i<=8;i++)await table.getByRole('checkbox',{name:'Select lab-extra-'+String(i).padStart(2,'0'),exact:true}).press('Space');
 await page.getByRole('button',{name:'Change status',exact:true}).click();
 const dialog=page.getByRole('dialog',{name:'Change status',exact:true});
 await dialog.getByLabel('New status').selectOption('PLANNED');await dialog.getByLabel('Reason (required)').fill('Synthetic dense batch review');
 await dialog.getByRole('button',{name:'Save statuses',exact:true}).click();
 const result=dialog.getByRole('region',{name:'Batch results'}),list=result.getByRole('table',{name:'Customer results'});
 await expect(result.getByText('Status update confirmed for 1 of 11 devices.',{exact:true})).toBeVisible();
 await expect(list.getByRole('row')).toHaveCount(12);await expect(result).toBeFocused();
 const last=list.getByRole('row').filter({hasText:'Synthetic customer extra 8'});await expect(last).toContainText('Not attempted');
 await last.scrollIntoViewIfNeeded();await expect(last).toBeInViewport();
 await page.screenshot({path:info.outputPath('dense-outcome-last.png')});
 expect(await dialog.evaluate(node=>node.scrollWidth<=node.clientWidth+1)).toBe(true);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(320);
 await dialog.getByRole('button',{name:'Close and reload',exact:true}).press('Enter');await expect(dialog).toHaveCount(0);
 expect(writes.map(write=>write.workspace)).toEqual(workspaces.slice(0,2).map(w=>w.id));
});
