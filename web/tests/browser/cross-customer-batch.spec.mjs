import {expect,test} from '@playwright/test';

const uuid=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');
const workspaces=[1,2,3,4].map(n=>({id:uuid(n),name:'Synthetic customer '+n,can_record:n!==4}));
const me={id:uuid(10),label:'Jordan Andersson'},other={id:uuid(11),label:'Samira Bergström-Lindgren'};
const advisory='FG-IR-26-500',vendor='fortinet',title='Synthetic cross-customer gateway advisory';
const rows=workspaces.map((workspace,i)=>({vendor,vendor_advisory_id:advisory,tenant_id:workspace.id,
 site_id:uuid(21+i),asset_id:uuid(31+i),hostname:'lab-gateway-0'+(i+1),advisory_title:title,
 product:'FortiOS',model:'FortiGate 101F',version:'7.6.1',workflow_state:'INVESTIGATING',
 match_state:'AFFECTED',latest_revision_sha256:'revision',latest_asset_fingerprint:'fingerprint',assignee:null}));
async function fixture(page,baseURL,{failure=null}={}){
 const data=structuredClone(rows),writes=[];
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
   expect(workspaces.find(w=>w.id===workspace).can_record).toBe(true);
   if(workspace===workspaces[1].id&&failure)return route.fulfill({status:failure,json:{error:{code:'SYNTHETIC'}}});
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
   case '/api/msp/workspaces':return items(workspaces);
   case '/api/teams':return items([]);
   case '/api/sites':return items(data.filter(row=>row.tenant_id===workspace).map(row=>({id:row.site_id,name:'Synthetic site',site_code:'LAB'})));
   case '/api/msp/overview':return items(data.map((row,i)=>({workspace_id:row.tenant_id,site_id:row.site_id,workspace:workspaces[i].name,site:'Synthetic site',site_code:'LAB'})));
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
  await expect(dialog.getByText(/Synthetic customer 3: 1 device — not attempted/)).toBeVisible();
  await expect(dialog.getByRole('button',{name:'Save statuses'})).toBeDisabled();
  await page.screenshot({path:info.outputPath('cross-status-partial.png'),animations:'disabled'});
  await dialog.getByRole('button',{name:'Close and reload'}).click();
  expect(writes).toHaveLength(2);
 }else{
  await expect(dialog).toHaveCount(0);
  expect(writes).toHaveLength(3);
 }
});
