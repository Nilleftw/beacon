// Isolated in-memory demonstration. No client credentials, customer exports, live feed or real API.
const teams=['North','South'];
const people=[{id:'00000000-0000-4000-8000-000000000101',label:'Alex Morgan'},{id:'00000000-0000-4000-8000-000000000102',label:'Robin Taylor'}];
const workspaces=[
 {id:'demo-a',name:'Northwind Lab',customer_code:'NWL',responsible_team:'North'},
 {id:'demo-b',name:'Cedar Test Company',customer_code:'CED',responsible_team:'South'},
 {id:'demo-c',name:'Orbit Demo Services',customer_code:'ORB',responsible_team:'North'},
].map(w=>({...w,can_record:true,can_manage:true,can_create:true,can_edit_devices:true,can_batch_devices:true,can_decommission_devices:true}));
const sites=workspaces.flatMap((w,i)=>[{id:'site-'+i,name:'Demo site '+(i+1),site_code:'LAB-0'+(i+1),tenant_id:w.id,workspace_id:w.id,team:w.responsible_team}]);
const deviceTypes=[['fortinet','fortios','FortiGate 60F','7.4.9'],['fortinet','fortimanager','FortiManager VM','7.6.1'],['cisco','asa','FPR1010','9.16(4)57'],['cisco','ios_xe','C9200-24P','17.9.4']];
const assets=sites.flatMap((site,i)=>deviceTypes.map(([vendor,product,model,version],j)=>({id:`demo-device-${i}-${j}`,hostname:`lab-${i+1}-${['edge','manager','vpn','switch'][j]}.example`,tenant_id:site.tenant_id,site_id:site.id,vendor,product,model,model_display:model,version:i===2?({fortios:'7.4.13',fortimanager:'7.6.8',asa:'9.16(4)103',ios_xe:'17.9.5'}[product]??version):version,responsible_team:site.team,retired_at:null})));
// Fictional legacy deployment examples. Dates/builds are illustrative, not vendor evidence.
assets.push(
 {id:'demo-legacy-gate',hostname:'lab-legacy-edge.example',tenant_id:sites[0].tenant_id,site_id:sites[0].id,vendor:'fortinet',product:'fortios',model:'FortiGate 60D',model_display:'FortiGate 60D',version:'v6.0.17-build9003',responsible_team:sites[0].team,retired_at:null},
 {id:'demo-legacy-manager',hostname:'lab-legacy-manager.example',tenant_id:sites[1].tenant_id,site_id:sites[1].id,vendor:'fortinet',product:'fortimanager',model:'FortiManager 200D',model_display:'FortiManager 200D',version:'v6.2.3-build9004',responsible_team:sites[1].team,retired_at:null},
);
const specs=[
 ['fortinet','FG-IR-99-001','Synthetic FortiOS remote code execution','FortiOS','fortios','CRITICAL',9.8,true,'7.4.13'],
 ['cisco','cisco-sa-demo-asa-01','Synthetic Cisco ASA authentication bypass','Cisco ASA','asa','HIGH',8.8,true,'9.16(4)103'],
 ['fortinet','FG-IR-99-002','Synthetic FortiManager privilege escalation','FortiManager','fortimanager','HIGH',8.1,false,'7.6.8'],
 ['cisco','cisco-sa-demo-iosxe-02','Synthetic Cisco IOS XE denial of service','Cisco IOS XE','ios_xe','MEDIUM',5.3,false,'17.9.5'],
 ['fortinet','FG-IR-99-003','Synthetic FortiOS completed example','FortiOS','fortios','HIGH',7.5,false,'7.4.13'],
 ['fortinet','FG-IR-99-004','Synthetic unassessed FortiAuthenticator example','FortiAuthenticator','fortiauthenticator','LOW',3.3,false,null],
];
const hash=(n)=>n.toString(16).padStart(64,'0');
const advisories=specs.map(([vendor,advisory_id,title,label,product,advisory_severity,score,kev,fixed],i)=>({vendor,advisory_id,title,affected_products:[label],product,advisory_severity,advisory_cvss_base_score:score,cisa_kev:kev,cves:[`CVE-2099-${91001+i}`],published_date:`2026-12-${String(19-i).padStart(2,'0')}`,updated_date:'2026-12-20',content_sha256:hash(i+1),vendor_summary:'Fictional advisory for an interactive demo. No real vulnerability, vendor statement or customer device is represented.',fixed}));
const rows=advisories.flatMap((a,i)=>assets.filter(asset=>asset.product===a.product).map((asset,j)=>({vendor:a.vendor,vendor_advisory_id:a.advisory_id,advisory_title:a.title,tenant_id:asset.tenant_id,site_id:asset.site_id,asset_id:asset.id,hostname:asset.hostname,product:asset.product,model:asset.model,version:asset.version,responsible_team:asset.responsible_team,match_state:i===4||j===2?'NOT_AFFECTED':j===1&&i===2?'UNKNOWN':'AFFECTED',workflow_state:i===4?'RESOLVED':j===1?'INVESTIGATING':'NEW',fixed_firmware_from:a.fixed,evaluation_stale:false,latest_revision_sha256:a.content_sha256,latest_asset_fingerprint:hash(500+i*10+j),matched_kev:a.cisa_kev?[a.cves[0]]:[],matched_cves:a.cves,needs_review:j===1&&i===2,assignee:j===0&&i===0?{...people[0],is_me:true}:null,assignment_revision:j===0&&i===0?1:0,last_change_at:j===0&&i===0?'2026-12-20T09:00:00Z':null,history:[],assignment_history:j===0&&i===0?[{id:1,previous_label:null,next_label:people[0].label,actor_label:people[0].label,created_at:'2026-12-20T09:00:00Z'}]:[]})));
for(const f of rows){const a=advisories.find(item=>item.advisory_id===f.vendor_advisory_id);if(f.product==='asa'&&f.match_state==='AFFECTED')f.cisco_first_fixed={source:'csaf',advisory:a.advisory_id,revision:a.content_sha256,product:f.product,installed:f.version,model:f.model,recorded_platform:null,platform:'Cisco ASA',version:a.fixed};}
const modelFamilies={fortios:'FortiGate',fortimanager:'FortiManager',asa:'Cisco ASA',ios_xe:'Catalyst'};
const lifecycles={
 'FortiGate 60F':{state:'supported',end_of_support:'2099-12-31',verified_release:'7.4.13',verified_release_source:'https://example.invalid/synthetic-support'},
 'FortiGate 60D':{state:'end_of_support',end_of_support:'2024-12-31',support_source:'https://example.invalid/synthetic-support',vendor_final_release:'6.0.17',vendor_final_release_source:'https://example.invalid/synthetic-support'},
 'FortiManager 200D':{state:'end_of_support',end_of_support:'2025-12-31',support_source:'https://example.invalid/synthetic-support',verified_release:'6.2.3',verified_product:'FortiManager',verified_release_source:'https://example.invalid/synthetic-support'},
 'FPR1010':{state:'supported',end_of_support:'2099-12-31',last_train:'9.16',compatibility_source:'https://example.invalid/synthetic-support'},
};
for(const f of rows){
 if(f.model==='FortiGate 60D'||f.model==='FortiManager 200D')f.model_lifecycle=lifecycles[f.model];
}
const models=[...new Map(assets.map(a=>[a.vendor+':'+a.model,{id:a.model,vendor:a.vendor,product:a.product,family:modelFamilies[a.product],name:a.model,devices:assets.filter(b=>b.vendor===a.vendor&&b.model===a.model).length,lifecycle:lifecycles[a.model]??null}])).values()];
const localAccounts=[
 {id:people[0].id,username:'demo-operator',status:'Active',roles:['operator'],comment:'Alex Morgan (fictional)',is_self:true},
 {id:people[1].id,username:'demo-technician',status:'Active',roles:['technician'],comment:'Robin Taylor (fictional)'},
 {id:'00000000-0000-4000-8000-000000000103',username:'demo-viewer',status:'Active',roles:['viewer'],comment:'Read-only example'},
];
const memberships=[
 ...localAccounts.map((a,i)=>({id:a.id,provider:'local',username:a.username,display_name:a.comment,team:i===1?'South':'North'})),
 {id:'00000000-0000-4000-8000-000000000104',provider:'entra',display_name:'Casey Example',handle:'casey@example.invalid',last_verified_role:'analyst',team:'South',comment:'Synthetic Microsoft account'},
];
const teamCounts=Object.fromEntries(teams.map(team=>[team,{customers:workspaces.filter(w=>w.responsible_team===team).length,devices:assets.filter(a=>a.responsible_team===team).length,retained_customers:0,retained_devices:0}]));
// Synthetic catalog records, with the same shape as Beacon's real endpoints.
const releases=[
 {product:'FortiOS',version:'6.0.17',build:'9003',models:['FG-60D'],kind:'standard'},
 {product:'FortiManager',version:'6.2.3',build:'9004',models:['FMG-200D'],kind:'standard'},
 {product:'FortiOS',version:'7.4.13',build:'9001',models:['FG-60F'],kind:'standard'},
 {product:'FortiManager',version:'7.6.8',build:'9002',models:['FMG-VM'],kind:'standard'},
 {product:'Cisco ASA',version:'9.16.4.103',build:null,models:['FPR1010'],kind:'standard'},
].map(r=>({...r,source:'https://example.invalid/synthetic-release-notes'}));
const list=(items,extra={})=>({items,has_more:false,total:items.length,...extra});
const complete=f=>['RESOLVED','NOT_APPLICABLE'].includes(f.workflow_state)||f.match_state==='NOT_AFFECTED';
const findingKey=(f)=>`${f.asset_id}/${f.vendor}/${f.vendor_advisory_id}`;
function scoped(items,url){const team=url.searchParams.get('team_scope'),workspace=url.searchParams.get('workspace_id'),site=url.searchParams.get('site_id');return items.filter(item=>(!team||item.responsible_team===team||item.team===team)&&(!workspace||item.tenant_id===workspace||item.workspace_id===workspace)&&(!site||item.site_id===site));}
function applyAssignment(f,assigneeId){
 const previous=f.assignee,next=people.find(person=>person.id===assigneeId);
 if((previous?.id??null)===(next?.id??null))return assignment(f);
 f.assignee=next?{...next,is_me:next.id===people[0].id}:null;
 f.assignment_revision++;
 f.last_change_at=new Date().toISOString();
 f.assignment_history.unshift({id:f.assignment_revision,previous_label:previous?.label??null,next_label:f.assignee?.label??null,actor_label:people[0].label,created_at:f.last_change_at});
 return assignment(f);
}
function applyWorkflow(f,payload){
 f.last_change_at=new Date().toISOString();
 const event={...payload,id:crypto.randomUUID(),actor_label:people[0].label,created_at:f.last_change_at};
 f.workflow_state=event.state;f.history.unshift(event);return event;
}
function batchChange(url,body,kind){
 const workspace=url.searchParams.get('workspace_id');
 if(!workspaces.some(w=>w.id===workspace&&w.can_record)||!Array.isArray(body.items)||!body.items.length||body.items.length>25||
    new Set(body.items.map(item=>item.asset_id)).size!==body.items.length)return {error:{code:'DEMO_INVALID_SELECTION'}};
 const targets=body.items.map(item=>({item,f:rows.find(f=>f.asset_id===item.asset_id&&f.vendor===body.vendor&&f.vendor_advisory_id===body.advisory_id&&f.tenant_id===workspace)}));
 if(targets.some(({f})=>!f))return {error:{code:'DEMO_INVALID_SELECTION'}};
 const stale=targets.some(({f,item})=>kind==='assignment'?
   item.expected_revision!==f.assignment_revision||(item.expected_assignee_id??null)!==(f.assignee?.id??null):
   (item.expected_event_id??null)!==(f.history[0]?.id??null)||item.expected_revision_sha256!==f.latest_revision_sha256||item.expected_asset_fingerprint!==f.latest_asset_fingerprint);
 if(stale)return {error:{code:'DEMO_SELECTION_CHANGED'},status:409};
 if(kind==='assignment'&&!people.some(p=>p.id===body.assignee_id))return {error:{code:'DEMO_INVALID_ASSIGNEE'}};
 if(kind==='workflow'&&(!['INVESTIGATING','PLANNED','RESOLVED','NOT_APPLICABLE'].includes(body.state)||!body.reason?.trim()))return {error:{code:'DEMO_INVALID_STATUS'}};
 return {items:targets.map(({f})=>({asset_id:f.asset_id,...(kind==='assignment'?applyAssignment(f,body.assignee_id):applyWorkflow(f,{state:body.state,reason:body.reason,ticket_reference:body.ticket_reference}))}))};
}
function assignment(f){return {revision:f.assignment_revision,assignee:f.assignee,can_assign:true,viewer_id:people[0].id,eligible:people,history:f.assignment_history};}
function mock(url,method,body){
 const path=url.pathname;
 const simulatedWrite=path==='/auth/logout'||path==='/api/findings/assignment/batch'||path==='/api/findings/workflow/batch'||(path.startsWith('/api/findings/')&&(path.endsWith('/assignment')||path.endsWith('/workflow')));
 if(method!=='GET'&&!simulatedWrite)return {error:{code:'DEMO_ACTION_DISABLED'}};
 const data=()=>{try{return JSON.parse(body||'{}')}catch{return {}}};
 if(path==='/auth/session')return {authenticated:true,auth_mode:'demo',username:'demo-operator',account_label:'demo-operator',can_manage_accounts:true,can_manage_sso:true,can_change_password:false};
 if(path==='/auth/logout'&&method==='POST'){location.hash='#/';location.reload();return 204;}
 if(path==='/api/context')return {tenant_id:workspaces[0].id,name:'Synthetic demo workspace',can_assign_team:true,can_remove_inventory:true,source_health_by_vendor:{},running_build_revision:'synthetic-demo'};
 if(method==='GET'&&path==='/api/settings/teams')return list(teams,{counts:teamCounts});
 if(method==='GET'&&path==='/api/system/accounts')return list(localAccounts);
 if(method==='GET'&&path==='/api/system/roles')return list([]);
 if(method==='GET'&&path==='/api/system/team-memberships')return list(memberships,{teams});
 if(path==='/api/teams')return list(teams);
 if(path==='/api/msp/workspaces')return list(workspaces);
 if(path==='/api/settings/smtp')return {unavailable:true,can_manage:false};
 if(path==='/api/settings/entra')return {available:false,can_manage:false};
 if(path==='/api/kev/sync'||path==='/api/fortios-releases/sync')return {phase:'unavailable',enabled:false,can_manage:false};
 if(path==='/api/assets/import/capabilities')return {};
 if(path==='/api/customers/capabilities')return {can_create:true};
 if(path==='/api/sites')return list(scoped(sites,url));
 if(path==='/api/msp/overview')return list(sites.map(s=>({workspace_id:s.tenant_id,workspace:workspaces.find(w=>w.id===s.tenant_id).name,customer_code:workspaces.find(w=>w.id===s.tenant_id).customer_code,site_id:s.id,site:s.name,site_code:s.site_code,responsible_team:s.team,can_manage:true,can_create:true,can_assign_customer_team:true,assets:assets.filter(a=>a.site_id===s.id).length})));
 if(path==='/api/advisories')return list(advisories);
 if(path==='/api/msp/advisory-status')return list(advisories.flatMap(a=>{const f=scoped(rows,url).filter(x=>x.vendor_advisory_id===a.advisory_id);return f.length?[{vendor:a.vendor,advisory_id:a.advisory_id,affected_assets:f.filter(x=>x.match_state==='AFFECTED').length,open_decisions:f.filter(x=>!complete(x)&&x.match_state==='AFFECTED').length,unresolved_assets:f.filter(x=>x.match_state==='UNKNOWN'&&!complete(x)).length,completed_decisions:f.filter(x=>x.workflow_state==='RESOLVED'&&x.match_state!=='NOT_AFFECTED').length,verified_fixed_assets:f.filter(x=>x.match_state==='NOT_AFFECTED').length,open_kev_cves:f.filter(x=>!complete(x)&&x.match_state==='AFFECTED').length&&a.cisa_kev?a.cves:[]}]:[]}),{kev_catalog_released_at:'2026-12-20T00:00:00Z'});
 if(method==='POST'&&path==='/api/findings/assignment/batch')return batchChange(url,data(),'assignment');
 if(method==='POST'&&path==='/api/findings/workflow/batch')return batchChange(url,data(),'workflow');
 if(path==='/api/assets')return list(scoped(assets,url));
 if(path==='/api/findings')return list(scoped(rows,url).filter(f=>(!url.searchParams.get('vendor')||f.vendor===url.searchParams.get('vendor'))&&(!url.searchParams.get('advisory_id')||f.vendor_advisory_id===url.searchParams.get('advisory_id'))));
 if(path==='/api/my-work'){const items=rows.filter(f=>f.assignee?.is_me&&!complete(f));return list(items,{needs_review:items.filter(f=>f.needs_review).length});}
 if(method==='GET'&&(path==='/api/device-models'||path==='/api/model-catalogue'))return list(models,{can_edit:false});
 if(method==='GET'&&path.startsWith('/api/model-catalogue/')&&path.endsWith('/devices')){
  const model=models.find(m=>m.id===decodeURIComponent(path.split('/')[3]));
  return model?list(assets.filter(a=>a.vendor===model.vendor&&a.model===model.name),{model}):{error:{code:'MODEL_NOT_FOUND'},status:404};
 }
 if(path==='/api/fortinet-lifecycle')return {FortiOS:{'6.0':'2024-12-31','7.4':'2099-12-31'},FortiManager:{'6.2':'2025-12-31','7.6':'2099-12-31'}};
 if(path==='/api/fortios-releases')return list(releases.filter(r=>r.product==='FortiOS'));
 if(path==='/api/product-releases')return list(releases.filter(r=>r.product!=='FortiOS'));
 if(path.startsWith('/api/advisories/')&&path.includes('/revisions/')){const a=advisories.find(a=>path.includes('/'+a.advisory_id+'/'));return a?{...a,advisory_facts:{impacts:[a.product==='fortios'?'Fictional example: an unauthenticated attacker could execute code in the demo scenario.':'Fictional example: an authenticated user could gain additional privileges.']},source_format:a.vendor==='fortinet'?'csaf':'cisco',entries:[],vendor_summary:a.vendor_summary,advisory_description:{text:a.vendor_summary}}:{};}
 const f=rows.find(f=>path.startsWith('/api/findings/'+findingKey(f)+'/')&&f.tenant_id===url.searchParams.get('workspace_id'));
 if(f&&path.endsWith('/assignment')){
  if(method==='GET')return assignment(f);
  if(method==='PUT'){const d=data();if(d.expected_revision!==f.assignment_revision||(d.expected_assignee_id??null)!==(f.assignee?.id??null))return {error:{code:'DEMO_SELECTION_CHANGED'},status:409};return applyAssignment(f,d.assignee_id);}
 }
 if(f&&path.endsWith('/workflow')){
  if(method==='GET')return list(f.history);
  if(method==='POST'){const d=data();if((d.expected_event_id??null)!==(f.history[0]?.id??null)||d.expected_revision_sha256!==f.latest_revision_sha256||d.expected_asset_fingerprint!==f.latest_asset_fingerprint)return {error:{code:'DEMO_SELECTION_CHANGED'},status:409};return applyWorkflow(f,d);}
 }
 if(method==='GET')return list([]);
 return {error:{code:'DEMO_ACTION_DISABLED'}};
}
export function installDemoApi(){
 window.fetch=async (input,init={})=>{const url=new URL(typeof input==='string'?input:input.url,location.origin);const method=(init.method||input?.method||'GET').toUpperCase();
  if(url.origin!==location.origin)throw Error('External requests are disabled in this demo');
  if(/^\/(api|auth)\//.test(url.pathname)){if(init.signal?.aborted)throw init.signal.reason;const result=mock(url,method,init.body);if(result===204)return new Response(null,{status:204});return new Response(JSON.stringify(result),{status:result.status??(result.error?403:200),headers:{'Content-Type':'application/json'}});}
  throw Error('Real network requests are disabled in this demo');
 };
 const disableExternalLinks=()=>{
  for(const link of document.querySelectorAll('a[href]')){
   const url=new URL(link.href,location.href);
   if(url.origin!==location.origin&&url.protocol!=='blob:'){
    link.removeAttribute('href');link.removeAttribute('target');
    link.setAttribute('aria-disabled','true');link.setAttribute('title','External links are disabled in this demo');
   }
  }
 };
 new MutationObserver(disableExternalLinks).observe(document.documentElement,{subtree:true,childList:true,attributes:true,attributeFilter:['href']});
 document.addEventListener('click',event=>{const link=event.target.closest?.('a[href]');if(link&&new URL(link.href,location.href).origin!==location.origin)event.preventDefault();},true);

}
