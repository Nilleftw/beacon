// Isolated in-memory demonstration. No client credentials, customer exports, live feed or real API.
import {advisoryVendorIds} from '../advisory-vendors.mjs';
import {verifiedFirmwareFix} from '../finding-explanation.mjs';
import {archiveAdvisories,archiveCatalogs,archiveDevices,archiveFindings,archiveProductNames} from './archive-fixture.mjs';
const teams=['North','South'];
const people=[{id:'00000000-0000-4000-8000-000000000101',label:'Alex Morgan'},{id:'00000000-0000-4000-8000-000000000102',label:'Robin Taylor'}];
const workspaces=[
 {id:'demo-a',name:'Northwind Lab',customer_code:'NWL',responsible_team:'North'},
 {id:'demo-b',name:'Cedar Test Company',customer_code:'CED',responsible_team:'South'},
 {id:'demo-c',name:'Orbit Demo Services',customer_code:'ORB',responsible_team:'North'},
].map(w=>({...w,can_record:true,can_manage:true,can_report:true}));
const sites=workspaces.flatMap((w,i)=>[{id:'site-'+i,name:'Demo site '+(i+1),site_code:'LAB-0'+(i+1),tenant_id:w.id,workspace_id:w.id,team:w.responsible_team}]);
const deviceTypes=[['fortinet','fortios','FortiGate 60F','7.4.9'],['fortinet','fortimanager','FortiManager VM','7.6.1'],['cisco','asa','FPR1010','9.16(4)57'],['cisco','ios_xe','C9200-24P','17.9.4']];
// Public model evidence mirrors the reviewed production reference, not the
// fictional advisory fixtures. Do not infer hardware lifecycle from a release.
const modelEvidence={
 'FortiGate 60F':{state:'announced',end_of_support:'2032-01-13',support_source:'https://support.fortinet.com/rss/Hardware.xml',
  verified_release:'8.0.1',verified_release_source:'https://docs.fortinet.com/document/fortigate/8.0.1/fortios-release-notes/760203/introduction-and-supported-models'},
 FPR1010:{state:'unverified',verified_product:'ASA',verified_release:'9.24(10)',
  verified_release_source:'https://www.cisco.com/c/en/us/td/docs/security/asa/compatibility/asamatrx.html'},
 FPR4110:{state:'announced',end_of_support:'2027-01-31',
  support_source:'https://www.cisco.com/c/en/us/products/collateral/security/firepower-ngfw/firepower-4110-series-security-appliances-eol.html',
  last_train:'9.18',compatibility_source:'https://www.cisco.com/c/en/us/td/docs/security/asa/upgrade/asa-upgrade/planning.html'},
};
const networkAssets=sites.flatMap((site,i)=>deviceTypes.map(([vendor,product,model,version],j)=>({id:`demo-device-${i}-${j}`,hostname:`lab-${i+1}-${['edge','manager','vpn','switch'][j]}.example`,tenant_id:site.tenant_id,site_id:site.id,vendor,product,model,model_display:model,version:i===2?({fortios:'7.4.13',fortimanager:'7.6.8',asa:'9.16(4)103',ios_xe:'17.9.5'}[product]??version):version,responsible_team:site.team,model_lifecycle:modelEvidence[model],retired_at:null})));
const serverAssets=sites.flatMap((site,i)=>[
 {product:'11923',version:['20348.8000','20348.8100','20348.8200'][i],edition:'Standard',platform:'x64 LTSC',hostname:`lab-${i+1}-srv.example`},
 {product:'12437',version:['26100.8000','26100.8100','26100.8200'][i],edition:'Datacenter',platform:'x64 LTSC',hostname:`lab-${i+1}-core.example`},
].map((server,j)=>({...server,id:`demo-server-${i}-${j}`,external_id:`SYN-SRV-${i+1}-${j+1}`,tenant_id:site.tenant_id,site_id:site.id,vendor:'microsoft',model:null,responsible_team:site.team,last_verified_at:'2026-12-20T08:30:00Z',retired_at:null})));
const retiredModel='Synthetic firewall (retired model)';
const retiredLifecycle={state:'end_of_support',end_of_support:'2025-01-01',support_source:'https://example.invalid/synthetic-support-evidence',vendor_final_release:'6.0.99',vendor_final_release_source:'https://example.invalid/synthetic-compatibility'};
networkAssets.push({id:'demo-legacy',hostname:'lab-legacy.example',tenant_id:sites[0].tenant_id,site_id:sites[0].id,vendor:'fortinet',product:'fortios',model:retiredModel,model_display:retiredModel,version:'6.0.99',responsible_team:sites[0].team,model_lifecycle:retiredLifecycle,retired_at:null});
const expandedAssets=archiveDevices(sites);
networkAssets.push(...expandedAssets);
const assets=[...networkAssets,...serverAssets];
const specs=[
 ['fortinet','FG-IR-99-001','Synthetic FortiOS remote code execution','FortiOS','fortios','CRITICAL',9.8,true,'7.4.13'],
 ['cisco','cisco-sa-demo-asa-01','Synthetic Cisco ASA authentication bypass','Cisco ASA','asa','HIGH',8.8,true,'9.16(4)103'],
 ['fortinet','FG-IR-99-002','Synthetic FortiManager privilege escalation','FortiManager','fortimanager','HIGH',8.1,false,'7.6.8'],
 ['cisco','cisco-sa-demo-iosxe-02','Synthetic Cisco IOS XE denial of service','Cisco IOS XE','ios_xe','MEDIUM',5.3,false,'17.9.5'],
 ['fortinet','FG-IR-99-003','Synthetic FortiOS completed example','FortiOS','fortios','HIGH',7.5,false,'7.4.8'],
 ['fortinet','FG-IR-99-004','Synthetic unassessed FortiAuthenticator example','FortiAuthenticator','fortiauthenticator','LOW',3.3,false,null],
 ['microsoft','CVE-2099-91007','Synthetic Windows Server 2022 remote code execution','Windows Server 2022','11923','CRITICAL',9.8,false,'20348.8200'],
 ['microsoft','CVE-2099-91008','Synthetic Windows Server 2025 privilege escalation','Windows Server 2025 Core','12437','HIGH',8.1,false,'26100.8200'],
 ['microsoft','CVE-2099-91009','Synthetic optional Windows Server DNS role','Windows Server 2022','11923','HIGH',8.1,false,'20348.8200'],
];
const hash=(n)=>n.toString(16).padStart(64,'0');
const advisories=specs.map(([vendor,advisory_id,title,label,product,advisory_severity,score,kev,fixed],i)=>({vendor,advisory_id,title,affected_products:[label],product,advisory_severity,advisory_cvss_base_score:score,cisa_kev:kev,cves:[`CVE-2099-${91001+i}`],published_date:`2026-12-${String(19-i).padStart(2,'0')}`,updated_date:'2026-12-20',content_sha256:hash(i+1),vendor_summary:'Fictional advisory for an interactive demo. No real vulnerability, vendor statement or customer device is represented.',fixed}));
const rows=advisories.flatMap((a,i)=>assets.filter(asset=>asset.product===a.product&&asset.id!=='demo-legacy').map((asset,j)=>({vendor:a.vendor,vendor_advisory_id:a.advisory_id,advisory_title:a.title,tenant_id:asset.tenant_id,site_id:asset.site_id,asset_id:asset.id,hostname:asset.hostname,product:asset.product,model:asset.model,version:asset.version,responsible_team:asset.responsible_team,match_state:i===4||j===2?'NOT_AFFECTED':i===8?'UNKNOWN':'AFFECTED',workflow_state:i===4?'RESOLVED':j===1?'INVESTIGATING':'NEW',fixed_firmware_from:a.vendor==='microsoft'?null:a.fixed,evaluation_stale:false,latest_revision_sha256:a.content_sha256,latest_asset_fingerprint:hash(500+i*10+j),matched_kev:a.cisa_kev?[a.cves[0]]:[],matched_cves:a.cves,needs_review:i===8&&j!==2,assignee:j===0&&i===0?{...people[0],is_me:true}:null,assignment_revision:j===0&&i===0?1:0,last_change_at:j===0&&i===0?'2026-12-20T09:00:00Z':null,history:[],assignment_history:j===0&&i===0?[{id:1,previous_label:null,next_label:people[0].label,actor_label:people[0].label,created_at:'2026-12-20T09:00:00Z'}]:[]})));
for(const f of rows){
 const a=advisories.find(item=>item.advisory_id===f.vendor_advisory_id);
 const asset=networkAssets.find(item=>item.id===f.asset_id);
 if(asset?.model_lifecycle)f.model_lifecycle=asset.model_lifecycle;
 if(f.match_state==='NOT_AFFECTED'&&a.fixed&&f.vendor!=='microsoft')
  f.reason=f.product==='fortios'?'vendor-confirmed FortiOS fix covers this release in the same branch':'vendor-confirmed fix covers this release in the same branch';
 if(f.match_state!=='AFFECTED'||!a.fixed)continue;
 // Exercise exactly the same revision- and input-bound evidence as the real API.
 // Advisory IDs and fixes remain fictional and must never guide remediation.
 const evidence={source:'csaf',advisory:a.advisory_id,revision:a.content_sha256,
  product:f.product,installed:f.version,model:f.model,recorded_platform:f.platform??null,version:a.fixed};
 if(f.vendor==='fortinet')f.fortinet_first_fixed={...evidence,edition:f.edition??null};
 if(f.product==='asa')f.cisco_first_fixed={...evidence,platform:'Cisco ASA'};
}
for(const f of rows.filter(f=>f.vendor==='microsoft')){
 const asset=serverAssets.find(a=>a.id===f.asset_id),a=advisories.find(item=>item.advisory_id===f.vendor_advisory_id);
 Object.assign(f,{edition:asset.edition,platform:asset.platform,last_verified_at:asset.last_verified_at,fixed_build:a.fixed,fix_kb:f.product==='11923'?'KB9999001':'KB9999002',reason:f.match_state==='NOT_AFFECTED'?'Covered by cumulative security update '+(f.product==='11923'?'KB9999001':'KB9999002')+' (fixed build '+a.fixed+')':f.match_state==='UNKNOWN'?'Synthetic missing update; verify whether the optional role is installed.':'Missing cumulative security update '+(f.product==='11923'?'KB9999001':'KB9999002')+' (fixed build '+a.fixed+')',windows_evidence:{statuses:[f.match_state==='NOT_AFFECTED'?'Fixed':'Known affected'],severity:[a.advisory_severity],scores:[['CVSS',a.advisory_cvss_base_score]],fixes:[]}});
}
advisories.push(...archiveAdvisories);
rows.push(...archiveFindings(expandedAssets));
const productNames={...archiveProductNames,fortios:'FortiOS',fortimanager:'FortiManager',asa:'Cisco ASA',ios_xe:'Cisco IOS XE','11923':'Windows Server 2022','12437':'Windows Server 2025 Core'};
const models=[...new Map(networkAssets.map(a=>[a.vendor+':'+a.model,{id:a.model,vendor:a.vendor,family:productNames[a.product],name:a.model,devices:networkAssets.filter(x=>x.model===a.model&&x.vendor===a.vendor).length,active_devices:networkAssets.filter(x=>x.model===a.model&&x.vendor===a.vendor&&!x.retired_at).length,lifecycle:a.model_lifecycle??{state:'unverified'}}])).values()];
// Registered catalog models may exist without assigned inventory devices.
models.push({id:'FPR4110',vendor:'cisco',family:'Cisco ASA',name:'FPR4110',devices:0,active_devices:0,lifecycle:modelEvidence.FPR4110});
// Synthetic catalog records, with the same shape as Beacon's real endpoints.
const releases=[
 {product:'FortiOS',version:'7.4.13',build:'9001',models:['FG-60F'],kind:'standard'},
 {product:'FortiOS',version:'6.0.99',build:'9099',models:[retiredModel],kind:'standard'},
 {product:'FortiSwitchOS',version:'7.6.99',build:'9900',models:['FS-DEMO'],kind:'standard'},
 {product:'FortiAP',version:'7.6.99',build:'9900',models:['FAP-DEMO'],kind:'standard'},
 {product:'Cisco ISE',version:'3.4 patch 99',build:null,models:[],kind:'standard'},
 {product:'FortiManager',version:'7.6.8',build:'9002',models:['FMG-VM'],kind:'standard'},
 {product:'Cisco ASA',version:'9.16.4.103',build:null,models:['FPR1010'],kind:'standard'},
].map(r=>({...r,source:'https://example.invalid/synthetic-release-notes'}));
const list=(items,extra={})=>({items,has_more:false,total:items.length,...extra});
// Mirror the production advisory-status contract and detail/report outcome.
// NOT_AFFECTED is only completed when the matcher supplied verified fix evidence.
// Unknown and stale assessments must remain reviewable even after a prior decision.
const completedDecisions=new Set(['RESOLVED','ACCEPTED_RISK','NOT_APPLICABLE']);
const reviewDecisions=new Set(['AWAITING_VERIFICATION','NEEDS_REVIEW']);
const statusLabels={PLANNED:'Planned',INVESTIGATING:'Investigating',RESOLVED:'Resolved',ACCEPTED_RISK:'Risk accepted',NOT_APPLICABLE:'Not applicable',AWAITING_VERIFICATION:'Awaiting verification',NEEDS_REVIEW:'Decision needs review'};
const stale=f=>Boolean(f.evaluation_stale||f.workflow_state==='RECHECK_PENDING');
const coveredUpdate=f=>f.vendor==='microsoft'&&Boolean(f.fixed_build&&f.fix_kb&&f.reason==='Covered by cumulative security update '+f.fix_kb+' (fixed build '+f.fixed_build+')');
export function outcome(f){
 if(stale(f))return {bucket:'Needs review',status:'Reassessment pending',assessment:'Reassessment pending'};
 if(f.match_state==='UNKNOWN')return {bucket:'Needs review',status:'Needs review',assessment:'Not confirmed'};
 if(f.match_state==='NOT_AFFECTED'){
  if(coveredUpdate(f)||verifiedFirmwareFix(f))return {bucket:'Completed',status:'Fixed',assessment:f.vendor==='microsoft'?'Patch covered':'Fixed'};
  return {bucket:'Not affected',status:'Not affected',assessment:'Not affected'};
 }
 const bucket=completedDecisions.has(f.workflow_state)?'Completed':reviewDecisions.has(f.workflow_state)?'Needs review':'Unresolved';
 return {bucket,status:statusLabels[f.workflow_state]??'Unresolved',assessment:f.vendor==='microsoft'?'Affected OS build; exposure unverified':'Affected firmware; exposure unverified'};
}
const complete=f=>outcome(f).bucket==='Completed';
const canSetWorkflow=(f,state)=>!stale(f)&&f.match_state!=='NOT_AFFECTED'&&
 (['INVESTIGATING','PLANNED'].includes(state)||f.match_state==='AFFECTED'&&['RESOLVED','NOT_APPLICABLE'].includes(state));
const workRemaining=f=>['Unresolved','Needs review'].includes(outcome(f).bucket);
function advisoryImpact(a,findings){
 const current=findings.filter(f=>!stale(f)),affected=current.filter(f=>f.match_state==='AFFECTED');
 const open=affected.filter(f=>!complete(f)),unknown=current.filter(f=>f.match_state==='UNKNOWN');
 return {vendor:a.vendor,advisory_id:a.advisory_id,affected_assets:affected.length,
  open_decisions:open.length,workflow_review_assets:open.filter(f=>outcome(f).bucket==='Needs review').length,
  unresolved_assets:unknown.length,pending_recheck:findings.length-current.length,no_product_status_assets:0,
  completed_decisions:affected.filter(complete).length,verified_fixed_assets:current.filter(f=>outcome(f).status==='Fixed').length,
  not_affected_assets:current.filter(f=>f.match_state==='NOT_AFFECTED').length,
  open_kev_cves:open.length&&a.cisa_kev?a.cves:[]};
}
const findingKey=(f)=>`${f.asset_id}/${f.vendor}/${f.vendor_advisory_id}`;
const areaItems=(items,url)=>items.filter(item=>(item.vendor==='microsoft')===(url.searchParams.get('area')==='servers'));
const demoId=people[0].id;
const memberships=[{id:demoId,provider:'local',username:'demo-operator',team:'North'},{id:people[1].id,provider:'local',username:'demo-technician',team:'South'},{id:'00000000-0000-4000-8000-000000000103',provider:'entra',display_name:'Casey Example',name:'Casey Example',advisory_mail:null,handle:'casey@example.invalid',last_verified_role:'viewer',team:'North',comment:'Synthetic Microsoft user'}];
const accounts=[{id:demoId,username:'demo-operator',status:'Active',roles:['operator'],comment:'Demo administrator',protected:true,built_in_admin:true,is_self:true},{id:people[1].id,username:'demo-technician',status:'Active',roles:['technician'],comment:'Synthetic technician',recovery_email_verified:true},{id:'demo-invite',username:'demo-invited',status:'Invitation sent',roles:[],comment:'Synthetic pending invitation',invitation_status:'ACCEPTED'}];
let subscription={scope:'all',customer_ids:[],customers:workspaces.map(({id,name})=>({id,name})),available:true,reason:null,email_masked:'d•••@example.invalid',enabled:false,vendors:[],last_result:null};
const priorities=new Map();
const contacts=[{id:'demo-contact',name:'Taylor Example',role:'CISO',email_masked:'t•••@example.invalid',verified:true,critical:true,high:false,kev:true,enabled:false}];
function demoReportFix(f,a){
 if(outcome(f).bucket==='Not affected')return 'Not applicable';
 if(stale(f)||f.match_state==='UNKNOWN')return 'Not confirmed';
 if(['cvelist','HPE_CSAF','NETGATE_ASC'].includes(f.source_format)){
  const evidence=f.cvelist_first_fixed??f.direct_first_fixed;
  return evidence?.revision===f.latest_revision_sha256&&evidence.advisory===f.vendor_advisory_id&&evidence.product===f.product&&evidence.installed===f.version&&evidence.model===f.model?
   evidence.version+' ('+evidence.source+'; model compatibility not verified)':'Not confirmed';
 }
 return a.fixed??'Not confirmed';
}
function demoReport(url,customer){
 const a=advisories.find(item=>item.vendor===url.searchParams.get('vendor')&&item.advisory_id===url.searchParams.get('advisory_id'));
 if(!a)return {error:{code:'DEMO_INVALID_SELECTION'}};
 const findings=rows.filter(f=>f.vendor_advisory_id===a.advisory_id&&f.vendor===a.vendor&&(!customer||f.tenant_id===customer.id));
 const unresolved=findings.filter(f=>outcome(f).bucket==='Unresolved');
 const counts={affected_firmware:findings.filter(f=>!stale(f)&&f.match_state==='AFFECTED').length,
  unresolved:unresolved.length,needs_review:findings.filter(f=>outcome(f).bucket==='Needs review').length,
  completed:findings.filter(complete).length,fixed:findings.filter(f=>outcome(f).status==='Fixed').length,
  risk_accepted:findings.filter(f=>outcome(f).status==='Risk accepted').length,unassessed:0,
  not_affected:findings.filter(f=>outcome(f).bucket==='Not affected').length};
 const grouped=customer?findings.filter(f=>f.match_state==='AFFECTED'):unresolved;
 const report={title:a.title,advisory_id:a.advisory_id,revision:a.content_sha256,vendor:a.vendor,severity:a.advisory_severity,cvss_base_score:a.advisory_cvss_base_score,as_of:'2026-12-20T12:00:00Z',published:a.published_date,updated:a.updated_date,customer_count:new Set(findings.map(f=>f.tenant_id)).size,asset_count:findings.length,counts,cves:a.cves,kev_matches:a.cisa_kev?a.cves:[],kev_label:a.cisa_kev?'Listed':'Not listed',kev_released_at:'2026-12-20 00:00 UTC',source_url:'https://example.invalid/synthetic-advisory',remediation_targets:[...new Set(grouped.map(f=>f.version))].map(version=>({product:productNames[a.product],installed_version:version,count:grouped.filter(f=>f.version===version).length,fix:a.vendor==='microsoft'?findings[0]?.fix_kb+' (build '+a.fixed+')':demoReportFix(grouped.find(f=>f.version===version),a)})),next_steps:['Synthetic data only. Do not use this sample for remediation.'],summary:customer?'Fiktivt exempel för demonstrationen. Ingen faktisk kundinformation.\nLägesbild från: 2026-12-20 12:00 UTC\nPublicerad: '+a.published_date:['Synthetic Beacon report. No actionable vulnerability or customer data.','Report as of: 2026-12-20 12:00 UTC','Published: '+a.published_date,'Devices running affected software: '+counts.affected_firmware,'Work remaining: '+counts.unresolved,'Needs review: '+counts.needs_review,'Not assessed: '+counts.unassessed,'Completed: '+counts.completed,'Verified fixes: '+counts.fixed,'Risk accepted: '+counts.risk_accepted,'Not affected: '+counts.not_affected].join('\n'),'rows':findings.map(f=>({customer:workspaces.find(w=>w.id===f.tenant_id).name,site:sites.find(s=>s.id===f.site_id).name,device:f.hostname,product:productNames[f.product],model:f.model??f.edition,firmware:f.version,...outcome(f),fix:demoReportFix(f,a),owner:f.assignee?.label??'',team:f.responsible_team}))};
 if(customer){
  delete report.rows;report.customer=customer.name;report.customer_uncertain_count=findings.filter(f=>f.match_state==='UNKNOWN').length;
  const n=report.asset_count,affected=counts.affected_firmware,uncertain=report.customer_uncertain_count;
  const summary=sv=>{
   const device=sv?(n===1?'registrerad enhet':'registrerade enheter'):(n===1?'registered device':'registered devices');
   const raw=String(report.severity??'Unscored').toLowerCase();
   const grade=sv?({critical:'Kritisk',high:'Hög',medium:'Medel',low:'Låg'}[raw]??'Ej angiven'):raw[0].toUpperCase()+raw.slice(1);
   const lines=[(sv?'Sårbarhetsinformation':'Vulnerability information')+' · '+customer.name,
    report.cves.join(', '),report.title,grade+(typeof report.cvss_base_score==='number'?' '+report.cvss_base_score.toFixed(1):''),
    report.advisory_id+': '+report.source_url,(sv?'Publicerad: ':'Published: ')+report.published,
    n+' '+device+(sv?' · Lägesbild från: ':' · Report as of: ')+'2026-12-20 12:00 UTC',
    report.kev_matches.length?(sv?'Har utnyttjats i attacker (CISA KEV)':'Has been used in attacks (CISA KEV)'):(sv?'CISA KEV: ingen CVE listad':'CISA KEV: Not listed'),
    affected?(sv?affected+' av '+n+' '+device+' kör en sårbar version.':affected+' of '+n+' '+device+(affected===1?' is':' are')+' running affected software.'):
     (sv?'Inga registrerade enheter har bekräftats köra en sårbar version.':'No registered devices are confirmed to be running affected software.')];
   if(uncertain)lines.push(sv?'För '+uncertain+(uncertain===1?' enhet':' enheter')+' saknas en säker bedömning.':uncertain+(uncertain===1?' device':' devices')+' could not be assessed with certainty.');
   if(report.remediation_targets.length)lines.push(sv?'Rekommenderad åtgärd: Uppdatera berörda enheter där en lämplig fix finns.':'Recommended action: Update affected devices where a suitable fix is available.',
    ...report.remediation_targets.map(r=>r.product+' '+r.installed_version+': '+r.count+' – '+r.fix),sv?'Välj en kompatibel version som stöds.':'Choose a compatible, supported version.');
   if(uncertain)lines.push(sv?'Kontrollera även enheter där bedömningen är osäker.':'Check devices where the assessment is uncertain.');
   lines.push(n?(sv?'Bara registrerade enheter ingår. En sårbar version innebär inte att enheten har utsatts för en attack.':'Only registered devices are included. An affected version does not prove an attack occurred.'):(sv?'Inga registrerade enheter ingår. Det går därför inte att avgöra om ni är berörda.':'No registered devices are included. Your exposure cannot be determined.'),
    sv?'Fiktivt exempel för demonstrationen. Ingen faktisk kundinformation.':'Synthetic demo example. No actual customer information.');
   return lines.join('\n');
  };
  report.summaries={en:summary(false),sv:summary(true)};report.summary=report.summaries.en;
 }return report;
}
function scoped(items,url){const team=url.searchParams.get('team_scope'),workspace=url.searchParams.get('workspace_id'),site=url.searchParams.get('site_id');return items.filter(item=>(!team||item.responsible_team===team||item.team===team)&&(!workspace||item.tenant_id===workspace||item.workspace_id===workspace)&&(!site||item.site_id===site));}
function groupedServerUpdates(url){
 const groups=new Map(),assetId=url.searchParams.get('asset_id');
 const offset=Number(url.searchParams.get('offset')||0),limit=Number(url.searchParams.get('limit')||25);
 for(const f of scoped(rows.filter(row=>row.vendor==='microsoft'&&workRemaining(row)),url)){
  if(assetId&&f.asset_id!==assetId)continue;
  const site=sites.find(s=>s.id===f.site_id),workspace=workspaces.find(w=>w.id===f.tenant_id);
  const kb=f.evaluation_stale?null:f.fix_kb,build=f.evaluation_stale?null:f.fixed_build;
  const key=JSON.stringify([f.tenant_id,f.asset_id,kb,build]);
  if(!groups.has(key))groups.set(key,{asset_id:f.asset_id,workspace_id:f.tenant_id,workspace:workspace.name,
   hostname:f.hostname,site:site.name,site_code:site.site_code,product:productNames[f.product],edition:f.edition,
   track:f.platform,installed_build:f.version,kb,fixed_build:build,affected:0,needs_review:0,reassessment_pending:0,members:[]});
  const group=groups.get(key),status=stale(f)?'reassessment_pending':outcome(f).bucket==='Unresolved'?'affected':'needs_review';
  group[status]++;group.members.push({cve:f.vendor_advisory_id,status,reason:f.reason,workflow_state:f.workflow_state});
 }
 const items=[...groups.values()];
 if(assetId){
  const group=items.find(g=>(g.kb??'unverified')===url.searchParams.get('kb')&&
   (g.fixed_build??null)===url.searchParams.get('fixed_build'));
  if(!group)return {error:{code:'UPDATE_GROUP_NOT_FOUND'},status:404};
  return {items:group.members.slice(offset,offset+limit),total:group.members.length};
 }
 const query=(url.searchParams.get('search')??'').trim().toLowerCase();
 const found=items.filter(g=>['hostname','workspace','site','site_code','product','kb','fixed_build','installed_build']
  .some(field=>String(g[field]??'').toLowerCase().includes(query)));
 return {items:found.slice(offset,offset+limit).map(({members,...group})=>group),total:found.length};
}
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
 if(kind==='workflow'&&(!targets.every(({f})=>canSetWorkflow(f,body.state))||!body.reason?.trim()))return {error:{code:'DEMO_INVALID_STATUS'}};
 return {items:targets.map(({f})=>({asset_id:f.asset_id,...(kind==='assignment'?applyAssignment(f,body.assignee_id):applyWorkflow(f,{state:body.state,reason:body.reason,ticket_reference:body.ticket_reference}))}))};
}
function assignment(f){return {revision:f.assignment_revision,assignee:f.assignee,can_assign:true,viewer_id:people[0].id,eligible:people,history:f.assignment_history};}
const noticeRow=rows.find(f=>f.assignee?.is_me);
let demoNotices=[{id:'demo-notice-1',read:false,available:true,created_at:'2026-12-20T09:00:00Z',
 vendor:noticeRow.vendor,advisory:noticeRow.vendor_advisory_id,asset_id:noticeRow.asset_id,hostname:noticeRow.hostname,actor:'Robin Taylor'}];
let demoAssignmentPreference={available:true,enabled:false};
let demoSessionPolicy={idle_minutes:30,maximum_minutes:480,effective_idle_minutes:30,effective_maximum_minutes:480,deployment_maximum_minutes:null};
let demoSecurityPolicy={failed_attempts:5,initial_seconds:60,maximum_minutes:15};
const demoModules=['fortinet','cisco','microsoft','juniper','palo_alto','ubiquiti','mikrotik','hpe','netgate'].map(vendor=>{
 const catalog=archiveCatalogs.find(c=>c.vendor===vendor)?.payload;
 const direct=['hpe','netgate'].includes(vendor),native=['fortinet','cisco','microsoft'].includes(vendor);
 const products=[...new Set(advisories.filter(a=>a.vendor===vendor).map(a=>a.product))].map(id=>({
  id,name:productNames[id]??id,catalog:['fortios','fortimanager','asa','ios_xe'].includes(id)||Boolean(catalog?.releases.some(r=>r.product===productNames[id])),
  catalog_kind:vendor==='netgate'?'software':'firmware',
 }));
 return {vendor,source_kind:direct?'direct':native?'native':'cvelist',enabled:false,ready:false,
  deployment_available:false,retained:advisories.filter(a=>a.vendor===vendor).length,available:null,
  selected_products:null,excluded_products:[],products,product_generation:0,catalog_supported:Boolean(catalog),
  ...(catalog?{catalog_state:'paused',release_count:catalog.releases.length,model_count:catalog.models.length,
   compatibility_count:catalog.models.filter(m=>m.compatibility_known).length,lifecycle_count:0,unresolved_groups:0}:{}),
 };
});
const demoBuild=typeof __BEACON_DEMO_BUILD__==='undefined'
 ? {running_version:null,running_build_revision:null,interactive_demo:true}:__BEACON_DEMO_BUILD__;
let demoRelease={configured:true,can_configure:true,enabled:true,phase:'available',running_version:demoBuild.running_version,
 latest_version:'99.0.1',last_checked_at:null,available_notice:'99.0.1',installed_notice:null,release_kind:'patch',release_summary:[],interactive_demo:true};
let demoReleaseDismissed=false;
function mock(url,method,body){
 const path=url.pathname; const data=()=>{try{return JSON.parse(body||'{}')}catch{return {}}};
 // All administrative/external updates fail closed. Only the explicitly simulated
 // workflow and preferences below may mutate in-memory demo state.
 if(method!=='GET'&&!((method==='POST'&&['/auth/logout','/api/findings/assignment/batch','/api/findings/workflow/batch','/api/account/assignment-notifications/read','/api/release-notices/dismiss'].includes(path))||
  (method==='PUT'&&['/api/account/advisory-subscription','/api/settings/vulnerability-notifications','/api/account/assignment-notifications/preference','/api/settings/security','/api/settings/session-policy','/api/release-notices'].includes(path))||
  (/^\/api\/findings\/[^/]+\/[^/]+\/[^/]+\/(assignment|workflow)$/.test(path)&&
   (method==='PUT'&&path.endsWith('/assignment')||method==='POST'&&path.endsWith('/workflow')))))return {error:{code:'DEMO_ACTION_DISABLED'}};
 if(path==='/auth/session')return {authenticated:true,auth_mode:'demo',username:'demo-operator',account_label:'demo-operator',can_manage_accounts:true,can_manage_sso:true,can_manage_security:true,can_change_password:false,api_tokens_available:true};
 if(path==='/auth/logout'&&method==='POST'){location.hash='#/';location.reload();return 204;}
 if(path==='/api/report-mail/recipients')return {items:[],smtp_ready:false};
 if(path==='/api/about')return demoBuild;
 if(path==='/api/release-notices'){
  if(method==='PUT'){if(typeof data().enabled!=='boolean')return {error:{code:'DEMO_INVALID_SELECTION'}};demoRelease={...demoRelease,enabled:data().enabled,phase:data().enabled?'available':'disabled',available_notice:data().enabled&&!demoReleaseDismissed?'99.0.1':null};}
  return demoRelease;
 }
 if(path==='/api/release-notices/dismiss'&&method==='POST'){
  if(data().kind!=='available'||data().version!=='99.0.1')return {error:{code:'DEMO_INVALID_SELECTION'}};
  demoReleaseDismissed=true;demoRelease={...demoRelease,available_notice:null};return demoRelease;
 }
 if(path==='/api/context')return {tenant_id:workspaces[0].id,name:'Synthetic demo workspace',can_assign_team:false,vendor_modules:true,archive_modules:true,source_health_by_vendor:{},source_details_by_vendor:Object.fromEntries([...demoModules.map(row=>[row.vendor,{...row,module_enabled:false,history:{mode:row.source_kind==='direct'?'direct':row.source_kind==='cvelist'?'archive':'combined',years:3}}]),['cvelist',{shared_download:true,enabled_modules:0,download:{state:'disabled'}}]]),running_build_revision:demoBuild.running_build_revision};
 if(path==='/api/vendor-modules'&&method==='GET')return {items:demoModules,can_manage:false,archive_status:{state:'disabled'}};
 if(path==='/api/sources/sync-history'&&method==='GET')return {items:[],total:0};
 if(path==='/api/sources/history'&&method==='GET')return {years:3,cutoff_year:2024,can_manage:false};
 if(path==='/api/teams')return list(teams);
 if(path==='/api/msp/workspaces')return list(workspaces);
 if(path==='/api/settings/smtp'&&method==='GET')return {unavailable:true,can_manage:false,can_manage_alerts:true,worker_ready:false,source:'settings',enabled:false};
 if(path.startsWith('/api/account/assignment-notifications')){
  if(path.endsWith('/read')&&method==='POST')demoNotices=demoNotices.map(n=>({...n,read:n.read||data().id===null||data().id===n.id}));
  if(path.endsWith('/preference')&&method==='PUT')demoAssignmentPreference={available:true,enabled:!!data().enabled};
  const filtered=demoNotices.filter(n=>url.searchParams.get('unread_only')!=='true'||!n.read);
  const offset=Number(url.searchParams.get('offset')??0),limit=Number(url.searchParams.get('limit')??50);
  return {items:filtered.slice(offset,offset+limit),unread:demoNotices.filter(n=>!n.read).length,total:filtered.length,preference:demoAssignmentPreference};
 }
 if(path==='/api/account/advisory-subscription'){
  if(method==='GET')return subscription;
  if(method==='PUT'){const {enabled,vendors,scope,customer_ids}=data();if(typeof enabled!=='boolean'||!Array.isArray(vendors)||vendors.some(v=>!advisoryVendorIds.includes(v))||enabled&&!vendors.length)return {error:{code:'DEMO_INVALID_SELECTION'},status:422};if(scope!==undefined&&(!['all','customers'].includes(scope)||!Array.isArray(customer_ids)||scope==='all'&&customer_ids.length||scope==='customers'&&(!customer_ids.length||customer_ids.some(id=>!workspaces.some(row=>row.id===id)))))return {error:{code:'DEMO_INVALID_SELECTION'},status:422};subscription={...subscription,enabled,vendors,...(scope!==undefined?{scope,customer_ids}:{})};return subscription;}
 }
 if(path==='/api/settings/advisory-recipients'&&method==='GET')return {items:[{id:'demo-global-contact',kind:'external',email_masked:'s•••@example.invalid',scope:'customers',customer_ids:[workspaces[0].id,workspaces[2].id],vendors:['fortinet','cisco'],critical:true,high:true,kev:true,enabled:true,verification_status:'VERIFIED',last_result:null}],customers:workspaces.map(({id,name})=>({id,name}))};
 if(path==='/api/settings/vulnerability-notifications'&&method==='GET')return {subscription:priorities.get(url.searchParams.get('workspace_id'))??null,recipients:[{principal_id:demoId,name:'demo-operator'}],last_result:null};
 if(path==='/api/settings/vulnerability-notifications'&&method==='PUT'){const {enabled,critical,high=false,kev,recipient}=data();const sub={enabled,critical,high,kev,recipient_id:recipient,recipient_valid:recipient===demoId};if(enabled&&(!sub.recipient_valid||!critical&&!high&&!kev))return {error:{code:'DEMO_INVALID_SELECTION'},status:422};priorities.set(url.searchParams.get('workspace_id'),sub);return {subscription:sub,recipients:[{principal_id:demoId,name:'demo-operator'}],last_result:null};}
 if(path==='/api/settings/notification-contacts'&&method==='GET')return list(url.searchParams.get('workspace_id')===workspaces[0].id?contacts:[]);
 if(path==='/api/settings/session-policy'){
  if(method==='GET')return {...demoSessionPolicy};
  if(method==='PUT'){const {idle_minutes,maximum_minutes}=data();
   if(Object.keys(data()).length!==2||![idle_minutes,maximum_minutes].every(Number.isInteger)||idle_minutes<5||idle_minutes>60||maximum_minutes<15||maximum_minutes>1440||idle_minutes>maximum_minutes)return {error:{code:'DEMO_INVALID_SELECTION'},status:422};
   demoSessionPolicy={idle_minutes,maximum_minutes,effective_idle_minutes:idle_minutes,effective_maximum_minutes:maximum_minutes,deployment_maximum_minutes:null};return {...demoSessionPolicy};}
 }
 if(path==='/api/settings/security'){
  if(method==='GET')return {...demoSecurityPolicy};
  if(method==='PUT'){const {failed_attempts,initial_seconds,maximum_minutes}=data();
   if(![failed_attempts,initial_seconds,maximum_minutes].every(Number.isInteger)||failed_attempts<3||failed_attempts>10||initial_seconds<30||initial_seconds>300||maximum_minutes<1||maximum_minutes>60||initial_seconds>maximum_minutes*60)return {error:{code:'DEMO_INVALID_SELECTION'},status:422};
   demoSecurityPolicy={failed_attempts,initial_seconds,maximum_minutes};return {...demoSecurityPolicy};}
 }
 if(path==='/api/settings/tls'&&method==='GET')return {available:false};
 if(path==='/api/settings/netbox'&&method==='GET')return {available:false};
 if(path==='/api/settings/maintenance/online'&&method==='GET')return {status:'unavailable'};
 if(method==='GET'&&(path==='/api/account/api-tokens'||/^\/api\/system\/accounts\/[^/]+\/api-tokens$/.test(path))){
  const scopes=[{id:'devices_read',label:'Devices: Read'},{id:'advisories_read',label:'Advisories and findings: Read'}];
  return {demo:true,enabled:false,scopes,...(path.startsWith('/api/system/')?{account_name:'demo-technician'}:{}),items:[
   {id:'fictional-token-record-1',name:'Synthetic inventory example',scopes:['devices_read'],effective_scopes:[],
    created_at:'2026-12-19T10:00:00Z',expires_at:'2027-03-19T10:00:00Z',last_used_at:'2026-12-20T08:30:00Z',revoked_at:'2026-12-20T09:00:00Z'}
  ]};
 }
 if(path==='/api/system/accounts'&&method==='GET')return list(accounts);
 if(path==='/api/system/roles'&&method==='GET')return list([{id:'demo-reporter',name:'Synthetic reporting role',permissions:['advisories_read','reports_export']}]);
 if(path==='/api/system/team-memberships'&&method==='GET')return {items:memberships,teams};
 if(path==='/api/settings/teams'&&method==='GET')return {items:teams,counts:Object.fromEntries(teams.map(team=>[team,{customers:workspaces.filter(w=>w.responsible_team===team).length,devices:assets.filter(a=>a.responsible_team===team).length,retained_customers:0,retained_devices:0}]))};
 if(path==='/api/sources/msrc'&&method==='GET')return {available:false,automatic_enabled:false};
 if(path==='/api/fortinet-lifecycle'&&method==='GET')return {FortiOS:{'6.0':'2025-01-01'}};
 if(path==='/api/internal-advisory-report'&&method==='GET')return demoReport(url);
 if(path.startsWith('/api/customers/')&&path.endsWith('/advisory-response')&&method==='GET'){const customer=workspaces.find(w=>path===`/api/customers/${w.id}/advisory-response`);return customer?demoReport(url,customer):{error:{code:'DEMO_INVALID_SELECTION'}};}
 if(path==='/api/settings/entra'&&method==='GET')return {available:false,active:true,managed:false,can_manage:false};
 if(path==='/api/settings/entra/advisory-sync'&&method==='GET')return {available:false,enabled:false,worker_ready:false,matching:false,test:null,draft:null,candidates:[]};
 if(method==='GET'&&(path==='/api/kev/sync'||path==='/api/fortios-releases/sync'||path.endsWith('/sync')||path==='/api/cisco-checker'))return {phase:'unavailable',enabled:false,can_manage:false};
 if(path==='/api/assets/import/capabilities'||path==='/api/customers/capabilities')return {};
 if(path==='/api/sites')return list(scoped(sites,url));
 if(path==='/api/msp/overview')return list(sites.map(s=>({workspace_id:s.tenant_id,workspace:workspaces.find(w=>w.id===s.tenant_id).name,customer_code:workspaces.find(w=>w.id===s.tenant_id).customer_code,site_id:s.id,site:s.name,site_code:s.site_code,responsible_team:s.team,assets:areaItems(assets,url).filter(a=>a.site_id===s.id).length})));
 if(path==='/api/advisories')return list(areaItems(advisories,url));
 if(path==='/api/msp/advisory-status'){
  const identities=new Map(assets.filter(a=>a.model).map(a=>[a.id,[a.vendor,a.product,a.model]]));
  const selection=new Set(url.searchParams.getAll('assessed_models'));
  const scopedRows=scoped(areaItems(rows,url),url);
  const available=[...new Map(scopedRows.flatMap(f=>{const parts=identities.get(f.asset_id);return parts?[[JSON.stringify(parts),parts]]:[]})).values()];
  return list(areaItems(advisories,url).flatMap(a=>{
   const f=scopedRows.filter(x=>x.vendor===a.vendor&&x.vendor_advisory_id===a.advisory_id&&(!selection.size||selection.has(JSON.stringify(identities.get(x.asset_id)))));
   return f.length?[advisoryImpact(a,f)]:[];
  }),{assessed_models:selection.size?[]:available,assessed_models_truncated:false,kev_catalog_released_at:'2026-12-20T00:00:00Z'});
 }
 if(method==='POST'&&path==='/api/findings/assignment/batch')return batchChange(url,data(),'assignment');
 if(method==='POST'&&path==='/api/findings/workflow/batch')return batchChange(url,data(),'workflow');
 if(path==='/api/assets')return list(scoped(areaItems(assets,url),url));
 if(path==='/api/findings')return list(scoped(areaItems(rows,url),url).filter(f=>(!url.searchParams.get('vendor')||f.vendor===url.searchParams.get('vendor'))&&(!url.searchParams.get('advisory_id')||f.vendor_advisory_id===url.searchParams.get('advisory_id'))));
 if(path==='/api/server-updates')return groupedServerUpdates(url);
 if(path==='/api/my-work'){const items=areaItems(rows,url).filter(f=>f.assignee?.is_me&&workRemaining(f));return list(items,{needs_review:items.filter(f=>f.needs_review).length});}
 if(path==='/api/device-models'||path==='/api/model-catalogue')return list(models,{can_edit:false});
 const modelPath=/^\/api\/model-catalogue\/([^/]+)\/devices$/.exec(path);
 if(modelPath&&method==='GET'){const name=decodeURIComponent(modelPath[1]),model=models.find(m=>m.id===name);return model?list(networkAssets.filter(a=>a.model===name),{model}):{error:{code:'DEMO_INVALID_SELECTION'}};}
 if(path==='/api/vendor-catalogs')return list(archiveCatalogs);
 if(path==='/api/fortios-releases')return list(releases.filter(r=>r.product==='FortiOS'));
 if(path==='/api/product-releases')return list(releases.filter(r=>r.product!=='FortiOS'));
 if(path.startsWith('/api/advisories/')&&path.includes('/revisions/')){const a=advisories.find(a=>path.includes('/'+a.advisory_id+'/'));return a?{...a,advisory_facts:{impacts:[a.title.includes('remote code execution')?'Fictional example: an unauthenticated attacker could execute code in the demo scenario.':a.title.includes('authentication bypass')?'Fictional example: an authentication check could be bypassed.':a.title.includes('denial of service')?'Fictional example: the service could become unavailable.':'Fictional example: an authenticated user could gain additional privileges.']},source_format:a.source_format??(a.vendor==='fortinet'?'csaf':a.vendor==='microsoft'?'cvrf':a.vendor==='cisco'?'cisco':'cvelist'),entries:[],vendor_summary:a.vendor_summary,advisory_description:{text:a.vendor_summary}}:{};}
 const f=rows.find(f=>path.startsWith('/api/findings/'+findingKey(f)+'/')&&f.tenant_id===url.searchParams.get('workspace_id'));
 if(f&&path.endsWith('/assignment')){
  if(method==='GET')return assignment(f);
  if(method==='PUT'){const d=data();if(d.expected_revision!==f.assignment_revision||(d.expected_assignee_id??null)!==(f.assignee?.id??null))return {error:{code:'DEMO_SELECTION_CHANGED'},status:409};return applyAssignment(f,d.assignee_id);}
 }
 if(f&&path.endsWith('/workflow')){
  if(method==='GET')return list(f.history);
  if(method==='POST'){const d=data();if((d.expected_event_id??null)!==(f.history[0]?.id??null)||d.expected_revision_sha256!==f.latest_revision_sha256||d.expected_asset_fingerprint!==f.latest_asset_fingerprint)return {error:{code:'DEMO_SELECTION_CHANGED'},status:409};if(!canSetWorkflow(f,d.state)||!d.reason?.trim())return {error:{code:'DEMO_INVALID_STATUS'},status:422};return applyWorkflow(f,d);}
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
