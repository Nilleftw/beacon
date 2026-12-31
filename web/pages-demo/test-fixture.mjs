import assert from 'node:assert/strict';
import {test} from 'node:test';
import {installDemoApi,outcome} from './mock-api.mjs';
import {firstFixed} from '../first-fixed.mjs';
import {loadVendorCatalogs,catalogRelease} from '../firmware-releases.mjs';

globalThis.window={};
globalThis.location={origin:'http://demo.invalid'};
globalThis.document={documentElement:{},addEventListener(){}};
globalThis.MutationObserver=class{observe(){}};
installDemoApi();
async function get(path){
 const response=await window.fetch(path);
 assert.equal(response.status,200);
 return response.json();
}
test('demo confirmed firmware and affected firmware share the revision-bound fix floor',async()=>{
 for(const [vendor,key,fix] of [
  ['fortinet','FG-IR-99-001','7.4.13'],
  ['fortinet','FG-IR-99-002','7.6.8'],
  ['fortinet','FG-IR-99-003','7.4.8'],
  ['cisco','cisco-sa-demo-asa-01','9.16(4)103'],
 ]){
  const {items}=await get('/api/findings?vendor='+vendor+'&advisory_id='+key);
  assert.equal(items.length,3);
  assert.equal(items.filter(f=>f.match_state==='AFFECTED').length,key==='FG-IR-99-003'?0:2);
  for(const f of items){
   const a={vendorKey:vendor,key,revision:f.latest_revision_sha256};
   assert.equal(firstFixed(a,f)?.version,fix);
   if(f.match_state==='AFFECTED')assert.equal(firstFixed(a,{...f,version:f.version+'-changed'})?.version,undefined);
  }
 }
 const {items:unknown}=await get('/api/findings?area=servers&advisory_id=CVE-2099-91009');
 assert.equal(unknown.filter(f=>f.match_state==='UNKNOWN'&&f.needs_review).length,2);
});
test('real model evidence, absent verification, and fictional retirement stay distinct',async()=>{
 const {items}=await get('/api/model-catalogue');
 const model=name=>items.find(m=>m.name===name);
 assert.equal(model('FortiGate 60F').lifecycle.end_of_support,'2032-01-13');
 assert.equal(model('FortiGate 60F').lifecycle.verified_release,'8.0.1');
 assert.match(model('FortiGate 60F').lifecycle.support_source,/^https:\/\/support\.fortinet\.com\//);
 assert.equal(model('FPR1010').lifecycle.verified_release,'9.24(10)');
 assert.equal(model('FPR4110').lifecycle.last_train,'9.18');
 assert.equal(model('FPR4110').devices,0);
 assert.equal(model('FPR4110').active_devices,0);
 assert.ok(model('FortiGate 60F').active_devices>0);
 assert.deepEqual(model('C9200-24P').lifecycle,{state:'unverified'});
 assert.equal(model('Synthetic firewall (retired model)').lifecycle.state,'end_of_support');
 assert.match(model('Synthetic firewall (retired model)').lifecycle.support_source,/^https:\/\/example\.invalid\//);
});


test('expanded archive fixture has coherent synthetic inventory, catalog, ratings and assessment counts',async()=>{
 const network=(await get('/api/assets')).items,servers=(await get('/api/assets?area=servers')).items;
 const vendors=['juniper','palo_alto','ubiquiti'];
 assert.equal(network.length,29);assert.equal(servers.length,6);
 assert.deepEqual(new Set(network.map(a=>a.vendor)),new Set(['fortinet','cisco','mikrotik','hpe','netgate',...vendors]));
 assert.equal(network.filter(a=>vendors.includes(a.vendor)).length,12);
 const advisories=(await get('/api/advisories')).items;
 assert.equal(advisories.length,15);assert.equal((await get('/api/advisories?area=servers')).items.length,3);
 const expanded=advisories.filter(a=>vendors.includes(a.vendor));assert.equal(expanded.length,5);
 const catalogs=(await get('/api/vendor-catalogs')).items;assert.equal(catalogs.length,5);
 assert.ok(catalogs.every(c=>c.state==='paused'&&c.success_at===null));
 loadVendorCatalogs(catalogs);
 const findings=(await get('/api/findings')).items.filter(f=>vendors.includes(f.vendor));
 assert.equal(findings.length,12);assert.equal(findings.filter(f=>f.match_state==='AFFECTED').length,6);
 assert.equal(findings.filter(f=>f.match_state==='NOT_AFFECTED').length,5);
 assert.equal(findings.filter(f=>f.match_state==='UNKNOWN').length,1);
 for(const a of expanded){
  assert.match(a.advisory_id,/^CVE-2099-/);assert.match(a.title,/^Synthetic /);
  assert.equal(a.advisory_cvss_rating.score,a.advisory_cvss_base_score);
  const evidence=await get(`/api/advisories/${a.vendor}/${a.advisory_id}/revisions/${a.content_sha256}`);
  assert.equal(evidence.source_format,'cvelist');assert.equal(evidence.affected_version_groups.length,1);
  assert.match(evidence.cvelist_solutions[0],/Fictional example/);
  for(const finding of findings.filter(f=>f.vendor_advisory_id===a.advisory_id)){
   const asset=network.find(x=>x.id===finding.asset_id);assert.ok(asset);
   assert.equal(asset.version,finding.version);assert.equal(asset.model,finding.model);
   const caseInfo={vendorKey:a.vendor,key:a.advisory_id,revision:a.content_sha256};
   if(finding.match_state==='AFFECTED'){
    assert.equal(firstFixed(caseInfo,finding)?.version,a.fixed);
    assert.equal(firstFixed(caseInfo,{...finding,version:finding.version+'-changed'})?.version,undefined);
   }else{
    assert.equal(firstFixed(caseInfo,finding)?.version,undefined);
    assert.equal(finding.cvelist_first_fixed,undefined);
   }
   if(finding.match_state==='UNKNOWN')assert.equal(finding.needs_review,true);
   else assert.ok(catalogRelease(asset.vendor,asset.product,asset.version,asset.model));
  }
 }
 const impact=(await get('/api/msp/advisory-status')).items.filter(row=>vendors.includes(row.vendor));
 assert.equal(impact.reduce((sum,row)=>sum+row.open_decisions,0),6);
 assert.equal(impact.reduce((sum,row)=>sum+row.unresolved_assets,0),1);
 assert.equal(impact.reduce((sum,row)=>sum+row.verified_fixed_assets,0),0);
 assert.equal(impact.reduce((sum,row)=>sum+row.not_affected_assets,0),5);
 const models=(await get('/api/model-catalogue')).items.filter(m=>vendors.includes(m.vendor));
 assert.equal(models.length,7);assert.equal(models.reduce((sum,m)=>sum+m.devices,0),12);
 assert.ok(models.every(m=>m.lifecycle.state==='unverified'));
});


// Exact seeded expectations are independent of mock implementation. Covers every
// published demo advisory, both work areas, all vendor/product families, all
// workflow-visible buckets, and separate verified-fix and unaffected evidence.
const cases=[
 ['fortinet','FG-IR-99-001',2,1,0,0],['fortinet','FG-IR-99-002',2,1,0,0],
 ['fortinet','FG-IR-99-003',0,3,0,0],['fortinet','FG-IR-99-004',0,0,0,0],
 ['cisco','cisco-sa-demo-asa-01',2,1,0,0],['cisco','cisco-sa-demo-iosxe-02',2,1,0,0],
 ['juniper','CVE-2099-91010',2,0,0,1],['palo_alto','CVE-2099-91011',1,0,1,1],
 ['ubiquiti','CVE-2099-91012',1,0,0,1],['ubiquiti','CVE-2099-91013',1,0,0,1],['ubiquiti','CVE-2099-91014',1,0,0,1],
 ['mikrotik','CVE-2099-91015',1,0,0,0],['hpe','SYN-HPE-2099-001',1,0,0,0],
 ['netgate','SYN-NETGATE-2099-001',0,0,1,0],['netgate','SYN-NETGATE-2099-002',0,0,1,0],
 ['microsoft','CVE-2099-91007',2,1,0,0],['microsoft','CVE-2099-91008',2,1,0,0],
 ['microsoft','CVE-2099-91009',0,1,2,0],
];
const area=v=>v==='microsoft'?'area=servers&':'';
async function checkOutcome(vendor,key,unresolved,fixed,review,unaffected,decisions=0){
 const q=area(vendor)+'vendor='+vendor+'&advisory_id='+key;
 const findings=(await get('/api/findings?'+q)).items;
 const impact=(await get('/api/msp/advisory-status?'+area(vendor))).items.find(x=>x.vendor===vendor&&x.advisory_id===key);
 const report=await get('/api/internal-advisory-report?'+q);
 assert.equal(findings.length,unresolved+fixed+review+unaffected+decisions,key);
 if(!findings.length)assert.equal(impact,undefined,key);
 else{
  assert.equal(impact.open_decisions-impact.workflow_review_assets,unresolved,key);
  assert.equal(impact.unresolved_assets+impact.workflow_review_assets+impact.pending_recheck,review,key);
  assert.equal(impact.verified_fixed_assets,fixed,key);
  assert.equal(impact.completed_decisions,decisions,key);
  assert.equal(impact.not_affected_assets,fixed+unaffected,key);
  assert.equal(impact.affected_assets,findings.filter(f=>f.match_state==='AFFECTED').length,key);
 }
 assert.deepEqual(report.counts,{affected_firmware:findings.filter(f=>f.match_state==='AFFECTED').length,
  unresolved,needs_review:review,completed:fixed+decisions,fixed,risk_accepted:0,unassessed:0,not_affected:unaffected},key);
 assert.equal(report.rows.filter(r=>r.status==='Fixed').length,fixed,key);
 for(const [label,count] of [['Work remaining',unresolved],['Needs review',review],['Completed',fixed+decisions],['Verified fixes',fixed],['Not affected',unaffected]])assert.ok(report.summary.split('\n').includes(label+': '+count),key+label);
 for(const [bucket,count] of [['Unresolved',unresolved],['Needs review',review],['Completed',fixed+decisions],['Not affected',unaffected]])
  assert.equal(report.rows.filter(r=>r.bucket===bucket).length,count,key+bucket);
 for(const f of findings.filter(f=>f.match_state==='NOT_AFFECTED')){
  const row=report.rows.find(r=>r.device===f.hostname);
  assert.equal(row.bucket,f.vendor==='microsoft'||f.fixed_firmware_from?'Completed':'Not affected');
 }
}
test('all demo advisory-status and report buckets agree with independent assessment and workflow expectations',async()=>{
 for(const item of cases)await checkOutcome(...item);
 for(const vendor of ['juniper','palo_alto','ubiquiti']){
  const items=(await get('/api/findings?vendor='+vendor)).items;
  for(const f of items.filter(x=>x.match_state==='NOT_AFFECTED')){
   assert.equal(f.fixed_firmware_from,null);assert.equal(f.workflow_state,'NEW');
  }
 }
});
async function setWorkflow(f,state){
 const path='/api/findings/'+f.asset_id+'/'+f.vendor+'/'+f.vendor_advisory_id+'/workflow?workspace_id='+f.tenant_id;
 const response=await window.fetch(path,{method:'POST',body:JSON.stringify({state,reason:'Synthetic QA transition',expected_event_id:f.history[0]?.id??null,
  expected_revision_sha256:f.latest_revision_sha256,expected_asset_fingerprint:f.latest_asset_fingerprint})});
 return response;
}
test('new vendor fixture has revision-bound evidence and no model compatibility inference',async()=>{
 const {items}=await get('/api/vendor-modules');
 assert.equal(items.length,9);assert.ok(items.every(r=>!r.enabled&&!r.deployment_available));
 for(const [vendor,key,fix,format] of [
  ['mikrotik','CVE-2099-91015','7.24.2','cvelist'],
  ['hpe','SYN-HPE-2099-001','10.13.2000','HPE_CSAF'],
  ['netgate','SYN-NETGATE-2099-001',undefined,'NETGATE_ASC'],
  ['netgate','SYN-NETGATE-2099-002',undefined,'NETGATE_ASC'],
 ]){
  const [f]=(await get('/api/findings?vendor='+vendor+'&advisory_id='+key)).items;
  assert.equal(f.source_format,format);
  const a={vendorKey:vendor,key,revision:f.latest_revision_sha256};
  assert.equal(firstFixed(a,f)?.version,fix);
  assert.equal(firstFixed(a,{...f,version:f.version+'-changed'})?.version,undefined);
  assert.equal(catalogRelease(vendor,f.product,f.version,f.model),null);
  const revision=await get('/api/advisories/'+vendor+'/'+key+'/revisions/'+f.latest_revision_sha256);
  assert.equal(revision.source_format,format);
  if(vendor==='hpe')assert.equal(revision.direct_vendor_solutions[0].versions[0],fix);
 }
});

test('workflow changes update completion without changing match evidence across supported vendor workflow fixtures; unaffected and unknown cannot become completed',async()=>{
 for(const [vendor,key,unresolved,fixed,review,unaffected] of cases.filter(([v,k])=>['FG-IR-99-001','cisco-sa-demo-asa-01','CVE-2099-91010','CVE-2099-91011','CVE-2099-91012','CVE-2099-91007'].includes(k))){
  const path='/api/findings?'+area(vendor)+'vendor='+vendor+'&advisory_id='+key;
  const items=(await get(path)).items;
  const f=items.find(f=>f.match_state==='AFFECTED');
  for(const state of ['RESOLVED','PLANNED','NOT_APPLICABLE','INVESTIGATING']){
   const current=(await get(path)).items.find(x=>x.asset_id===f.asset_id);
   const response=await setWorkflow(current,state);assert.equal(response.status,200);
   const closed=['RESOLVED','NOT_APPLICABLE'].includes(state);
   await checkOutcome(vendor,key,unresolved-Number(closed),fixed,review,unaffected,Number(closed));
   const updated=(await get(path)).items.find(x=>x.asset_id===f.asset_id);
   assert.equal(updated.match_state,'AFFECTED');
   assert.equal(updated.latest_revision_sha256,f.latest_revision_sha256);
   assert.equal(updated.latest_asset_fingerprint,f.latest_asset_fingerprint);
  }
  for(const other of items.filter(f=>f.match_state!=='AFFECTED'))assert.equal((await setWorkflow(other,'RESOLVED')).status,422);
 }
});

test('historical closure, stale evidence and risk acceptance remain distinct from verified repair',()=>{
 const base={vendor:'fortinet',match_state:'AFFECTED',workflow_state:'NEW',evaluation_stale:false};
 assert.deepEqual(outcome({...base,workflow_state:'ACCEPTED_RISK'}),{bucket:'Completed',status:'Risk accepted',assessment:'Affected firmware; exposure unverified'});
 assert.equal(outcome({...base,workflow_state:'NEEDS_REVIEW'}).bucket,'Needs review');
 assert.equal(outcome({...base,workflow_state:'AWAITING_VERIFICATION'}).bucket,'Needs review');
 assert.equal(outcome({...base,match_state:'UNKNOWN',workflow_state:'RESOLVED'}).bucket,'Needs review');
 assert.equal(outcome({...base,match_state:'NOT_AFFECTED',workflow_state:'RESOLVED'}).bucket,'Not affected');
 assert.equal(outcome({...base,match_state:'NOT_AFFECTED',fixed_firmware_from:'7.4.13',evaluation_stale:true}).bucket,'Needs review');
 assert.equal(outcome({...base,vendor:'microsoft',match_state:'NOT_AFFECTED',fixed_build:'20348.8200',fix_kb:'KB9999001'}).bucket,'Not affected');
});

test('demo session duration is synthetic, validated and independent of local sign-in protection',async()=>{
 const path='/api/settings/session-policy',local=await get('/api/settings/security');
 const defaults={idle_minutes:30,maximum_minutes:480,effective_idle_minutes:30,effective_maximum_minutes:480,deployment_maximum_minutes:null};
 assert.deepEqual(await get(path),defaults);
 const put=values=>window.fetch(path,{method:'PUT',body:JSON.stringify(values)});
 for(const body of [{idle_minutes:4,maximum_minutes:480},{idle_minutes:60,maximum_minutes:15},{idle_minutes:'30',maximum_minutes:480},{idle_minutes:30,maximum_minutes:480,unexpected:true}]){
  assert.equal((await put(body)).status,422);assert.deepEqual(await get(path),defaults);
 }
 assert.equal((await put({idle_minutes:20,maximum_minutes:120})).status,200);
 assert.deepEqual(await get(path),{idle_minutes:20,maximum_minutes:120,effective_idle_minutes:20,effective_maximum_minutes:120,deployment_maximum_minutes:null});
 assert.deepEqual(await get('/api/settings/security'),local);
 assert.equal((await put({idle_minutes:30,maximum_minutes:480})).status,200);
});

test('NetBox is unavailable in the interactive demo and all operations are disabled',async()=>{
 assert.deepEqual(await get('/api/settings/netbox'),{available:false});
 for(const path of ['/api/settings/netbox','/api/settings/netbox/test','/api/settings/netbox/devices','/api/settings/netbox/import/preview','/api/settings/netbox/import/commit','/api/settings/netbox/writeback/preview','/api/settings/netbox/writeback/commit']){
  const response=await window.fetch(path,{method:path==='/api/settings/netbox'?'PUT':'POST',body:'{}'});
  assert.equal(response.status,403);
  assert.equal((await response.json()).error.code,'DEMO_ACTION_DISABLED');
 }
 assert.deepEqual(await get('/api/settings/netbox'),{available:false});
});

test('demo sync history reports no actual provider runs',async()=>{
 assert.deepEqual(await get('/api/sources/sync-history?limit=25&offset=0'),{items:[],total:0});
 assert.deepEqual(await get('/api/sources/sync-history?limit=25&offset=0&vendor=cisco'),{items:[],total:0});
});
