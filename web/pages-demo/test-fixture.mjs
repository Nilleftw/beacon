import assert from 'node:assert/strict';
import {test} from 'node:test';
import {installDemoApi} from './mock-api.mjs';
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
 assert.deepEqual(model('C9200-24P').lifecycle,{state:'unverified'});
 assert.equal(model('Synthetic firewall (retired model)').lifecycle.state,'end_of_support');
 assert.match(model('Synthetic firewall (retired model)').lifecycle.support_source,/^https:\/\/example\.invalid\//);
});


test('expanded archive fixture has coherent synthetic inventory, catalog, ratings and assessment counts',async()=>{
 const network=(await get('/api/assets')).items,servers=(await get('/api/assets?area=servers')).items;
 const vendors=['juniper','palo_alto','ubiquiti'];
 assert.equal(network.length,25);assert.equal(servers.length,6);
 assert.deepEqual(new Set(network.map(a=>a.vendor)),new Set(['fortinet','cisco',...vendors]));
 assert.equal(network.filter(a=>vendors.includes(a.vendor)).length,12);
 const advisories=(await get('/api/advisories')).items;
 assert.equal(advisories.length,11);assert.equal((await get('/api/advisories?area=servers')).items.length,3);
 const expanded=advisories.filter(a=>vendors.includes(a.vendor));assert.equal(expanded.length,5);
 const catalogs=(await get('/api/vendor-catalogs')).items;assert.equal(catalogs.length,3);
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
 assert.equal(impact.reduce((sum,row)=>sum+row.verified_fixed_assets,0),5);
 const models=(await get('/api/model-catalogue')).items.filter(m=>vendors.includes(m.vendor));
 assert.equal(models.length,7);assert.equal(models.reduce((sum,m)=>sum+m.devices,0),12);
 assert.ok(models.every(m=>m.lifecycle.state==='unverified'));
});
