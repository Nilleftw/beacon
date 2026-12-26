import assert from 'node:assert/strict';
import {test} from 'node:test';
import {installDemoApi} from './mock-api.mjs';
import {firstFixed} from '../first-fixed.mjs';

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
