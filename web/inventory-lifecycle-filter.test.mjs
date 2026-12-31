import test from 'node:test';
import assert from 'node:assert/strict';
import {modelEndOfSupport,releaseEndOfSupport} from './inventory-lifecycle-filter.mjs';
const date='2026-12-30',source='https://example.test/vendor';
test('Model filter only treats explicit end-of-support, hardware EOL and legacy as ended',()=>{
 const old={state:'end_of_support',end_of_support:'2025-01-01',support_source:source};
 for(const value of [old,{...old,extended_support:'2028-01-01',extended_support_source:source},{state:'vendor_eol',support_source:source},{vendor_lifecycle:'legacy',support_source:source},{hardware_eol:'2025-01-01',hardware_eol_source:source}])
  assert.equal(modelEndOfSupport(value,date),true);
 for(const value of [null,{}, {state:'pending'}, {state:'unverified'}, {state:'vendor_eol'}, {state:'vendor_vintage',vendor_lifecycle:'vintage',support_source:source},
  {...old,support_source:null},
  {state:'announced',end_of_support:'2027-01-01',support_source:source},{hardware_eos:'2024-01-01',hardware_eol_source:source},
  {security_support_ended:true,security_support:'2025-01-01',support_source:source},{firmware_end_of_support:'2020-01-01',firmware_support_source:source}])
  assert.equal(modelEndOfSupport(value,date),false);
});
test('Firmware filtering respects source scope, published support dates and explicit release flags',()=>{
 const before={standard_support_end:'2024-01-01',source},juniper={vendor:'Juniper',product:'Junos OS',branch:'22.1'};
 assert.equal(releaseEndOfSupport(juniper,{general_end_of_support:'2025-01-01',source},{},date),true);
 assert.equal(releaseEndOfSupport(juniper,{general_end_of_engineering:'2020-01-01',source},{},date),false);
 assert.equal(releaseEndOfSupport(juniper,null,{},date),false);
 assert.equal(releaseEndOfSupport(juniper,{...before,extended_support_end:'2027-01-01'},{},date),true);
 assert.equal(releaseEndOfSupport(juniper,{...before,extended_support_end:'2025-01-01'},{},date),true);
 assert.equal(releaseEndOfSupport(juniper,{...before,source:null},{},date),false);
 assert.equal(releaseEndOfSupport({vendor:'Fortinet',product:'FortiOS',branch:'7.2'},null,{FortiOS:{'7.2':'2026-09-30'}},date),true);
 assert.equal(releaseEndOfSupport({vendor:'Cisco',product:'Cisco IOS XE',branch:'17.3'},null,{},date),false);
 assert.equal(releaseEndOfSupport({vendor:'Cisco',product:'Cisco ASA',branch:'9.12'},null,{},date),true);
 assert.equal(releaseEndOfSupport({vendor:'Netgate',vendor_eol:true,support_source:source},null,{},date),true);
 assert.equal(releaseEndOfSupport({vendor:'Netgate',vendor_eol:false,support_source:source},null,{},date),false);
});
