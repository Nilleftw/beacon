import assert from 'node:assert/strict';
import {test} from 'node:test';
import {firstFixed} from './cisco-vendor-guidance.mjs';

const advisory = {vendorKey:'cisco',key:'synthetic-advisory',revision:'synthetic-revision'};
const evidence = {advisory:advisory.key,revision:advisory.revision,product:'asa',installed:'9.16.4.57',
 model:'synthetic-model',recorded_platform:'synthetic-platform',source:'checker',version:'9.16.4.103',
 platform:'Cisco Synthetic Platform'};
const finding = {vendor:'cisco',vendor_advisory_id:advisory.key,latest_revision_sha256:advisory.revision,
 product:evidence.product,version:evidence.installed,model:evidence.model,platform:evidence.recorded_platform,
 match_state:'AFFECTED',evaluation_stale:false,cisco_first_fixed:evidence};

test('displays the exact confirmed first fixed value and source from the API',()=>{
 assert.deepEqual(firstFixed(advisory,finding),
  {version:'9.16.4.103',source:'Cisco Software Checker (Synthetic Platform)'});
});
test('does not present a recommendation when the finding or evidence no longer matches',()=>{
 for(const patch of [{evaluation_stale:true},{workflow_state:'RECHECK_PENDING'},
   {version:'9.16.4.60'},{platform:'other'},{model:'other'},{latest_revision_sha256:'other'},
   {cisco_first_fixed:{...evidence,source:'unverified'}},{cisco_first_fixed:null}]){
  assert.deepEqual(firstFixed(advisory,{...finding,...patch}),{reason:'Fix version not confirmed'});
 }
 assert.equal(firstFixed(advisory,{...finding,match_state:'NOT_AFFECTED'}),null);
 assert.equal(firstFixed(advisory,{...finding,product:'iosxe'}),null);
});

test('ISE accepts exact CSAF patch evidence only',()=>{
 const ise={...evidence,product:'ise',installed:'3.3 P2',version:'3.3 P3',platform:'Cisco ISE',
  model:null,recorded_platform:null,source:'csaf'};
 const row={...finding,product:'ise',version:ise.installed,model:null,platform:null,cisco_first_fixed:ise};
 assert.deepEqual(firstFixed(advisory,row),{version:'3.3 P3',source:'Cisco CSAF (ISE)'});
 for(const change of [{version:'3.3'},{evaluation_stale:true},{cisco_first_fixed:{...ise,source:'checker'}}])
  assert.equal(firstFixed(advisory,{...row,...change}).version,undefined);
});
