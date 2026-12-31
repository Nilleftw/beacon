import assert from 'node:assert/strict';
import {test} from 'node:test';
import {firstFixed} from './first-fixed.mjs';
import {fixAvailability} from './fix-availability.mjs';

const advisory={vendorKey:'fortinet',key:'FG-IR-test',revision:'a'.repeat(64)};
const affected={vendor:'fortinet',vendor_advisory_id:advisory.key,latest_revision_sha256:advisory.revision,
 evaluation_stale:false,workflow_state:'NEW',match_state:'AFFECTED',product:'fortios',version:'v7.4.11.M-build2878',model:'FG-60F'};
const evidence={version:'7.4.13',source:'csaf',revision:advisory.revision,advisory:advisory.key,
 product:affected.product,model:affected.model,installed:affected.version,recorded_platform:null,edition:null};
const finding={...affected,fortinet_first_fixed:evidence};

test('a vendor-confirmed target is separate from the installed fixed-floor proof',()=>{
 assert.deepEqual(firstFixed(advisory,finding),{version:'7.4.13',source:'Fortinet CSAF'});
 assert.equal(fixAvailability(finding,firstFixed(advisory,finding).version),'Compatible fix confirmed');
 for(const vendor of ['fortinet','cisco']){
  const fixed={...affected,vendor,match_state:'NOT_AFFECTED',version:'7.4.13',fixed_firmware_from:'7.4.13'};
  assert.deepEqual(firstFixed({...advisory,vendorKey:vendor},fixed),{version:'7.4.13'});
  assert.equal(firstFixed({...advisory,vendorKey:vendor},{...fixed,fixed_firmware_from:undefined}),null);
  assert.equal(fixAvailability(fixed,'7.4.13'),null);
 }
});

test('rejects stale inputs, unrelated revisions and unverified or incompatible recommendations',()=>{
 for(const patch of [
  {evaluation_stale:true},{evaluation_stale:undefined},{workflow_state:'RECHECK_PENDING'},
  {match_state:'UNKNOWN'},{vendor_advisory_id:'other'},{latest_revision_sha256:'other'},
  {version:'7.4.12'},{platform:'other'},{edition:'other'},{product:'fortimanager'},{model:'other'},
  {fortinet_first_fixed:null},{fortinet_first_fixed:{...evidence,source:'unverified'}},
  {lifecycle_action:'NO_COMPATIBLE_PATCH'},{lifecycle_action:'NO_COMPATIBLE_VENDOR_FIX_LISTED'},
 ])assert.equal(firstFixed(advisory,{...finding,...patch})?.version,undefined);
 assert.equal(firstFixed(advisory,{...finding,match_state:'NOT_AFFECTED',fixed_firmware_from:'7.4.13',evaluation_stale:true})?.version,undefined);
 assert.equal(firstFixed({...advisory,revision:'b'.repeat(64)},finding)?.version,undefined);
});

test('direct fix requires exact source, revision and complete inventory evidence',()=>{
 const advisory={vendorKey:'hpe',key:'synthetic',revision:'a'.repeat(64)};
 const binding={version:'10.13.2000',source:'HPE CSAF',advisory:advisory.key,revision:advisory.revision,
  product:'aos-cx',installed:'10.13.1000',model:'synthetic',platform:null,edition:null};
 const f={vendor:'hpe',source_format:'HPE_CSAF',vendor_advisory_id:advisory.key,latest_revision_sha256:advisory.revision,
  product:binding.product,version:binding.installed,model:binding.model,match_state:'AFFECTED',evaluation_stale:false,
  direct_first_fixed:binding};
 assert.deepEqual(firstFixed(advisory,f),{version:binding.version,source:'HPE CSAF (model compatibility not verified)'});
 for(const change of [{source_format:'cvelist'},{evaluation_stale:true},{model:'other'},{version:'other'},{match_state:'UNKNOWN'}]){
  assert.equal(firstFixed(advisory,{...f,...change})?.version,undefined);
 }
});
