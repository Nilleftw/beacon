import {test} from 'node:test';
import assert from 'node:assert/strict';
import {findingExplanation} from './finding-explanation.mjs';

const webMode={match_state:'AFFECTED',exposure_state:'UNKNOWN',verification_action:'CHECK_SSL_VPN_WEB_MODE',
 matched_firmware_scopes:['7.6.0–7.6.7']};
test('reviewed configuration checks show the matched scope but not inferred exposure',()=>{
 const text=Object.fromEntries(findingExplanation(webMode,'7.6.7'));
 assert.equal(text['Vendor’s affected versions'],'7.6.0–7.6.7');
 assert.match(text['Firmware assessment'],/Actual exposure has not been determined/);
 assert.match(text['What to check'],/Agentless VPN/);
 const recorded={...webMode,version:'v7.6.7M-build3704'};
 assert.match(Object.fromEntries(findingExplanation(recorded,'7.6.7 · build 3704'))['What to check'],/Agentless VPN/);
 assert.match(Object.fromEntries(findingExplanation(webMode,'7.4.12'))['What to check'],/^Check whether SSL-VPN Web Mode/);
 for(const [action,pattern] of [['CHECK_SSL_VPN_HISTORY',/ever enabled/],['CHECK_IKE_OVER_TLS',/IKE over TLS/]]){
  assert.match(Object.fromEntries(findingExplanation({...webMode,verification_action:action},'7.6.7'))['What to check'],pattern);
 }
 assert(!Object.fromEntries(findingExplanation({...webMode,workflow_state:'NOT_APPLICABLE'},'7.6.7'))['What to check']);
});
test('fixed firmware, explicit exclusions, and uncertain assessments use distinct explanations',()=>{
 assert.equal(Object.fromEntries(findingExplanation({match_state:'NOT_AFFECTED',fixed_firmware_from:'7.6.2'}))['Fixed firmware'],'7.6.2 or later in the same branch');
 assert.equal(Object.fromEntries(findingExplanation({match_state:'NOT_AFFECTED',matched_firmware_scopes:['7.6.8']}))['Vendor’s unaffected versions'],'7.6.8');
 assert.match(Object.fromEntries(findingExplanation({match_state:'UNKNOWN'}))['What to check'],/Record the running version/);
 assert.match(Object.fromEntries(findingExplanation({match_state:'UNKNOWN',version:'7.6.7',reason:'unresolved advisory notes or status'}))['What to check'],/vendor’s additional conditions/);
 assert.deepEqual(findingExplanation({match_state:'UNKNOWN',version:'7.6.7',reason:'unrecognized'}),[]);
 assert.deepEqual(findingExplanation({match_state:'NOT_AFFECTED'}),[]);
});
test('a stale result cannot display an outdated matched range or fix as current',()=>{
 const text=Object.fromEntries(findingExplanation({...webMode,evaluation_stale:true,recheck_reason:'ADVISORY'},'7.6.7'));
 assert.match(text['Why it is pending'],/newer advisory revision/);
 assert(!text['Vendor’s affected versions']);
 assert(!text['What to check']);
});
