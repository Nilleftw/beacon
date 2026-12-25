import assert from 'node:assert/strict';
import test from 'node:test';
import {fixAvailability} from './fix-availability.mjs';

const affected={match_state:'AFFECTED',evaluation_stale:false};
for(const [description,row,version,expected] of [
 ['source-backed fix',affected,'9.20.4.49','Compatible fix confirmed'],
 ['hardware EoS with a fix',{...affected,model_lifecycle:{state:'end_of_support'}},'9.20.4.49','Compatible fix confirmed'],
 ['hardware EoS alone',{...affected,model_lifecycle:{state:'end_of_support'}},null,'Fix not confirmed'],
 ['known incompatible fix',{...affected,lifecycle_action:'NO_COMPATIBLE_PATCH'},null,'No compatible fix listed'],
 ['no compatible fix listed and applicability unknown',{...affected,match_state:'UNKNOWN',lifecycle_action:'NO_COMPATIBLE_VENDOR_FIX_LISTED'},null,'No compatible fix listed'],
 ['pending reassessment',{...affected,workflow_state:'RECHECK_PENDING',lifecycle_action:'NO_COMPATIBLE_PATCH'},null,'Fix not confirmed'],
 ['stale fix',{...affected,evaluation_stale:true},'9.20.4.49','Fix not confirmed'],
 ['already fixed',{...affected,match_state:'NOT_AFFECTED',fixed_firmware_from:'9.20.4.49'},null,null],
 ['not affected',{...affected,match_state:'NOT_AFFECTED'},null,null],
 ['Windows role review with confirmed KB',{...affected,vendor:'microsoft',match_state:'UNKNOWN',fixed_build:'20348.200',fix_kb:'KB9999999'},null,'Compatible fix confirmed'],
 ['Windows role review without confirmed KB',{...affected,vendor:'microsoft',match_state:'UNKNOWN'},null,'Fix not confirmed'],
 ['Windows stale confirmed KB',{...affected,vendor:'microsoft',evaluation_stale:true,fixed_build:'20348.200',fix_kb:'KB9999999'},null,'Fix not confirmed'],
 ['unknown firmware',{...affected,match_state:'UNKNOWN'},null,'Fix not confirmed'],
]){
 test(description,()=>assert.equal(fixAvailability(row,version),expected));
}
