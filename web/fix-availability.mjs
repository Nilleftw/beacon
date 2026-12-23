export const fixAvailabilityKey='fixAvailability';
const labels={
 available:'Compatible fix confirmed',
 blocked:'No compatible fix listed',
 unknown:'Fix not confirmed',
};
export const fixAvailabilityOptions=Object.values(labels);

export function fixAvailability(finding,confirmedVersion){
 // An unaffected or already fixed device needs no candidate firmware fix.
 const stale=finding.evaluation_stale||finding.workflow_state==='RECHECK_PENDING';
 if(stale)return labels.unknown;
 if(finding.match_state==='NOT_AFFECTED')return null;
 if(['NO_COMPATIBLE_PATCH','NO_COMPATIBLE_VENDOR_FIX_LISTED'].includes(finding.lifecycle_action)){
  return labels.blocked;
 }
 return finding.match_state==='AFFECTED'&&finding.evaluation_stale===false&&confirmedVersion
  ? labels.available : labels.unknown;
}
