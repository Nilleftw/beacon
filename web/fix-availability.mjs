export const fixAvailabilityKey='fixAvailability';
const labels={
 available:'Compatible fix confirmed',
 blocked:'No compatible fix listed',
 unknown:'Fix not confirmed',
 separate:'Separate update listed',
};
export const fixAvailabilityOptions=Object.values(labels);

export function fixAvailability(finding,confirmedVersion){
 // An unaffected or already fixed device needs no candidate firmware fix.
 const stale=finding.evaluation_stale||finding.workflow_state==='RECHECK_PENDING';
 if(stale)return labels.unknown;
 if(finding.match_state==='NOT_AFFECTED')return null;
 if(['hpe','netgate'].includes(finding.vendor))return labels.unknown;
 if(typeof finding.source_url==='string'&&finding.source_url.startsWith('https://www.cve.org/CVERecord?id='))return labels.unknown;
 // A corroborated Windows KB confirms a patch target, not optional-role exposure.
 if(finding.vendor==='microsoft'&&finding.fixed_build&&finding.fix_kb)return labels.available;
 if(finding.vendor==='microsoft'&&finding.component_fix?.kind==='winre'&&finding.component_fix.kb)return labels.separate;
 if(['NO_COMPATIBLE_PATCH','NO_COMPATIBLE_VENDOR_FIX_LISTED'].includes(finding.lifecycle_action)){
  return labels.blocked;
 }
 return finding.match_state==='AFFECTED'&&finding.evaluation_stale===false&&confirmedVersion
  ? labels.available : labels.unknown;
}
