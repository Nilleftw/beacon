import {firmwareLifecycle} from './firmware-lifecycle.mjs';

const dated=value=>typeof value==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(value);
const sourced=value=>typeof value==='string'&&value.startsWith('https://');
const todayUTC=()=>new Date().toISOString().slice(0,10);
const supportDateEnded=(details,today)=>details?.state==='end_of_support'&&
 sourced(details.support_source)&&dated(details.end_of_support)&&details.end_of_support<today;

// Filtering is display-only: do not infer support from missing data or
// equate security-fix / sale milestones with EoS. The standard/general EoS
// shown in the table is the filter criterion, even if extended support exists.
// Do not use this filter or its results to infer customer entitlement.
export function modelEndOfSupport(details,today=todayUTC()){
 if(!details)return false;
 if(dated(details.hardware_eol)&&sourced(details.hardware_eol_source)&&details.hardware_eol<=today)return true;
 return sourced(details.support_source)&&(
  supportDateEnded(details,today)||details.state==='vendor_eol'||details.vendor_lifecycle==='legacy');
}

export function releaseEndOfSupport(release,timeline,fortinet={},today=todayUTC()){
 if(release.vendor==='Netgate'&&release.vendor_eol===true&&sourced(release.support_source))return true;
 if(timeline){
  const end=timeline.standard_support_end??timeline.general_end_of_support;
  return sourced(timeline.source)&&dated(end)&&end<today;
 }
 return supportDateEnded(firmwareLifecycle(release,today,fortinet),today);
}

const exclude='Hide EoS/EoL',only='EoS/EoL only';
export const lifecycleFilterValue=ended=>ended?only:exclude;
export const inventoryLifecycleFilter={
 key:'supportLifecycle',label:'Lifecycle',single:true,options:[exclude,only],
 value:row=>row.supportLifecycle,
};
