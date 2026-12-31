import React from 'react';
import {Stack,Tag} from '@carbon/react';
import {ExternalLink} from './external-link.jsx';

export const lifecycleVendorLabel=vendor=>({fortinet:'Fortinet',cisco:'Cisco',juniper:'Juniper',palo_alto:'Palo Alto Networks',ubiquiti:'Ubiquiti',mikrotik:'MikroTik',hpe:'HPE Aruba',netgate:'Netgate',microsoft:'Microsoft'})[String(vendor??'').toLowerCase()]??(vendor||'Vendor');
const validDate=value=>typeof value==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(value);
const sourceLink=value=>typeof value==='string'&&value.startsWith('https://');

export function modelLifecycleStatus(details){
 const date=details?.end_of_support;
 if(details?.state==='not_applicable')return {status:'Not applicable',date:null,tone:'gray'};
 if(details?.state==='pending')return {status:'Lifecycle check pending',date:null,tone:null};
 if(details?.vendor_lifecycle==='legacy')return {status:details.lifecycle_retained?'Legacy (retained)':'Legacy',date:null,tone:'warm-gray'};
 if(details?.vendor_lifecycle==='vintage')return {status:details.lifecycle_retained?'Vintage (retained)':'Vintage',date:null,tone:'gray'};
 if(details?.state==='vendor_eol')return {status:'Vendor marks EOL',date:null,tone:'warm-gray'};
 if(!date)return {status:details?.state==='sku_needed'?'Exact SKU needed':'Not verified',date:null,tone:null};
 const days=(Date.parse(date+'T00:00:00Z')-Date.parse(new Date().toISOString().slice(0,10)+'T00:00:00Z'))/86400000;
 const [status,tone]=details.state==='end_of_support'?[details.extended_support?'Standard support ended':'Support ended','red']:
  days<=90?['Support ends soon','warm-gray']:['Support ends','gray'];
 return {status,date,tone};
}
// Hardware end of life is not a software support date. Keep it independent of
// modelLifecycleStatus and never feed it into confirmedSupportEnded/matching.
export function hardwareLifecycleFact(details,today=new Date().toISOString().slice(0,10)){
 const date=details?.hardware_eol,source=details?.hardware_eol_source;
 if(!validDate(date)||!sourceLink(source))return null;
 const ended=date<=today;
 return {status:ended?'Hardware EOL':'Hardware EOL announced',date,source,ended,tone:ended?'warm-gray':'gray'};
}
export function hardwareSaleFact(details){
 const date=details?.hardware_eos,source=details?.hardware_eol_source;
 return validDate(date)&&sourceLink(source)?{date,source}:null;
}
export function vendorLifecycleExplanation(details){
 if(details?.lifecycle_retained)return details.vendor_lifecycle==='legacy'?
  'Last verified classification: legacy (no firmware updates). Latest lookup failed.':
  'Last verified classification: vintage (critical support only). Latest lookup failed.';
 return details?.vendor_lifecycle==='legacy'?'Vendor classifies this model as legacy; firmware updates are no longer provided.':
  details?.vendor_lifecycle==='vintage'?'Vendor classifies this model as vintage; critical support only.':null;
}
// Shared Carbon presentation for a lifecycle status and its authoritative date.
function LifecycleStatusDate({status,date,tone,source,sourceLabel}){
 return <><div><Tag size="sm" type={tone??'gray'}>{status}</Tag></div>
  {date&&<ExternalLink href={source} label={sourceLabel}>{date}</ExternalLink>}</>;
}

// General vendor software schedules describe a branch, not a particular device.
export function GeneralSoftwareLifecycle({timeline,summary=false}){
 const sourceName=lifecycleVendorLabel(timeline.vendor);
 const standard=validDate(timeline.standard_support_end);
 const date=standard?timeline.standard_support_end:validDate(timeline.general_end_of_support)?timeline.general_end_of_support:null;
 const today=new Date().toISOString().slice(0,10);
 const days=date?(Date.parse(date+'T00:00:00Z')-Date.parse(today+'T00:00:00Z'))/86400000:null;
 const type=standard?'Standard support':'General support';
 const status=!date?'Not verified':type+(days<0?' ended':days<=90?' ends soon':' ends');
 const tone=date&&days<0?'red':date&&days<=90?'warm-gray':'gray';
 const extra=[...(!summary?[['Release date','release_date']]:[]),['General end of engineering','general_end_of_engineering'],['Extended support end','extended_support_end']]
  .filter(([,key])=>validDate(timeline[key]));
 return <div className={"firmware-lifecycle-facts"+(summary?" firmware-lifecycle-summary":"")}>
  <div className="firmware-lifecycle-status"><LifecycleStatusDate status={status} date={date} tone={tone} source={timeline.source}
   sourceLabel={sourceName+' '+type.toLowerCase()+' end: '+date}/></div>
  {extra.map(([label,key])=><div key={key}><small>{label}</small>
   <ExternalLink href={timeline.source} label={sourceName+' '+label.toLowerCase()+': '+timeline[key]}>{timeline[key]}</ExternalLink></div>)}
  {!summary&&<>
   <small>General schedule; device-specific support may differ.</small>
   {!date&&<ExternalLink href={timeline.source} label={'Vendor lifecycle schedule for '+sourceName}>Vendor lifecycle schedule</ExternalLink>}
  </>}
 </div>;
}

export function VendorLifecycle({details,vendor,showFirmware=true}){
 const {status,date,tone}=modelLifecycleStatus(details),hardware=hardwareLifecycleFact(details),sale=hardwareSaleFact(details);
 const sourceName=lifecycleVendorLabel(vendor),explanation=vendorLifecycleExplanation(details);
 if(!details||details.state==='pending')return status;
 if(details.state==='not_applicable')return <Tag size="sm" type="gray">{status}</Tag>;
 return <Stack gap={2}>
  {sale&&<div><small>Hardware end of sale</small><ExternalLink href={sale.source} label={sourceName+' hardware end-of-sale notice: '+sale.date}>{sale.date}</ExternalLink></div>}
  {hardware&&<><div><Tag size="sm" type={hardware.tone}>{hardware.status}</Tag></div>
   <ExternalLink href={hardware.source} label={sourceName+' hardware end-of-life notice: '+hardware.date}>{hardware.date}</ExternalLink></>}
  <LifecycleStatusDate status={(hardware||sale)&&!date&&status==='Not verified'?'Software support not verified':status}
   tone={tone} date={date} source={details.support_source} sourceLabel={sourceName+' support notice: '+date}/>
  {explanation&&<p>{explanation}</p>}
  {!date&&details.support_source&&(explanation||details.state==='vendor_eol')&&<ExternalLink href={details.support_source} label={sourceName+' lifecycle notice'}>{sourceName} lifecycle notice</ExternalLink>}
  {details.extended_support&&<div>
   <small>Extended support (FortiCare Elite)</small>
   <ExternalLink href={details.extended_support_source}
    label={'FortiCare Elite extended support: '+details.extended_support}>{details.extended_support}</ExternalLink>
  </div>}
  {details.security_support&&<div>
   <small>{details.security_support_ended?'Security fixes ended':'Security fixes end'}</small>
   <ExternalLink href={details.support_source}
    label={sourceName+' security support end: '+details.security_support}>{details.security_support}</ExternalLink>
  </div>}
  {showFirmware&&<ModelFirmwareCompatibility details={details} vendor={vendor} stacked/>}
 </Stack>;
}

export function hasModelFirmwareCompatibility(details){
 return Boolean(details&&(details.panTrains?.length||details.documented_release_count||details.last_train||details.vendor_final_release||details.verified_release||
  (details.firmware_branch&&details.firmware_end_of_support)));
}

export function modelFirmwareFacts(details,stacked=false,vendor){
 const items=[];
 const sourceName=lifecycleVendorLabel(vendor);
 if(details?.panTrains?.length)items.push({label:"Compatible PAN-OS trains",shortLabel:"Compatible trains",value:details.panTrains.map(train=>details.panMinimums?.[train]?train+" ("+details.panMinimums[train]+" or later)":train).join(", "),source:"https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-os-releases-by-model/palo-alto-networks-next-gen-firewalls",linkLabel:"PAN-OS compatibility matrix"});
 if(details?.documented_release_count)items.push({label:'Documented model releases',shortLabel:'Documented releases',value:String(details.documented_release_count),source:details.compatibility_source,linkLabel:sourceName+' model releases: '});
 if(sourceName==='Palo Alto Networks'&&details?.vendor_last_supported_train)items.push({kind:'model-lifecycle',label:'Last supported PAN-OS train',shortLabel:'Last supported OS',value:details.vendor_last_supported_train,source:details.support_source,linkLabel:sourceName+' last supported OS: '});
 if(details?.last_train&&sourceName!=='Palo Alto Networks'){
  items.push({label:details.last_release?'Last compatible release':'Last compatible branch',
   shortLabel:details.last_release?'Last compatible release':'Last compatible branch',
   value:details.last_release??details.last_train,source:details.compatibility_source,linkLabel:sourceName+' firmware compatibility: '});
 }
 if(details?.vendor_final_release)items.push({
  label:stacked?'Last supported FortiOS release':'Last supported release',
  shortLabel:'Last supported release',
  value:details.vendor_final_release,source:details.vendor_final_release_source,linkLabel:'Fortinet lifecycle: ',
 });
 if(details?.verified_release&&!details.vendor_final_release)items.push({
  label:stacked?'Verified '+(details.verified_product??(sourceName==='Fortinet'?'FortiOS':'firmware'))+' release':'Verified release',
  shortLabel:'Compatibility verified',
  value:details.verified_release,source:details.verified_release_source,
  linkLabel:sourceName+(sourceName==='Cisco'?' compatibility: ':' release notes: '),
 });
 if(details?.firmware_branch&&details.firmware_end_of_support)items.push({
  kind:'branch-lifecycle',
  label:stacked?(sourceName==='Fortinet'?'FortiOS ':'Branch ')+details.firmware_branch+' end of support':'Branch '+details.firmware_branch+' support ends',
  value:details.firmware_end_of_support,source:details.firmware_support_source,
  linkLabel:(sourceName==='Fortinet'?'FortiOS ':'Firmware branch ')+details.firmware_branch+' end of support: ',
 });
 return items;
}

export function ModelFirmwareCompatibility({details,stacked=false,vendor}){
 const items=modelFirmwareFacts(details,stacked,vendor);
 if(!items.length)return stacked?null:'—';
 const facts=items.map(({label,value,source,linkLabel})=><div key={label} className={stacked?undefined:'model-firmware-evidence'}>
  <small>{label}</small>{!stacked&&' '}
  <ExternalLink href={source} label={linkLabel+value}>{value}</ExternalLink>
 </div>);
 return stacked?facts:<Stack gap={2}>{facts}</Stack>;
}
