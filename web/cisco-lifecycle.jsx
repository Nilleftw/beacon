import React from 'react';
import {Stack,Tag} from '@carbon/react';
import {ExternalLink} from './external-link.jsx';

export function modelLifecycleStatus(details){
 const date=details?.end_of_support;
 if(details?.state==='not_applicable')return {status:'Not applicable',date:null,tone:'gray'};
 if(details?.state==='pending')return {status:'Lifecycle check pending',date:null,tone:null};
 if(details?.state==='vendor_eol')return {status:'Vendor marks EOL',date:null,tone:'warm-gray'};
 if(!date)return {status:details?.state==='sku_needed'?'Exact SKU needed':'Not verified',date:null,tone:null};
 const days=(Date.parse(date+'T00:00:00Z')-Date.parse(new Date().toISOString().slice(0,10)+'T00:00:00Z'))/86400000;
 const [status,tone]=details.state==='end_of_support'?[details.extended_support?'Standard support ended':'Support ended','red']:
  days<=90?['Support ends soon','warm-gray']:['Support ends','gray'];
 return {status,date,tone};
}
export function CiscoLifecycle({details,showFirmware=true}){
 const {status,date,tone}=modelLifecycleStatus(details);
 if(!details||details.state==='pending')return status;
 if(details.state==='not_applicable')return <Tag size="sm" type="gray">{status}</Tag>;
 return <Stack gap={2}>
  <div><Tag size="sm" type={tone??'gray'}>{status}</Tag></div>
  {date&&<ExternalLink href={details.support_source} label={(details.support_source?.includes('fortinet.com/')?'Fortinet support notice: ':'Cisco support notice: ')+date}>{date}</ExternalLink>}
  {details.extended_support&&<div>
   <small>Extended support (FortiCare Elite)</small>
   <ExternalLink href={details.extended_support_source}
    label={'FortiCare Elite extended support: '+details.extended_support}>{details.extended_support}</ExternalLink>
  </div>}
  {details.security_support&&<div>
   <small>{details.security_support_ended?'Security fixes ended':'Security fixes end'}</small>
   <ExternalLink href={details.support_source}
    label={'Cisco security support end: '+details.security_support}>{details.security_support}</ExternalLink>
  </div>}
  {showFirmware&&<ModelFirmwareCompatibility details={details} stacked/>}
 </Stack>;
}

export function hasModelFirmwareCompatibility(details){
 return Boolean(details&&(details.panTrains?.length||details.documented_release_count||details.last_train||details.vendor_final_release||details.verified_release||
  (details.firmware_branch&&details.firmware_end_of_support)));
}

export function modelFirmwareFacts(details,stacked=false){
 if(details?.panTrains?.length)return [{label:"Compatible PAN-OS trains",shortLabel:"Compatible trains",value:details.panTrains.map(train=>details.panMinimums?.[train]?train+" ("+details.panMinimums[train]+" or later)":train).join(", "),source:"https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-os-releases-by-model/palo-alto-networks-next-gen-firewalls",linkLabel:"PAN-OS compatibility matrix"}];
 const items=[];
 if(details?.documented_release_count)items.push({label:'Documented model releases',shortLabel:'Documented releases',value:String(details.documented_release_count),source:details.compatibility_source,linkLabel:'Vendor model releases: '});
 if(details?.last_train)items.push({
  label:details.last_release?'Last compatible release':'Last compatible branch',
  shortLabel:details.last_release?'Last compatible release':'Last compatible branch',
  value:details.last_release??details.last_train,source:details.compatibility_source,
  linkLabel:'Cisco firmware compatibility: ',
 });
 if(details?.vendor_final_release)items.push({
  label:stacked?'Last supported FortiOS release':'Last supported release',
  shortLabel:'Last supported release',
  value:details.vendor_final_release,source:details.vendor_final_release_source,linkLabel:'Fortinet lifecycle: ',
 });
 if(details?.verified_release&&!details.vendor_final_release)items.push({
  label:stacked?'Verified '+(details.verified_product??'FortiOS')+' release':'Verified release',
  shortLabel:'Compatibility verified',
  value:details.verified_release,source:details.verified_release_source,
  linkLabel:details.verified_release_source?.includes('cisco.com/')?'Cisco compatibility: ':'Fortinet release notes: ',
 });
 if(details?.firmware_branch&&details.firmware_end_of_support)items.push({
  kind:'branch-lifecycle',
  label:stacked?'FortiOS '+details.firmware_branch+' end of support':'Branch '+details.firmware_branch+' support ends',
  value:details.firmware_end_of_support,source:details.firmware_support_source,
  linkLabel:'FortiOS '+details.firmware_branch+' end of support: ',
 });
 return items;
}

export function ModelFirmwareCompatibility({details,stacked=false}){
 const items=modelFirmwareFacts(details,stacked);
 if(!items.length)return stacked?null:'—';
 const facts=items.map(({label,value,source,linkLabel})=><div key={label} className={stacked?undefined:'model-firmware-evidence'}>
  <small>{label}</small>{!stacked&&' '}
  <ExternalLink href={source} label={linkLabel+value}>{value}</ExternalLink>
 </div>);
 return stacked?facts:<Stack gap={2}>{facts}</Stack>;
}
