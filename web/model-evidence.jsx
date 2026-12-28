import React from 'react';
import {Modal,Stack,Tag} from '@carbon/react';
import {modelFirmwareFacts,modelLifecycleStatus} from './cisco-lifecycle.jsx';
import {ExternalLink} from './external-link.jsx';

function supportDate(date){
 return <time dateTime={date}>{date}</time>;
}
export function ModelLifecycleSummary({details}){
 const {status,date,tone}=modelLifecycleStatus(details);
 return <div className="model-lifecycle-summary">
  {tone?<Tag size="sm" type={tone}>{status}</Tag>:status}
  {date&&supportDate(date)}
 </div>;
}
export function ModelCompatibilitySummary({details}){
 const fact=modelFirmwareFacts(details).find(item=>item.kind!=='branch-lifecycle');
 if(!fact)return details?.state==='not_applicable'?'Not applicable':'Not verified';
 return <span className="model-compatibility-summary">
  <span className="cds--assistive-text">{fact.label}: {fact.value}</span>
  <span aria-hidden="true">{details?.documented_release_count?fact.value+' documented releases':fact.value+' · '+fact.shortLabel}</span>
 </span>;
}
function EvidenceFacts({items}){
 return <dl className="record-facts">{items.map(({label,value})=><div key={label}>
  <dt>{label}</dt><dd>{value}</dd>
 </div>)}</dl>;
}
export function ModelEvidence({model,launcher,onClose}){
 const details=model.lifecycle;
 const {status,date}=modelLifecycleStatus(details);
 const vendor=model.vendor==='palo_alto'?'Palo Alto Networks':model.vendor==='fortinet'?'Fortinet':model.vendor==='cisco'?'Cisco':model.vendor==='ubiquiti'?'Ubiquiti':model.vendor==='juniper'?'Juniper':model.vendor;
 const compatibility=modelFirmwareFacts(details);
 const versions=compatibility.filter(item=>item.kind!=='branch-lifecycle');
 const branchDates=compatibility.filter(item=>item.kind==='branch-lifecycle');
 const sources=new Map();
 function addSource(title,href){
  if(typeof href==='string'&&href.startsWith('https://')&&!sources.has(href))sources.set(href,title);
 }
 addSource(vendor+' support notice',details?.support_source);
 addSource('FortiCare Elite extended support notice',details?.extended_support_source);
 for(const {linkLabel,source} of compatibility)addSource(linkLabel.replace(/:\s*$/,''),source);
 return <Modal open passiveModal size="sm" modalHeading="Model evidence" modalLabel={model.name}
  hasScrollingContent launcherButtonRef={launcher} onRequestClose={onClose}
  onKeyDownCapture={event=>{if(event.key==='Escape'){event.preventDefault();event.stopPropagation();onClose();}}}>
  <Stack gap={6}>
   <section aria-label="Lifecycle">
    <h3>Lifecycle</h3>
    <EvidenceFacts items={[
     {label:'Status',value:status},
     ...(details?.end_of_sale?[{label:'End of sale',value:supportDate(details.end_of_sale)}]:[]),
     ...(date?[{label:details?.extended_support?'Standard support end date':'Support end date',value:supportDate(date)}]:[]),
     ...(details?.extended_support?[{label:'Extended support (FortiCare Elite)',value:supportDate(details.extended_support)}]:[]),
     ...(details?.security_support?[{label:details.security_support_ended?'Security fixes ended':'Security fixes end',value:supportDate(details.security_support)}]:[]),
     ...branchDates.map(item=>({...item,value:supportDate(item.value)})),
    ]}/>
   </section>
   <section aria-label="Firmware compatibility">
    <h3>Firmware compatibility</h3>
    {details?.catalog_state==='failed'&&<p>Last verified catalog retained; latest refresh failed.</p>}
    {versions.length?<EvidenceFacts items={versions}/>:<p>{details?.state==='not_applicable'?'Not applicable':'Not verified'}</p>}
   </section>
   <section aria-label="Sources">
    <h3>Sources</h3>
    {sources.size?<Stack gap={2}>
     {[...sources].map(([href,title])=><div key={href}><ExternalLink href={href} label={title}>{title}</ExternalLink></div>)}
    </Stack>:<p>No vendor source available.</p>}
   </section>
  </Stack>
 </Modal>;
}
