import React,{useEffect,useRef,useState} from 'react';
import {Accordion,AccordionItem,Button,InlineNotification,Search,Stack,Tag} from '@carbon/react';
import {api} from './live-api.mjs';

const catalogVendors=new Set(['palo_alto','ubiquiti','juniper']);
function coverage(vendor){
 switch(vendor){
 case 'palo_alto':return 'PAN-OS maintenance and hotfix rules; automatic model and release catalog';
 case 'ubiquiti':return 'UniFi scoped CVE matching; official product and download catalog';
 case 'juniper':return 'Junos OS and Evolved; documented model and release catalog; qualified CVEs require review';
 case 'fortinet':case 'cisco':return 'Selected version rules; Separate model and firmware catalogs';
 default:return 'Generic version evidence only; No dedicated matcher or firmware catalog';
 }
}

export function CveVendors({vendorName}){
 const [query,setQuery]=useState(''),[data,setData]=useState(null);
 const [busy,setBusy]=useState(false),[error,setError]=useState('');
 const path='/api/sources/cvelist';
 const lastCatalogSuccess=useRef(null);
 useEffect(()=>{
  if(busy)return;
  const controller=new AbortController();
  let timer;
  async function load(){
   try{
    const next=await api(path,{signal:controller.signal});
    if(controller.signal.aborted)return;
    setData(next);
    const checked=JSON.stringify(next.items.filter(row=>catalogVendors.has(row.vendor)).map(row=>row.catalog_success_at));
    if(checked&&checked!==lastCatalogSuccess.current){lastCatalogSuccess.current=checked;window.dispatchEvent(new Event('vendor-catalog-changed'));}
    if(next.items.some(row=>row.available==null||row.enabled&&(!row.ready||catalogVendors.has(row.vendor)&&(!row.catalog_state||row.catalog_state==='syncing'))))timer=setTimeout(load,4000);
   }catch{if(!controller.signal.aborted)setError('Could not load CVE List vendors.');}
  }
  load();
  return ()=>{controller.abort();clearTimeout(timer);};
 },[busy]);
 async function toggle(row){
  setBusy(true);setError('');
  try{
   await api(path+'/'+row.vendor+'/'+(row.enabled?'disabled':'enabled'),{method:'PUT'});
  }catch{setError('Could not change the vendor selection.');}
  finally{setBusy(false);}
 }
 const rows=data?.items.filter(row=>(vendorName(row.vendor)+' '+row.vendor+' '+coverage(row.vendor)).toLowerCase().includes(query.trim().toLowerCase()));
 return <Accordion><AccordionItem title="CVE List vendors">
  <Stack gap={5}>
   <p>Enable a vendor to import retained history and deltas. Pausing keeps existing evidence, findings and remediation history. An import already running may finish.</p>
   <p>Available counts describe the source snapshot. Retained counts include historical CVEs. Findings require corresponding inventory. Choose All in Advisories to see retained records without findings.</p>
   <Search id="cve-vendor-search" labelText="Search CVE List vendors" placeholder="Search vendors or products" value={query} onChange={event=>setQuery(event.target.value)} onClear={()=>setQuery('')}/>
   {error&&<InlineNotification kind="error" title={error} hideCloseButton/>}
   <div role="status">{rows?rows.length?rows.length+(rows.length===1?' vendor':' vendors'):'No matching vendors':error?'':'Loading vendors…'}</div>
   {rows?.map(row=>{
    const name=vendorName(row.vendor),action=row.enabled?'Pause':'Enable';
    return <Stack key={row.vendor} gap={2}>
     <div><strong>{name}</strong> <Tag size="sm" type={row.enabled?'blue':'gray'}>{!row.enabled?'Off':row.ready?'Enabled':'Backfill pending'}</Tag></div>
     <p>{row.available==null?'Index pending':row.available+' available'}; {row.retained} retained</p>
     <p>{coverage(row.vendor)}</p>
     {catalogVendors.has(row.vendor)&&<p>{row.catalog_state==='syncing'?'Catalog synchronizing':row.catalog_state==='failed'?'Catalog refresh failed; retained data if available':row.catalog_state==='success'?'Catalog synchronized':row.enabled?'Catalog pending':'Catalog not enabled'}{row.model_count!=null&&'; '+row.model_count+' models, '+row.release_count+' documented releases'}{Boolean(row.model_count)&&'; '+row.compatibility_count+(row.vendor==='palo_alto'?' with train compatibility':' with documented releases')+', '+row.lifecycle_count+' with lifecycle dates'+(row.vendor_eol_count?'; '+row.vendor_eol_count+' marked EOL by vendor':'')+', '+row.unresolved_groups+(row.vendor==='ubiquiti'?' models without verified releases':' unresolved model groups')}</p>}
     {data.can_manage&&<div><Button size="sm" kind="tertiary" disabled={busy} aria-label={action+' '+name} onClick={()=>toggle(row)}>{action}</Button></div>}
    </Stack>;
   })}
  </Stack>
 </AccordionItem></Accordion>;
}
