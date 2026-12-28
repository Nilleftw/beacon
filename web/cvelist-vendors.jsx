import React,{useEffect,useRef,useState} from 'react';
import {Accordion,AccordionItem,Button,InlineLoading,InlineNotification,Stack,Tag} from '@carbon/react';
import {api} from './live-api.mjs';
import {RowDetailPanel,TableView,useCompactLayout} from './data-table.jsx';

const catalogVendors=new Set(['palo_alto','ubiquiti','juniper']);
function coverage(vendor){
 switch(vendor){
 case 'palo_alto':return 'PAN-OS maintenance and hotfix rules; automatic model and release catalog';
 case 'ubiquiti':return 'UniFi scoped CVE matching; official product and download catalog';
 case 'juniper':return 'Junos OS and Evolved; documented model and release catalog; qualified CVEs require review';
 case 'fortinet':case 'cisco':return 'Selected version rules; separate model and firmware catalogs';
 default:return 'Generic version evidence only; no dedicated matcher or firmware catalog';
 }
}

export function CveVendors({vendorName,onStatusChange}){
 const [data,setData]=useState(null);
 const compact=useCompactLayout();
 const [busy,setBusy]=useState(false),[error,setError]=useState('');
 const path='/api/sources/cvelist';
 const lastCatalogSuccess=useRef(null),lastSelection=useRef(null);
 useEffect(()=>{
  if(busy)return;
  const controller=new AbortController();
  let timer;
  async function load(){
   try{
    const next=await api(path,{signal:controller.signal});
    if(controller.signal.aborted)return;
    setData(next);
    const selection=JSON.stringify(next.items.map(row=>[row.vendor,row.enabled,row.ready]));
    if(selection!==lastSelection.current){lastSelection.current=selection;onStatusChange?.();}
    const checked=JSON.stringify(next.items.filter(row=>catalogVendors.has(row.vendor)).map(row=>row.catalog_success_at));
    if(checked&&checked!==lastCatalogSuccess.current){lastCatalogSuccess.current=checked;window.dispatchEvent(new Event('vendor-catalog-changed'));}
    if(next.items.some(row=>row.enabled&&(!row.ready||catalogVendors.has(row.vendor)&&(!row.catalog_state||row.catalog_state==='paused'||row.catalog_state==='syncing'))))timer=setTimeout(load,4000);
   }catch{if(!controller.signal.aborted)setError('Could not load CVE List vendors.');}
  }
  load();
  return ()=>{controller.abort();clearTimeout(timer);};
 },[busy,onStatusChange]);
 async function toggle(row){
  setBusy(true);setError('');
  try{
   await api(path+'/'+row.vendor+'/'+(row.enabled?'disabled':'enabled'),{method:'PUT'});
  }catch{setError('Could not change the vendor selection.');}
  finally{setBusy(false);}
 }
 const rows=data?.items.map(row=>{
  const name=vendorName(row.vendor),action=row.enabled?'Pause':'Enable';
  const statusLabel=!row.enabled?'Off':row.ready?'Enabled':'Backfill pending';
  const status=<Tag size="sm" type={row.enabled?'blue':'gray'}>{statusLabel}</Tag>;
  const available=row.available==null?(row.enabled?'Index pending':'Not indexed'):row.available+(!row.ready?' (last indexed)':'');
  const catalog=!catalogVendors.has(row.vendor)?'Not in CVE module':!row.enabled?'Paused':row.catalog_state==='syncing'?'Synchronizing':row.catalog_state==='failed'?'Refresh failed':row.catalog_state==='success'?'Synchronized':'Pending';
  const button=data.can_manage&&<Button size="sm" kind="tertiary" disabled={busy} aria-label={action+' '+name} onClick={()=>toggle(row)}>{action}</Button>;
  return {id:row.vendor,entry:row,name:compact?<div className="system-record"><strong>{name}</strong><div>{status}</div><span>{row.retained} CVEs retained</span><span>{available==='Not indexed'||available==='Index pending'?available:available+' available'}</span><span>Catalog: {catalog}</span>{button&&<div>{button}</div>}</div>:name,status,available,retained:row.retained,catalog,action:button,
   searchValues:[name,row.vendor,coverage(row.vendor)],sortValues:{name,status:statusLabel,available:row.available??-1}};
 });
 return <Accordion><AccordionItem title="Vendor modules">
  <Stack gap={5}>
   <p>Enable the vendors you use. Pausing stops new imports and retains existing evidence, findings and remediation history.</p>
   <p>Available CVEs are based on the last indexed snapshot. Off modules are not indexed. Expand a row for coverage and catalog details.</p>
   {error&&<InlineNotification kind="error" title={error} hideCloseButton/>}
   {rows?<TableView id="vendor-modules" title="Vendor modules" rows={rows}
    headers={[[ 'name','Vendor'],['status','Status'],['available','Available CVEs'],['retained','Retained CVEs'],['catalog','Catalog'],...(data.can_manage?[['action','Actions',false]]:[])]}
    rowHeader="name" compactColumns={['name']} compactControls={false} pageSizes={[10,25,50]}
    searchLabel="Search vendor modules" emptyMessage="No matching vendors"
    expandedLabel={row=>'Coverage for '+vendorName(row.id)} expand={row=><RowDetailPanel><Stack gap={2}>
     <p>{coverage(row.id)}</p>
     {catalogVendors.has(row.id)&&row.entry.model_count!=null&&<p>{row.entry.model_count} models, {row.entry.release_count} documented releases; {row.entry.compatibility_count}{row.id==='palo_alto'?' with train compatibility':' with documented releases'}, {row.entry.lifecycle_count} with lifecycle dates{row.entry.vendor_eol_count?'; '+row.entry.vendor_eol_count+' marked EOL by vendor':''}, {row.entry.unresolved_groups}{row.id==='ubiquiti'?' models without verified releases':' unresolved model groups'}</p>}
     {row.catalog==='Refresh failed'&&<p>Last verified catalog retained if available.</p>}
    </Stack></RowDetailPanel>}/>:
   !error&&<InlineLoading description="Loading vendor modules"/>}
  </Stack>
 </AccordionItem></Accordion>;
}
