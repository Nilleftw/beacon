import React,{useEffect,useRef,useState} from 'react';
import {Accordion,AccordionItem,Button,InlineLoading,InlineNotification,Stack,Tag} from '@carbon/react';
import {api} from './live-api.mjs';
import {RowDetailPanel,TableView,useCompactLayout} from './data-table.jsx';
import {formatRegionalDateTime} from './display-datetime.mjs';

const catalogVendors=new Set(['palo_alto','ubiquiti','juniper']);
function coverage(vendor,native){
 if(native)return ({fortinet:"Fortinet PSIRT current and historical advisories, firmware and lifecycle catalogs",cisco:"Cisco PSIRT, software catalogs and optional authenticated Software Checker",microsoft:"Microsoft Security Response Center (Windows Server)"})[vendor];
 switch(vendor){
 case 'palo_alto':return 'PAN-OS maintenance and hotfix rules; automatic model and release catalog';
 case 'ubiquiti':return 'UniFi scoped CVE matching; official product and download catalog';
 case 'juniper':return 'Junos OS and Evolved; documented model and release catalog; qualified CVEs require review';
 case 'fortinet':case 'cisco':return 'Selected version rules; separate model and firmware catalogs';
 default:return 'Generic version evidence only; no dedicated matcher or firmware catalog';
 }
}

export function CveVendors({vendorName,onStatusChange,lab=false}){
 const [data,setData]=useState(null);
 const compact=useCompactLayout();
 const [busy,setBusy]=useState(false),[error,setError]=useState('');
 const path=lab?'/api/sources/cvelist':'/api/vendor-modules';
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
    const selection=JSON.stringify([next.items.map(row=>[row.vendor,row.enabled,row.ready]),next.archive_status?.state,next.archive_status?.release_tag]);
    if(selection!==lastSelection.current){lastSelection.current=selection;onStatusChange?.();}
    const checked=JSON.stringify(next.items.filter(row=>catalogVendors.has(row.vendor)).map(row=>row.catalog_success_at));
    if(checked&&checked!==lastCatalogSuccess.current){lastCatalogSuccess.current=checked;window.dispatchEvent(new Event('vendor-catalog-changed'));}
    const working=next.items.some(row=>row.enabled&&(!row.ready||catalogVendors.has(row.vendor)&&(!row.catalog_state||row.catalog_state==='paused'||row.catalog_state==='syncing')));
    const activeArchive=next.archive_status&&next.items.some(row=>row.enabled&&row.source_kind==='cvelist'&&row.deployment_available!==false);
    if(working||activeArchive)timer=setTimeout(load,working||next.archive_status?.state==='syncing'?4000:30000);
   }catch{if(!controller.signal.aborted)setError('Could not load vendor modules.');}
  }
  load();
  return ()=>{controller.abort();clearTimeout(timer);};
 },[busy,onStatusChange,path]);
 async function toggle(row){
  setBusy(true);setError('');
  try{
   await api(path+'/'+row.vendor+'/'+(row.enabled?'disabled':'enabled'),{method:'PUT'});
  }catch{setError('Could not change the vendor selection.');}
  finally{setBusy(false);}
 }
 const rows=data?.items.map(row=>{
  const native=row.source_kind==='native';
  const name=vendorName(row.vendor),action=row.enabled?'Pause':'Enable';
  const statusLabel=!row.enabled?'Off':row.deployment_available===false?'Unavailable':row.ready?'Enabled':data.archive_status&&row.available!=null?'Sync pending':'Backfill pending';
  const status=<Tag size="sm" type={row.enabled?'blue':'gray'}>{statusLabel}</Tag>;
  const available=native?(row.vendor==='microsoft'?'MSRC':'PSIRT'):row.available==null?(row.enabled?'Index pending':'Not indexed'):row.available+(lab?'':' CVEs')+(!row.ready?' (last indexed)':'');
  const catalog=native?row.vendor==='microsoft'?'Not applicable':!row.enabled?'Paused':row.deployment_available===false?'Unavailable':'Native catalogs':!catalogVendors.has(row.vendor)?'Not in CVE module':!row.enabled?'Paused':row.deployment_available===false?'Unavailable':row.catalog_state==='syncing'?'Synchronizing':row.catalog_state==='failed'?'Refresh failed':row.catalog_state==='success'?'Synchronized':'Pending';
  const button=data.can_manage&&<Button size="sm" kind="tertiary" disabled={busy} aria-label={action+' '+name} onClick={()=>toggle(row)}>{action}</Button>;
  return {id:row.vendor,entry:row,name:compact?<div className="system-record"><strong>{name}</strong><div>{status}</div><span>{row.retained} {native?'advisories':'CVEs'} retained</span><span>{native||available==='Not indexed'||available==='Index pending'?available:available+' available'}</span><span>Catalog: {catalog}</span>{button&&<div>{button}</div>}</div>:name,status,available,retained:row.retained,catalog,action:button,
   searchValues:[name,row.vendor,coverage(row.vendor,native)],sortValues:{name,status:statusLabel,available:row.available??-1}};
 });
 const download=data?.archive_status;
 const archiveMessage=download?({
  disabled:'Archive sync is unavailable in this deployment.',
  paused:'Archive sync is paused. No archive is downloaded while its modules are off.',
  pending:'Waiting for the first archive refresh.',
  syncing:'Checking or downloading the CVE archive. Previous evidence is retained.',
  success:'Verified archive is available.',
  failed:'Archive refresh failed. Any previously verified archive and findings are retained.',
  stale:'The last verified archive is stale. Existing evidence is retained.',
 })[download.state]:null;
 return <Accordion><AccordionItem title="Vendor modules">
  <Stack gap={5}>
   <p>Enable the vendors you use. Pausing stops new sync cycles and retains evidence, findings and remediation history. An active native sync may finish.</p>
   <p>{lab?"Available CVEs are based on the last indexed snapshot. Off modules are not indexed. Expand a row for coverage and catalog details.":"Native feeds retain advisories; archive modules retain CVEs and only index when enabled. Expand a row for coverage."}</p>
   {archiveMessage&&<Stack gap={2}><p role="status">{archiveMessage}</p>
    {download.release_tag&&download.published_at&&<p>Last verified snapshot: {formatRegionalDateTime(download.published_at)}.</p>}
   </Stack>}
   {error&&<InlineNotification kind="error" title={error} hideCloseButton/>}
   {rows?<TableView id="vendor-modules" title="Vendor modules" rows={rows}
    headers={[[ 'name','Vendor'],['status','Status'],['available',lab?'Available CVEs':'Source coverage'],['retained',lab?'Retained CVEs':'Retained records'],['catalog','Catalog'],...(data.can_manage?[['action','Actions',false]]:[])]}
    rowHeader="name" compactColumns={['name']} compactControls={false} pageSizes={[10,25,50]}
    searchLabel="Search vendor modules" emptyMessage="No matching vendors"
    expandedLabel={row=>'Coverage for '+vendorName(row.id)} expand={row=><RowDetailPanel><Stack gap={2}>
     <p>{coverage(row.id,row.entry.source_kind==='native')}</p>
     {row.entry.deployment_available===false&&<p>This deployment does not run this source. The setting is retained for when it is available.</p>}
     {catalogVendors.has(row.id)&&row.entry.model_count!=null&&<p>{row.entry.model_count} models, {row.entry.release_count} documented releases; {row.entry.compatibility_count}{row.id==='palo_alto'?' with train compatibility':' with documented releases'}, {row.entry.lifecycle_count} with lifecycle dates{row.entry.vendor_eol_count?'; '+row.entry.vendor_eol_count+' marked EOL by vendor':''}, {row.entry.unresolved_groups}{row.id==='ubiquiti'?' models without verified releases':' unresolved model groups'}</p>}
     {row.catalog==='Refresh failed'&&<p>Last verified catalog retained if available.</p>}
    </Stack></RowDetailPanel>}/>:
   !error&&<InlineLoading description="Loading vendor modules"/>}
  </Stack>
 </AccordionItem></Accordion>;
}
