import React,{useEffect,useRef,useState} from 'react';
import {Button,InlineLoading,InlineNotification,Stack,Tag,Tile,preview__IconIndicator as IconIndicator} from '@carbon/react';
import {api} from './live-api.mjs';
import {RowDetailPanel,TableView,useCompactLayout} from './data-table.jsx';
import {advisorySources} from './system-views.jsx';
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

const archiveStates={
 disabled:{kind:'unknown',label:'Unavailable',detail:'Archive sync is unavailable in this deployment.'},
 paused:{kind:'not-started',label:'Paused',detail:'No archive is downloaded while its modules are off.'},
 pending:{kind:'not-started',label:'Waiting for archive',detail:'Waiting for the first archive refresh.'},
 syncing:{kind:'in-progress',label:'Checking or downloading',detail:'Previous evidence is retained.'},
 success:{kind:'succeeded',label:'Verified archive available'},
 failed:{kind:'failed',label:'Archive refresh failed',detail:'Any previously verified archive and findings are retained.'},
 stale:{kind:'caution-minor',label:'Archive is stale',detail:'Existing evidence is retained.'},
};
const notVerified={kind:'unknown',label:'Not verified'};
const paused={kind:'not-started',label:'Paused'};
const unavailable={kind:'unknown',label:'Unavailable'};
function microsoftSync(state){
 if(!state||typeof state.available!=='boolean')return notVerified;
 if(!state.available)return unavailable;
 if(state.module_paused)return paused;
 if(state.running)return {kind:'in-progress',label:'Syncing'};
 if(state.queued)return {kind:'not-started',label:'Queued'};
 if(state.index_status==='FAILED'||state.status==='FAILED')return {kind:'failed',label:'Failed'};
 if(!state.automatic_enabled)return {kind:'not-started',label:'Automatic sync off'};
 if(state.status==='INCOMPLETE')return {kind:'caution-minor',label:'Partial'};
 if(state.success&&Date.now()-Date.parse(state.success)>7*86400000)return {kind:'caution-minor',label:'Overdue'};
 if(state.known_months>0&&state.confirmed_months<state.known_months)return {kind:'not-started',label:'History pending'};
 if(state.success)return {kind:'succeeded',label:'Synced'};
 return notVerified;
}
function advisorySync(row,download,nativeHealth,msrc){
 if(!row.enabled)return paused;
 if(row.deployment_available===false)return unavailable;
 if(row.source_kind==='native'){
  if(row.vendor==='microsoft')return microsoftSync(msrc);
  const source=nativeHealth.find(item=>item.id===row.vendor);
  if(!source)return notVerified;
  if(source.health.label==='OK'&&source.historyHealth&&source.historyHealth.label!=='OK'){
   return {...source.historyHealth,label:'History: '+source.historyHealth.label};
  }
  return source.health;
 }
 if(download&&['disabled','failed','stale','syncing','pending','paused'].includes(download.state)){
  return download.state==='paused'?archiveStates.pending:archiveStates[download.state];
 }
 return row.ready?{kind:'succeeded',label:'Indexed'}:{kind:'not-started',label:'Index pending'};
}
const syncIndicator=status=><IconIndicator kind={status.kind} label={status.label}/>;
const catalogStates={
 Paused:paused,Unavailable:unavailable,Synchronizing:{kind:'in-progress',label:'Syncing'},
 'Refresh failed':{kind:'failed',label:'Refresh failed'},Synchronized:{kind:'succeeded',label:'Synced'},
 Pending:{kind:'not-started',label:'Pending'},
};

export function CveVendors({vendorName,onSelectionChange,lab=false}){
 const [data,setData]=useState(null);
 const compact=useCompactLayout();
 const [nativeHealth,setNativeHealth]=useState([]),[msrc,setMsrc]=useState(null);
 const [busy,setBusy]=useState(false),[error,setError]=useState('');
 const path=lab?'/api/sources/cvelist':'/api/vendor-modules';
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
    onSelectionChange?.(next.items);
    const checked=JSON.stringify(next.items.filter(row=>catalogVendors.has(row.vendor)).map(row=>row.catalog_success_at));
    if(checked&&checked!==lastCatalogSuccess.current){lastCatalogSuccess.current=checked;window.dispatchEvent(new Event('vendor-catalog-changed'));}
    const working=next.items.some(row=>row.enabled&&(!row.ready||catalogVendors.has(row.vendor)&&(!row.catalog_state||row.catalog_state==='paused'||row.catalog_state==='syncing')));
    const activeArchive=next.archive_status&&next.items.some(row=>row.enabled&&row.source_kind==='cvelist'&&row.deployment_available!==false);
    if(working||activeArchive)timer=setTimeout(load,working||next.archive_status?.state==='syncing'?4000:30000);
   }catch{if(!controller.signal.aborted)setError('Could not load vendor modules.');}
  }
  load();
  return ()=>{controller.abort();clearTimeout(timer);};
 },[busy,onSelectionChange,path]);
 const nativeEnabled=data?.items.some(row=>row.source_kind==='native'&&row.enabled&&row.deployment_available!==false);
 useEffect(()=>{
  if(lab||busy||!nativeEnabled)return;
  const controller=new AbortController();
  let timer;
  async function check(){
   const [context,microsoft]=await Promise.allSettled([
    api('/api/context',{signal:controller.signal}),api('/api/sources/msrc',{signal:controller.signal}),
   ]);
   if(controller.signal.aborted)return;
   setNativeHealth(context.status==='fulfilled'?advisorySources(context.value,[
    {key:'fortinet',name:'Fortinet',source:'PSIRT'},{key:'cisco',name:'Cisco',source:'PSIRT'},
   ]):[]);
   setMsrc(microsoft.status==='fulfilled'?microsoft.value:null);
   timer=setTimeout(check,15000);
  }
  check();
  return()=>{controller.abort();clearTimeout(timer);};
 },[lab,busy,nativeEnabled]);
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
  const statusLabel=row.enabled?'Enabled':'Off';
  const status=<Tag size="sm" type={row.enabled?'blue':'gray'}>{statusLabel}</Tag>;
  const available=native?(row.vendor==='microsoft'?'MSRC':'PSIRT'):row.available==null?(row.enabled?'No index yet':'Not indexed'):row.available+(lab?'':' CVEs')+(!row.ready?' (last indexed)':'');
  const catalog=native?row.vendor==='microsoft'?'No firmware catalog':!row.enabled?'Paused':row.deployment_available===false?'Unavailable':'Native catalogs':!catalogVendors.has(row.vendor)?'Not in CVE module':!row.enabled?'Paused':row.deployment_available===false?'Unavailable':row.catalog_state==='syncing'?'Synchronizing':row.catalog_state==='failed'?'Refresh failed':row.catalog_state==='success'?'Synchronized':'Pending';
  const sync=advisorySync(row,data.archive_status,nativeHealth,msrc);
  const syncCell=<Stack gap={2}>{syncIndicator(sync)}<span>{available}</span></Stack>;
  const catalogCell=catalogStates[catalog]?syncIndicator(catalogStates[catalog]):catalog;
  const button=data.can_manage&&<Button size="sm" kind="tertiary" disabled={busy} aria-label={action+' '+name} onClick={()=>toggle(row)}>{action}</Button>;
  return {id:row.vendor,entry:row,name:compact?<div className="system-record"><strong>{name}</strong><div>{status}</div><span>{row.retained} {native?'advisories':'CVEs'} retained</span><div>{syncCell}</div><Stack gap={2}><span>Catalog:</span>{catalogCell}</Stack>{button&&<div>{button}</div>}</div>:name,status,available:syncCell,retained:row.retained,catalog:catalogCell,catalogLabel:catalog,action:button,
   searchValues:[name,row.vendor,coverage(row.vendor,native)],sortValues:{name,status:statusLabel,available:sync.label,catalog:catalog}};
 });
 const download=data?.archive_status;
 const archiveState=download?(archiveStates[download.state]??notVerified):null;
 const pendingIndex=data?.items.filter(row=>row.source_kind==='cvelist'&&row.enabled&&row.deployment_available!==false&&!row.ready).length??0;
 return <section aria-labelledby="vendor-modules-heading"><Stack gap={3}>
   <h2 id="vendor-modules-heading">Vendor modules</h2>
   <p className="settings-section-description">Enable the vendors you use. Pausing stops new sync cycles and retains evidence, findings and remediation history. An active native sync may finish.</p>
   <p className="settings-section-description">{lab?"Available CVEs are based on the last indexed snapshot. Off modules are not indexed. Expand a row for coverage and catalog details.":"Native feeds retain advisories; archive modules retain CVEs and only index when enabled. Expand a row for coverage."}</p>
   {archiveState&&<Tile aria-label="CVE archive"><Stack gap={3}>
    <h3>CVE archive</h3>
    <div role="status"><Stack gap={2}>{syncIndicator(archiveState)}
     {archiveState.detail&&<p>{archiveState.detail}</p>}
     {download.state==='success'&&pendingIndex>0&&<p>{pendingIndex} {pendingIndex===1?'vendor awaits':'vendors await'} indexing.</p>}
    </Stack></div>
    {download.release_tag&&download.published_at&&<p className="settings-section-description">Last verified snapshot: {formatRegionalDateTime(download.published_at)}.</p>}
   </Stack></Tile>}
   {error&&<InlineNotification kind="error" title={error} hideCloseButton/>}
   {rows?<TableView id="vendor-modules" title="Vendor modules" rows={rows}
    headers={[[ 'name','Vendor'],['status','Module'],['available','Advisory sync'],['retained',lab?'Retained CVEs':'Retained records'],['catalog','Catalog'],...(data.can_manage?[['action','Actions',false]]:[])]}
    rowHeader="name" compactColumns={['name']} compactControls={false} pageSizes={[10,25,50]}
    searchLabel="Search vendor modules" emptyMessage="No matching vendors"
    expandedLabel={row=>'Coverage for '+vendorName(row.id)} expand={row=><RowDetailPanel><Stack gap={2}>
     <p>{coverage(row.id,row.entry.source_kind==='native')}</p>
     {row.entry.deployment_available===false&&<p>This deployment does not run this source. The setting is retained for when it is available.</p>}
     {catalogVendors.has(row.id)&&row.entry.model_count!=null&&<p>{row.entry.model_count} models, {row.entry.release_count} documented releases; {row.entry.compatibility_count}{row.id==='palo_alto'?' with train compatibility':' with documented releases'}, {row.entry.lifecycle_count} with lifecycle dates{row.entry.vendor_eol_count?'; '+row.entry.vendor_eol_count+' marked EOL by vendor':''}, {row.entry.unresolved_groups}{row.id==='ubiquiti'?' models without verified releases':' unresolved model groups'}</p>}
     {row.catalogLabel==='Refresh failed'&&<p>Last verified catalog retained if available.</p>}
    </Stack></RowDetailPanel>}/>:
   !error&&<InlineLoading description="Loading vendor modules"/>}
  </Stack></section>;
}
