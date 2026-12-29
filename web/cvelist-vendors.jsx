import React,{useEffect,useRef,useState} from 'react';
import {Button,Checkbox,CheckboxGroup,Column,Form,Grid,InlineLoading,InlineNotification,Modal,Stack,Tag,Tile,preview__IconIndicator as IconIndicator} from '@carbon/react';
import {api} from './live-api.mjs';
import {CatalogOverview,catalogOverview} from './vendor-status.jsx';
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
 pending:{kind:'not-started',label:'Waiting for archive',detail:'Waiting for the next archive refresh.'},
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
 if(state.status==='INCOMPLETE')return {kind:'caution-minor',label:'Partial'};
 if(state.success&&Date.now()-Date.parse(state.success)>7*86400000)return {kind:'caution-minor',label:'Overdue'};
 if(state.known_months>0&&state.confirmed_months<state.known_months)return {kind:'not-started',label:'History pending'};
 if(state.success)return {kind:'succeeded',label:'Synced'};
 return {kind:'not-started',label:'Waiting for first sync'};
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
 if(download&&!row.ready&&['syncing','pending','paused'].includes(download.state)){
  return download.state==='paused'?archiveStates.pending:archiveStates[download.state];
 }
 return row.ready?row.archive_missing_count>0?{kind:'caution-minor',label:'Indexed with unresolved records'}:
  row.archive_parse_failures>0?{kind:'caution-minor',label:'Indexed with parse failures'}:{kind:'succeeded',label:'Indexed'}:{kind:'not-started',label:'Index pending'};
}
const syncIndicator=status=><IconIndicator kind={status.kind} label={status.label}/>;
const capabilityGroups=[
 {id:'firmware',label:'Advisories + firmware catalog'},
 {id:'software',label:'Advisories + software release catalog'},
 {id:'windows',label:'Advisories + Windows build data'},
 {id:'advisories',label:'Advisories only'},
 {id:'unknown',label:'Advisories (catalog support not recorded)'},
];
function productCapability(row,product){
 if(row.vendor==='microsoft')return 'windows';
 if(product.catalog===true)return product.catalog_kind==='software'?'software':'firmware';
 return product.catalog===false?'advisories':'unknown';
}
function ProductSelection({row,canManage,onSaved,confirmed}){
 const original=row.selected_products??null;
 const [all,setAll]=useState(original===null),[selected,setSelected]=useState(original??[]);
 const [busy,setBusy]=useState(false),[error,setError]=useState(false);
 const changed=all?original!==null:original===null||JSON.stringify([...selected].sort())!==JSON.stringify([...original].sort());
 async function save(event){
  event.preventDefault();
  if(!changed||busy||!canManage||!all&&!selected.length)return;
  setBusy(true);setError(false);
  try{
   await api('/api/vendor-modules/'+row.vendor+'/products',{method:'PUT',json:{products:all?null:selected}});
   onSaved();
  }catch{setError(true);}
  finally{setBusy(false);}
 }
 const groups=capabilityGroups.map(group=>({...group,products:(row.products??[]).filter(product=>productCapability(row,product)===group.id)})).filter(group=>group.products.length);
 const retainedGroups=groups.map(group=>({...group,products:group.products.filter(product=>original===null||original.includes(product.id))})).filter(group=>group.products.length);
 return <Stack gap={3}>
  <h3>Products</h3>
  <p className="settings-section-description">Selected products synchronize advisories and available verified catalogs automatically while the vendor is enabled. Advisories covering any selected product are included; unclear scope and previously retained evidence remain evaluated. Existing work is retained.</p>
  {row.excluded_inventory>0&&<InlineNotification kind="warning" hideCloseButton title={row.excluded_inventory+(row.excluded_inventory===1?' active device uses an excluded product':' active devices use excluded products')} subtitle="New advisories for those products may not be imported. Existing findings and revisions are retained."/>}
  {row.unrecognized_inventory>0&&<InlineNotification kind="warning" hideCloseButton title={row.unrecognized_inventory+(row.unrecognized_inventory===1?' active device has an unrecognized product identity':' active devices have unrecognized product identities')} subtitle="Product coverage cannot be confirmed. Review their inventory identities before relying on this selection."/>}
  {canManage?<Form onSubmit={save}><Stack gap={3}>
   <CheckboxGroup legendText="Product selection"><Stack gap={3}>
    <Checkbox id={'products-all-'+row.vendor} labelText="All products (including future products)" checked={all} disabled={busy}
     onChange={(_,event)=>{setAll(event.checked);if(!event.checked)setSelected(original??[]);}}/>
    {groups.map(group=><Stack key={group.id} gap={2}>
     <h4 id={'product-capability-'+row.vendor+'-'+group.id}>{group.label}</h4>
     <Grid fullWidth role="group" aria-labelledby={'product-capability-'+row.vendor+'-'+group.id}>{group.products.map(product=><Column key={product.id} sm={4} md={4} lg={4}>
      <Checkbox id={'products-'+row.vendor+'-'+product.id.replaceAll(' ','-')} labelText={product.name} checked={all||selected.includes(product.id)}
       disabled={busy||all} onChange={(_,event)=>setSelected(previous=>event.checked?[...previous,product.id]:previous.filter(id=>id!==product.id))}/>
     </Column>)}</Grid>
    </Stack>)}
   </Stack></CheckboxGroup>
   {!all&&!selected.length&&<p>Select at least one product, or pause the vendor instead.</p>}
   <div className="field-actions"><Button type="submit" size="sm" disabled={busy||!changed||!all&&!selected.length}>Save products</Button></div>
   {error&&<InlineNotification kind="error" hideCloseButton title="Could not save product selection."/>}
   {confirmed&&!changed&&<InlineNotification kind="success" hideCloseButton title="Product selection saved." subtitle="New sync cycles use the saved selection."/>}
  </Stack></Form>:<Stack gap={2}>
   {original===null&&<p>All products (including future products)</p>}
   <dl className="record-facts">{retainedGroups.map(group=><div key={group.id}><dt>{group.label}</dt><dd>{group.products.map(product=>product.name).join(', ')}</dd></div>)}</dl>
  </Stack>}
 </Stack>;
}

export function CveVendors({vendorName,onSelectionChange,onNativeCatalogChange,lab=false,historyRevision=0,renderDetails}){
 const [data,setData]=useState(null);
 const compactQuery='(width < 82rem)';
 const compact=useCompactLayout(compactQuery);
 const [nativeHealth,setNativeHealth]=useState([]),[msrc,setMsrc]=useState(null);
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),[productRevision,setProductRevision]=useState(0),[savedVendor,setSavedVendor]=useState(null);
 const [resyncOpen,setResyncOpen]=useState(false),[resyncBusy,setResyncBusy]=useState(false),[resyncError,setResyncError]=useState(false);
 const resyncLauncher=useRef(null),resyncStatus=useRef(null);
 const path=lab?'/api/sources/cvelist':'/api/vendor-modules';
 const lastCatalogSuccess=useRef(null),lastNativeCatalogSuccess=useRef(null);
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
    const nativeTimestamps=next.items.flatMap(row=>(row.catalogs??[]).filter(catalog=>catalog.last_success_at).map(catalog=>[catalog.id,catalog.last_success_at]));
    const nativeRevision=JSON.stringify(nativeTimestamps);
    if(nativeTimestamps.length&&nativeRevision!==lastNativeCatalogSuccess.current){lastNativeCatalogSuccess.current=nativeRevision;onNativeCatalogChange?.(controller.signal);}
    const working=next.items.some(row=>row.enabled&&(!row.ready||(row.catalogs??[]).some(catalog=>catalog.selected&&['queued','running'].includes(catalog.phase))||catalogVendors.has(row.vendor)&&(!row.catalog_state||row.catalog_state==='paused'||row.catalog_state==='syncing')));
    const activeArchive=next.archive_status&&next.items.some(row=>row.enabled&&row.source_kind==='cvelist'&&row.deployment_available!==false);
    if(working||activeArchive||next.items.some(row=>row.enabled&&row.deployment_available!==false))timer=setTimeout(load,working||next.archive_status?.state==='syncing'||next.archive_status?.recovery_pending?4000:30000);
   }catch{if(!controller.signal.aborted)setError('Could not load vendor modules.');}
  }
  load();
  return ()=>{controller.abort();clearTimeout(timer);};
 },[busy,onSelectionChange,onNativeCatalogChange,path,historyRevision,productRevision]);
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
 async function requestResync(){
  if(resyncBusy)return;
  setResyncBusy(true);setResyncError(false);
  try{
   await api('/api/sources/cve-archive/resync',{method:'POST'});
   setResyncOpen(false);setData(previous=>previous?{...previous,archive_status:{...previous.archive_status,recovery_pending:true}}:previous);
   setProductRevision(value=>value+1);
   requestAnimationFrame(()=>resyncStatus.current?.focus({preventScroll:true}));
  }catch{setResyncError(true);}
  finally{setResyncBusy(false);}
 }
 const rows=data?.items.map(row=>{
  const native=row.source_kind==='native';
  const name=vendorName(row.vendor),action=row.enabled?'Pause':'Enable';
  const statusLabel=row.enabled?'Enabled':'Off';
  const status=<Tag size="sm" type={row.enabled?'blue':'gray'}>{statusLabel}</Tag>;
  const available=native?(row.vendor==='microsoft'?'MSRC':'PSIRT'):row.available==null?(row.enabled?'No index yet':'Not indexed'):row.available+(lab?'':' CVEs')+(!row.ready?' (last indexed)':'');
  const catalog=catalogOverview(row).label;
  const sync=advisorySync(row,data.archive_status,nativeHealth,msrc);
  const selectedLabel=Array.isArray(row.products)?row.selected_products===null?'All products':
   (row.selected_products?.length??0)+' of '+row.products.length+' products':null;
  const syncCell=<Stack gap={2}>{syncIndicator(sync)}<span>{available}</span>
   {row.excluded_inventory>0&&<IconIndicator kind="caution-minor" label={row.excluded_inventory+(row.excluded_inventory===1?' device uses excluded product':' devices use excluded products')}/>}
   {row.unrecognized_inventory>0&&<IconIndicator kind="caution-minor" label={row.unrecognized_inventory+(row.unrecognized_inventory===1?' device unrecognized':' devices unrecognized')}/>}
  </Stack>;
  const catalogCell=<CatalogOverview row={row} msrcStatus={sync}/>;
  const button=data.can_manage&&<Button size="sm" kind="tertiary" disabled={busy} aria-label={action+' '+name} onClick={()=>toggle(row)}>{action}</Button>;
  return {id:row.vendor,entry:row,name:compact?<div className="system-record"><strong>{name}</strong>{selectedLabel&&<span>{selectedLabel}</span>}<div>{status}</div><span>{row.retained} {native?'advisories':'CVEs'} retained</span><div>{syncCell}</div><Stack gap={2}><span>Catalog:</span>{catalogCell}</Stack>{button&&<div>{button}</div>}</div>:<Stack gap={2}><span>{name}</span>{selectedLabel&&<span>{selectedLabel}</span>}</Stack>,status,available:syncCell,retained:row.retained,catalog:catalogCell,catalogLabel:catalog,action:button,
   searchValues:[name,row.vendor,coverage(row.vendor,native)],sortValues:{name,status:statusLabel,available:sync.label,catalog:catalog}};
 });
 const download=data?.archive_status;
 const archiveState=download?(download.state==='success'&&download.parse_failures>0?
  {kind:'caution-minor',label:'Verified archive with parse failures'}:archiveStates[download.state]??notVerified):null;
 const activeArchive=download&&data.items.some(row=>row.enabled&&row.source_kind==='cvelist'&&row.deployment_available!==false);
 const pendingIndex=data?.items.filter(row=>row.source_kind==='cvelist'&&row.enabled&&row.deployment_available!==false&&!row.ready).length??0;
 return <section aria-labelledby="vendor-modules-heading"><Stack gap={3}>
   <h2 id="vendor-modules-heading">Vendor modules</h2>
   <p className="settings-section-description">{lab?"Enable the vendors you use. Pausing stops new sync cycles and retains evidence, findings and remediation history. An active native sync may finish.":"Enable the vendors and products you want to monitor. Beacon automatically imports security advisories and, where supported and enabled, synchronizes firmware releases, device models and lifecycle information."}</p>
   <p className="settings-section-description">{lab?"Available CVEs are based on the last indexed snapshot. Off modules are not indexed. Expand a row for coverage and catalog details.":"Pausing a vendor stops new sync cycles. Previously imported advisories, inventory and remediation history are retained. An active sync may finish."}</p>
   {archiveState&&<Tile aria-label="CVE archive"><Stack gap={3}>
    <h3>CVE archive</h3>
    <div role="status" ref={resyncStatus} tabIndex={-1}><Stack gap={2}>{syncIndicator(archiveState)}
     {archiveState.detail&&<p>{archiveState.detail}</p>}
     {download.recovery_pending&&<p>Full re-sync requested. Previously verified evidence is retained until a new snapshot is verified.</p>}
     {download.state==='success'&&pendingIndex>0&&<p>{pendingIndex} {pendingIndex===1?'vendor awaits':'vendors await'} indexing.</p>}
     {download.parse_failures>0&&<p>{download.parse_failures.toLocaleString('en')} CVE {download.parse_failures===1?'record could':'records could'} not be parsed across the shared archive. Their vendor scope is unknown; coverage is limited.</p>}
     {download.state==='failed'&&download.error_code&&<p>{({transport:'Could not reach the official CVE List.',integrity:'Could not verify the archive integrity.',continuity:'The verified archive history could not be continued.',capacity:'Insufficient space or archive capacity.'})[download.error_code]??'Could not verify the archive.'}</p>}
    </Stack></div>
    {download.git_commit?<dl className="record-facts">
     <div><dt>Verified Git commit</dt><dd><span title={download.git_commit} aria-label={download.git_commit}>{download.git_commit.slice(0,12)}</span></dd></div>
     <div><dt>Last successful check</dt><dd>{formatRegionalDateTime(download.last_success_at,{fallback:'Not recorded'})}</dd></div>
    </dl>:download.release_tag&&download.published_at&&<p className="settings-section-description">Last verified snapshot: {formatRegionalDateTime(download.published_at)}.</p>}
    {data.can_manage&&<div className="field-actions"><Button ref={resyncLauncher} size="sm" kind="secondary" disabled={!activeArchive||download.state==='disabled'||download.recovery_pending||resyncBusy} onClick={()=>{setResyncError(false);setResyncOpen(true);}}>Full re-sync</Button></div>}
   </Stack></Tile>}
   {resyncOpen&&<Modal open size="sm" modalHeading="Re-sync the full CVE archive" primaryButtonText="Request full re-sync" secondaryButtonText="Cancel" primaryButtonDisabled={resyncBusy} launcherButtonRef={resyncLauncher}
    onRequestClose={()=>{if(!resyncBusy){setResyncOpen(false);requestAnimationFrame(()=>resyncLauncher.current?.focus({preventScroll:true}));}}} onRequestSubmit={requestResync}>
    <Stack gap={3}><p>Beacon will fetch a fresh copy of the official shared Git cache and re-index enabled archive vendors. This can require a large network transfer and temporary disk space. Existing advisories, findings and workflow history are retained.</p>
     {resyncError&&<InlineNotification kind="error" hideCloseButton title="Could not request full re-sync."/>}
    </Stack>
   </Modal>}
   {error&&<InlineNotification kind="error" title={error} hideCloseButton/>}
   {rows?<TableView id="vendor-modules" title="Vendor modules" rows={rows}
    headers={[[ 'name','Vendor'],['status','Module'],['available','Advisory sync'],['retained',lab?'Retained CVEs':'Retained records'],['catalog','Catalog'],...(data.can_manage?[['action','Actions',false]]:[])]}
    rowHeader="name" compactQuery={compactQuery} compactColumns={['name']} compactControls={false} pageSizes={[10,25,50]}
    searchLabel="Search vendor modules" emptyMessage="No matching vendors"
    expandedLabel={row=>'Coverage for '+vendorName(row.id)} expand={row=><RowDetailPanel><Stack gap={2}>
     <p>{coverage(row.id,row.entry.source_kind==='native')}</p>
     {row.entry.deployment_available===false&&<p>This deployment does not run this source. The setting is retained for when it is available.</p>}
     {catalogVendors.has(row.id)&&row.entry.model_count!=null&&<p>{row.entry.model_count} models, {row.entry.release_count} documented releases; {row.entry.compatibility_count}{row.id==='palo_alto'?' with train compatibility':' with documented releases'}, {row.entry.lifecycle_count} with lifecycle dates{row.entry.vendor_eol_count?'; '+row.entry.vendor_eol_count+' marked EOL by vendor':''}, {row.entry.unresolved_groups}{row.id==='ubiquiti'?' models without verified releases':' unresolved model groups'}</p>}
     {row.entry.archive_missing_count>0&&<p>{row.entry.archive_missing_count.toLocaleString('en')} previously retained CVE records are unresolved (missing or conflicting in the current snapshot). Last verified evidence is retained; coverage is limited.</p>}
     {row.catalogLabel==='Refresh failed'&&<p>Last verified catalog retained if available.</p>}
     {!lab&&Array.isArray(row.entry.products)&&<ProductSelection key={row.id+row.entry.product_generation+JSON.stringify(row.entry.selected_products)} row={row.entry} canManage={data.can_manage} confirmed={savedVendor===row.id} onSaved={()=>{setSavedVendor(row.id);setProductRevision(value=>value+1);}}/>}
     {!lab&&renderDetails?.(row.entry)}
    </Stack></RowDetailPanel>}/>:
   !error&&<InlineLoading description="Loading vendor modules"/>}
  </Stack></section>;
}
