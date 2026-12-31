import React,{useEffect,useLayoutEffect,useRef,useState} from 'react';
import {Accordion,AccordionItem,ActionableNotification,Button,Checkbox,CheckboxGroup,Column,Form,Grid,InlineLoading,InlineNotification,Layer,Link,Search,Stack,Toggle,preview__IconIndicator as IconIndicator} from '@carbon/react';
import {api} from './live-api.mjs';
import {CatalogOverview,CatalogDetails,catalogOverview,STORED_ADVISORIES,CatalogCountDefinitions} from './vendor-status.jsx';
import {RowDetailPanel,TableView,useCompactLayout} from './data-table.jsx';
import {advisorySources,directSyncHealth} from './system-views.jsx';
import {useMsrcStatus,MicrosoftReleaseDetails} from './msrc-source.jsx';
import './vendor-picker-layout.scss';

const catalogVendors=new Set(['palo_alto','ubiquiti','juniper','mikrotik','netgate','hpe']);
function coverage(vendor,native,lab=false){
 if(lab&&['hpe','mikrotik','netgate'].includes(vendor))return 'Generic version evidence only; no dedicated matcher or firmware catalog';
 if(native)return ({fortinet:"Fortinet PSIRT current and historical advisories, firmware and lifecycle catalogs",cisco:"Cisco PSIRT, software catalogs and optional authenticated Software Checker",microsoft:"Microsoft Security Response Center (Windows Server)"})[vendor];
 switch(vendor){
 case 'palo_alto':return 'PAN-OS maintenance and hotfix rules; automatic model and release catalog';
 case 'ubiquiti':return 'UniFi scoped CVE matching; official product and download catalog';
 case 'juniper':return 'Junos OS and Evolved catalog; Junos Space advisories; qualified CVEs require review';
 case 'hpe':return 'Official HPE Aruba security advisories';
 case 'mikrotik':return 'RouterOS CVE evidence with reviewed vendor corroboration and official release metadata';
 case 'netgate':return 'Netgate pfSense CE and Plus signed security advisories';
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
 if(row.deployment_available===false)return unavailable;
 if(!row.enabled)return paused;
 if(row.source_kind==='native'){
  if(row.vendor==='microsoft')return microsoftSync(msrc);
  const source=nativeHealth.find(item=>item.id===row.vendor);
  if(!source)return notVerified;
  if(source.health.label==='OK'&&source.historyHealth&&source.historyHealth.label!=='OK'){
   return {...source.historyHealth,label:'History: '+source.historyHealth.label};
  }
  return source.health;
 }
 if(row.source_kind==='direct')return directSyncHealth(row);
 if(download&&!row.ready&&['syncing','pending','paused'].includes(download.state)){
  return download.state==='paused'?archiveStates.pending:archiveStates[download.state];
 }
 return row.ready?row.archive_missing_count>0?{kind:'caution-minor',label:'Indexed with unresolved records'}:
  row.archive_parse_failures>0?{kind:'caution-minor',label:'Indexed with parse failures'}:{kind:'succeeded',label:'Indexed'}:{kind:'not-started',label:'Index pending'};
}
const syncIndicator=status=><IconIndicator kind={status.kind} label={status.label}/>;
// Supported product count is not a release/model count or a guarantee of compatibility.
// Keep unhealthy/unknown catalog states explicit in the collapsed table.
function catalogProductSummary(row){
 const summary=catalogOverview(row);
 const count=Array.isArray(row.products)?row.products.filter(product=>product.catalog===true&&['firmware','software'].includes(product.catalog_kind)).length:0;
 return count>0&&summary.status?.kind==='succeeded'?count.toLocaleString('en')+(count===1?' product':' products'):null;
}
function VendorCoverage({row,lab}){
 return <Stack gap={3} className="vendor-coverage-summary">
  <Grid fullWidth><Column sm={4} md={8} lg={16}><h3>Coverage</h3></Column></Grid>
  <Grid fullWidth withRowGap>
   <Column sm={4} md={4} lg={4}><dl><dt>{lab?'CVEs':'Advisories'}</dt><dd>{row.entry.retained==null?'Not recorded':row.retained+' stored'}</dd></dl></Column>
   <Column sm={4} md={4} lg={4}><dl><dt>{row.id==='microsoft'?'Build data':'Firmware'}</dt><dd>{row.catalogSummary}</dd></dl></Column>
   <Column sm={4} md={4} lg={8}><dl><dt>Sync</dt><dd>{syncIndicator(row.sync)}</dd></dl></Column>
  </Grid>
 </Stack>;
}
const capabilities={
 version:['','Catalog supported'],windows:['','Windows build data'],
 unknown:['?','Catalog support unknown'],advisories:['*','Advisories only'],
};
function productCapability(row,product){
 if(row.vendor==='microsoft')return 'windows';
 if(product.catalog===true)return ['firmware','software'].includes(product.catalog_kind)?'version':'unknown';
 return product.catalog===false?'advisories':'unknown';
}
// Only complete, authorized canonical counts from the server are evidence.
function productImpact(products,selection,counts){
 if(!counts||typeof counts!=='object'||Array.isArray(counts)||
    !products.every(({id})=>Object.hasOwn(counts,id)&&Number.isSafeInteger(counts[id])&&counts[id]>=0))return null;
 const affected=products.filter(p=>!selection.includes(p.id)&&counts[p.id]>0);
 return {count:affected.reduce((total,p)=>total+counts[p.id],0),ids:affected.map(p=>p.id),details:affected.map(p=>p.name+' ('+counts[p.id]+')').join(', ')};
}
const exclusionConsequence='New advisories for excluded products may not be imported. Existing findings and revisions are retained.';
function ProductSelection({row,canManage,onSaved,confirmed,vendor,unavailable=false}){
 const products=[...row.products].sort((a,b)=>a.name.localeCompare(b.name,'en'));
 const ids=products.map(p=>p.id);
 const original=row.selected_products??ids;
 const includesFuture=row.selected_products===null||Boolean(row.excluded_products?.length);
 const [future,setFuture]=useState(includesFuture),[selected,setSelected]=useState(original);
 const [busy,setBusy]=useState(false),[error,setError]=useState(false),[query,setQuery]=useState('');
 const [listSize,setListSize]=useState({width:0,height:0});
 const [currentWidth,setCurrentWidth]=useState(0);
 const listRef=useRef(null),searchRef=useRef(null),saveRef=useRef(null);
 const compact=useCompactLayout('(width < 66rem)');
 const selectionChanged=selected.length!==original.length||original.some(id=>!selected.includes(id));
 const changed=future!==includesFuture||selectionChanged;
 const savedImpact=canManage?productImpact(products,original,row.product_inventory_counts):null;
 const draftImpact=canManage?productImpact(products,selected,row.product_inventory_counts):null;
 const inventoryImpact=canManage?productImpact(products,[],row.product_inventory_counts):null;
 const inUse=new Set(inventoryImpact?.ids??[]);
 const showDraft=canManage&&selectionChanged&&!unavailable&&(!savedImpact||!draftImpact||savedImpact.details!==draftImpact.details);
 const savedCount=savedImpact?.count??row.excluded_inventory;
 const savedWarning=canManage&&savedCount>0;
 const all=selected.length===ids.length;
 const locked=busy||unavailable;
 const disabled=locked||!changed||!selected.length;
 const availableProducts=canManage?products:products.filter(p=>selected.includes(p.id));
 const needle=canManage?query.trim().toLowerCase():'';
 const filtered=Boolean(needle);
 const shown=availableProducts.filter(p=>p.name.toLowerCase().includes(needle));
 const grouped=canManage&&inventoryImpact!==null&&inUse.size>0&&inUse.size<products.length;
 const groups=grouped?[{key:'used',label:'In use',products:shown.filter(p=>inUse.has(p.id))},
  {key:'other',label:'Other products',products:shown.filter(p=>!inUse.has(p.id))}]:[{key:'all',products:shown}];
 // Preserve the naturally measured desktop list height during search.
 // A viewport resize invalidates that measurement; compact layouts avoid long blank scroll areas.
 useLayoutEffect(()=>{
  if(!listRef.current)return;
  const measure=()=>{
   const r=listRef.current?.getBoundingClientRect();if(!r)return;
   setCurrentWidth(previous=>previous===r.width?previous:r.width);
   if(!filtered)setListSize(previous=>previous.width===r.width&&previous.height===r.height?previous:{width:r.width,height:r.height});
  };
  measure();const observer=new ResizeObserver(measure);observer.observe(listRef.current);return ()=>observer.disconnect();
 },[filtered]);
 function includeInUse(){
  if(locked||!inventoryImpact||!draftImpact?.ids.length)return;
  setSelected(current=>[...new Set([...current,...inventoryImpact.ids])]);
  setQuery('');
  requestAnimationFrame(()=>{
   const saveButton=saveRef.current;
   if(saveButton&&!saveButton.disabled)saveButton.focus();
   else if(searchRef.current)searchRef.current.focus();
   else listRef.current?.focus();
  });
 }
 const types=new Set(availableProducts.map(p=>productCapability(row,p)));
 const mixed=types.size>1;
 const legend=['advisories','unknown'].filter(key=>shown.some(p=>productCapability(row,p)===key));
 async function save(event){
  event.preventDefault();
  if(disabled||!canManage)return;
  const json={products:future?null:selected};
  if(future&&!all)json.excluded_products=ids.filter(id=>!selected.includes(id));
  setBusy(true);setError(false);
  try{
   await api('/api/vendor-modules/'+row.vendor+'/products',{method:'PUT',json});
   onSaved();
  }catch{setError(true);}
  finally{setBusy(false);}
 }
 function productGrid(items){
  return <Grid fullWidth className="vendor-product-grid">{items.map(product=>{
   const [mark,description]=capabilities[productCapability(row,product)];
   const label=<><span>{product.name}</span>{mixed&&mark&&<span aria-hidden="true">{mark}</span>}</>;
   return <Column key={product.id} sm={4} md={4} lg={4}>
    {canManage?<Checkbox id={'products-'+row.vendor+'-'+product.id.replaceAll(' ','-')} labelText={label}
     aria-label={product.name+', '+description} disabled={locked} checked={selected.includes(product.id)} onChange={(_,event)=>setSelected(current=>event.checked?
      [...new Set([...current,product.id])]:current.filter(id=>id!==product.id))}/>:<span>{label}<span className="cds--visually-hidden">, {description}</span></span>}
   </Column>;
  })}</Grid>;
 }
 const key=legend.length>0&&<p className="settings-section-description">{legend.map((id,i)=>{
  const [mark,text]=capabilities[id];
  return <React.Fragment key={id}>{i>0&&', '}{mixed&&mark?mark+' '+text:text}</React.Fragment>;
 })}</p>;
 function impactNotice(){
  const impact=showDraft?draftImpact:savedImpact;
  const count=showDraft?impact?.count:savedCount;
  const details=impact?.details;
  const unknown=row.unrecognized_inventory;
  const unknownText=unknown>0?unknown+(unknown===1?' active device has an unrecognized product identity.':' active devices have unrecognized product identities.')+' Review inventory identities.':'';
  let title,subtitle,kind='warning';
  if(count>0){
   title=(showDraft?'After saving, ':'')+count+(count===1?' active device '+(showDraft?'will use':'uses')+' an excluded product':' active devices '+(showDraft?'will use':'use')+' excluded products');
   subtitle=[details&&details+'.',exclusionConsequence,unknownText].filter(Boolean).join(' ');
  }else if(showDraft&&draftImpact?.count===0&&savedWarning){
   title='Save to include products used by '+savedCount+(savedCount===1?' active device':' active devices');
   subtitle=unknownText;kind=unknown>0?'warning':'info';
  }else if(count==null&&(showDraft?selected:original).length<ids.length){
   title=showDraft?'After saving, device impact is unknown':'Device impact is unknown';
   subtitle=[savedWarning?'Current selection excludes products used by '+savedCount+(savedCount===1?' active device.':' active devices.'):'',exclusionConsequence,unknownText].filter(Boolean).join(' ');
  }else if(showDraft&&all&&savedWarning){
   title='Save to include all listed products';subtitle=unknownText;kind=unknown>0?'warning':'info';
  }else if(unknown>0){
   title=unknown+(unknown===1?' active device has an unrecognized product identity':' active devices have unrecognized product identities');
   subtitle='Product coverage cannot be confirmed. Review inventory identities.';
  }else if(inventoryImpact===null&&row.product_inventory_counts===null){
   title='Inventory counts unavailable';kind='info';
  }
  if(!title)return null;
  if(count>0&&draftImpact?.ids.length&&!locked)return <ActionableNotification className="product-impact-notification" inline lowContrast hasFocus={false} closeOnEscape={false} role="status" hideCloseButton kind={kind} title={title} subtitle={subtitle}
   actionButtonLabel="Include products in use" onActionButtonClick={includeInUse}/>;
  return <InlineNotification kind={kind} lowContrast hideCloseButton role="status" title={title} subtitle={subtitle}/>;
 }
 const needsSearch=products.length>8;
 const allControl=<Checkbox id={'products-all-'+row.vendor} labelText="Select all products"
   checked={all} indeterminate={selected.length>0&&!all} disabled={locked} onChange={()=>setSelected(all?[]:ids)}/>;
 const futureControl=<Checkbox id={'products-future-'+row.vendor} labelText="Include future products" checked={future}
   disabled={locked} onChange={(_,event)=>setFuture(event.checked)}/>;
 const summary=<span role="status" aria-label="Product selection summary" className="settings-section-description">{selected.length} of {ids.length} selected{filtered&&(' | '+shown.length+(shown.length===1?' match':' matches'))}</span>;
 return <Stack gap={3} className="vendor-product-picker">
  {!products.length?<Grid fullWidth><Column sm={4} md={8} lg={16}><Stack gap={3}><h3>Products</h3><p>Product list unavailable.</p></Stack></Column></Grid>:canManage?
   <Form aria-label={'Product selection for '+vendor} onSubmit={save}><Stack gap={3}>
    <Grid fullWidth withRowGap className="vendor-picker-heading">
     <Column sm={4} md={needsSearch?4:8} lg={needsSearch?12:16}><Stack gap={2}><h3>Products</h3>{summary}</Stack></Column>
     {needsSearch&&<Column sm={4} md={4} lg={4}><Search id={'product-search-'+row.vendor} size="md" ref={searchRef} labelText="Search products" placeholder="Search products"
      value={query} onChange={event=>setQuery(event.target.value)} onKeyDown={event=>{if(event.key==='Enter')event.preventDefault();}}/></Column>}
    </Grid>
    {needsSearch?<Grid fullWidth withRowGap className="product-selection-controls">
     <Column sm={4} md={4} lg={4}>{allControl}</Column><Column sm={4} md={4} lg={4}>{futureControl}</Column>
    </Grid>:<Grid fullWidth><Column sm={4} md={8} lg={16}><Stack orientation="horizontal" gap={4} className="product-selection-controls product-selection-controls--without-search">{allControl}{futureControl}</Stack></Column></Grid>}
    <div className="product-selection-list" ref={listRef} tabIndex={-1} style={filtered&&!compact&&currentWidth===listSize.width?{minBlockSize:listSize.height}:undefined}>
     {shown.length===0?<p>No matching products</p>:<CheckboxGroup legendText={<span className="cds--visually-hidden">Product selection for {vendor}</span>} aria-describedby="vendor-product-selection-description">
       {grouped?<Stack gap={4}>{groups.filter(g=>g.products.length>0).map(g=><CheckboxGroup key={g.key} legendText={g.label}>{productGrid(g.products)}</CheckboxGroup>)}</Stack>:productGrid(shown)}
      </CheckboxGroup>}
     {key}
    </div>
    <Grid fullWidth><Column sm={4} md={8} lg={8}><Stack gap={3}>
     {!selected.length&&<p role="alert">Select at least one product, or pause the vendor instead.</p>}
     {impactNotice()}
     {error&&<InlineNotification kind="error" hideCloseButton title="Could not save product selection."/>}
     {confirmed&&!changed&&<InlineNotification kind="success" hideCloseButton title="Product selection saved." subtitle="New sync cycles use the saved selection."/>}
    </Stack></Column></Grid>
    <Grid fullWidth><Column sm={4} md={8} lg={16}><div className="vendor-picker-save"><Button ref={saveRef} type="submit" size="md" disabled={disabled}>Save products</Button></div></Column></Grid>
   </Stack></Form>:<Stack gap={2}>
    <Grid fullWidth><Column sm={4} md={8} lg={16}><Stack gap={2}><h3>Products</h3>{summary}<p>{future?'Future products included':'Fixed selection'}</p></Stack></Column></Grid>{productGrid(shown)}{key}
   </Stack>}
 </Stack>;
}

export function CveVendors({vendorName,onSelectionChange,onNativeCatalogChange,lab=false,historyRevision=0}){
 const [data,setData]=useState(null),[loadError,setLoadError]=useState(false),[loadAttempt,retryLoad]=useState(0);
 const compactQuery='(width < 66rem)';
 const compact=useCompactLayout(compactQuery);
 const [nativeHealth,setNativeHealth]=useState([]);
 const [busy,setBusy]=useState(false),[refreshPending,setRefreshPending]=useState(false),[error,setError]=useState(''),[productRevision,setProductRevision]=useState(0),[savedVendor,setSavedVendor]=useState(null);
 const toggleRequest=useRef(false),toggleRefresh=useRef(false);
 function finishToggleRefresh(){
  if(toggleRefresh.current){toggleRefresh.current=false;toggleRequest.current=false;setRefreshPending(false);}
 }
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
    if(!Array.isArray(next?.items))throw Error('Invalid vendor response');
    setData(next);setLoadError(false);
    finishToggleRefresh();
    onSelectionChange?.(next.items);
    const checked=JSON.stringify(next.items.filter(row=>catalogVendors.has(row.vendor)).map(row=>row.catalog_success_at));
    if(checked&&checked!==lastCatalogSuccess.current){lastCatalogSuccess.current=checked;window.dispatchEvent(new Event('vendor-catalog-changed'));}
    const nativeTimestamps=next.items.flatMap(row=>(row.catalogs??[]).filter(catalog=>catalog.last_success_at).map(catalog=>[catalog.id,catalog.last_success_at]));
    const nativeRevision=JSON.stringify(nativeTimestamps);
    if(nativeTimestamps.length&&nativeRevision!==lastNativeCatalogSuccess.current){lastNativeCatalogSuccess.current=nativeRevision;onNativeCatalogChange?.(controller.signal);}
    const working=next.items.some(row=>row.enabled&&(!row.ready||(row.catalogs??[]).some(catalog=>catalog.selected&&['queued','running'].includes(catalog.phase))||catalogVendors.has(row.vendor)&&row.catalog_supported!==false&&(!row.catalog_state||row.catalog_state==='paused'||row.catalog_state==='syncing')));
    const activeArchive=next.archive_status&&next.items.some(row=>row.enabled&&row.source_kind==='cvelist'&&row.deployment_available!==false);
    if(working||activeArchive||next.items.some(row=>row.enabled&&row.deployment_available!==false))timer=setTimeout(load,working||next.archive_status?.state==='syncing'||next.archive_status?.recovery_pending?4000:30000);
   }catch{if(!controller.signal.aborted){finishToggleRefresh();setLoadError(true);timer=setTimeout(load,30000);}}
  }
  load();
  return ()=>{controller.abort();clearTimeout(timer);};
 },[busy,onSelectionChange,onNativeCatalogChange,path,historyRevision,productRevision,loadAttempt]);
 const nativeEnabled=data?.items.some(row=>row.source_kind==='native'&&row.vendor!=='microsoft'&&row.enabled&&row.deployment_available!==false);
 const microsoftRow=data?.items.find(row=>row.vendor==='microsoft');
 const msrcStatus=useMsrcStatus({active:!lab&&!!microsoftRow&&!busy,monitorKey:[microsoftRow?.enabled,microsoftRow?.deployment_available,historyRevision,productRevision].join(':')});
 const msrc=msrcStatus.error||msrcStatus.pending?null:msrcStatus.value;
 useEffect(()=>{
  if(lab||busy||!nativeEnabled)return;
  const controller=new AbortController();
  let timer;
  async function check(){
   const [context]=await Promise.allSettled([api('/api/context',{signal:controller.signal})]);
   if(controller.signal.aborted)return;
   setNativeHealth(context.status==='fulfilled'?advisorySources(context.value,[
    {key:'fortinet',name:'Fortinet',source:'PSIRT'},{key:'cisco',name:'Cisco',source:'PSIRT'},
   ]):[]);
   timer=setTimeout(check,15000);
  }
  check();
  return()=>{controller.abort();clearTimeout(timer);};
 },[lab,busy,nativeEnabled]);
 async function toggle(row,enabled){
  if(toggleRequest.current||busy||refreshPending||loadError||!data?.can_manage||row.deployment_available===false||enabled===row.enabled)return;
  toggleRequest.current=true;setBusy(true);setError('');
  try{
   await api(path+'/'+row.vendor+'/'+(enabled?'enabled':'disabled'),{method:'PUT'});
   // Retain the last verified state until the authoritative module list is reloaded.
   toggleRefresh.current=true;setRefreshPending(true);
  }catch{toggleRequest.current=false;setError('Could not change the vendor selection.');}
  finally{setBusy(false);}
 }
 const rows=data?.items.map(row=>{
  const native=row.source_kind==='native',direct=row.source_kind==='direct';
  const name=vendorName(row.vendor),syncName='Automatic sync for '+name;
  const available=direct?(row.vendor==='hpe'?'Official CSAF':'Signed security advisories'):native?(row.vendor==='microsoft'?'MSRC':'PSIRT'):row.available==null?(row.enabled?'No index yet':'Not indexed'):row.available+(lab?'':' CVEs')+(!row.ready?' (last indexed)':'');
  const catalog=catalogOverview(row).label;
  const productCatalogLabel=lab?null:catalogProductSummary(row);
  const sync=advisorySync(row,data.archive_status,nativeHealth,msrc);
  const selectedLabel=Array.isArray(row.products)?row.selected_products===null?'All products':
   (row.selected_products?.length??0)+' of '+row.products.length+' products':null;
  const syncCell=<Stack gap={2}>{syncIndicator(sync)}{(lab||!Array.isArray(row.products))&&<span>{available}</span>}
   {data.can_manage&&row.excluded_inventory>0&&<span className="vendor-product-impact-summary"><IconIndicator kind="caution-minor" label={row.excluded_inventory+(row.excluded_inventory===1?' device uses excluded product':' devices use excluded products')}/></span>}
   {data.can_manage&&row.unrecognized_inventory>0&&<span className="vendor-product-impact-summary"><IconIndicator kind="caution-minor" label={row.unrecognized_inventory+(row.unrecognized_inventory===1?' device unrecognized':' devices unrecognized')}/></span>}
  </Stack>;
  const catalogCell=productCatalogLabel?<span>{productCatalogLabel}</span>:<CatalogOverview row={row} />;
  const control=data.can_manage?<Toggle id={'vendor-automatic-'+row.vendor} size="sm"
    aria-label={syncName} labelA="Off" labelB="On" toggled={row.enabled===true}
    disabled={row.deployment_available===false||loadError} aria-disabled={busy||refreshPending||undefined}
    onToggle={value=>toggle(row,value)}/>:<span>{row.enabled?'On':'Off'}</span>;
  const retained=row.retained?.toLocaleString('en')??'—';
  return {id:row.vendor,entry:row,sync,sourceLabel:available,catalogSummary:productCatalogLabel??catalog,productCatalogLabel,name:compact?<div className="system-record"><strong>{name}</strong>{lab&&selectedLabel&&<span>{selectedLabel}</span>}
    <dl className="record-facts"><div><dt>{lab?'Retained CVEs':STORED_ADVISORIES}</dt><dd>{retained}</dd></div>
     <div><dt>Catalog</dt><dd>{catalogCell}</dd></div><div><dt>Status</dt><dd>{syncCell}</dd></div><div><dt>Enabled</dt><dd>{control}</dd></div></dl></div>:<span>{name}</span>,available:syncCell,retained,catalog:catalogCell,catalogLabel:catalog,automatic:control,
   searchValues:[name,row.vendor,coverage(row.vendor,native,lab)],sortValues:{name,available:sync.label,retained:row.retained,catalog:productCatalogLabel??catalog}};
 });
 const download=data?.archive_status;
 const archiveState=download?(download.state==='success'&&download.parse_failures>0?
  {kind:'caution-minor',label:'Verified archive with parse failures'}:archiveStates[download.state]??notVerified):null;
 const pendingIndex=data?.items.filter(row=>row.source_kind==='cvelist'&&row.enabled&&row.deployment_available!==false&&!row.ready).length??0;
 return <Stack gap={6}>
   {archiveState&&<section aria-label="CVE archive"><Stack gap={3}>
    {download.parse_failures>0&&<InlineNotification lowContrast kind="warning" hideCloseButton
     title={'CVE archive: '+download.parse_failures.toLocaleString('en')+' '+(download.parse_failures===1?'record could':'records could')+' not be parsed'}
     subtitle="Vendor scope unknown; coverage is limited."/>}
    {download.state==='failed'&&<InlineNotification lowContrast kind="error" hideCloseButton title={archiveState.label}
     subtitle={(({transport:'Could not reach the official CVE List.',integrity:'Could not verify the archive integrity.',continuity:'The verified archive history could not be continued.',capacity:'Insufficient space or archive capacity.'})[download.error_code]??'Could not verify the archive.')+' Previously verified evidence is retained.'}/>}
    {!['success','failed'].includes(download.state)&&<div role="status">{syncIndicator(archiveState)}</div>}
    {download.recovery_pending&&<p role="status">Full re-sync requested. Previously verified evidence is retained.</p>}
    {download.state==='success'&&pendingIndex>0&&<p>{pendingIndex} {pendingIndex===1?'vendor awaits':'vendors await'} indexing.</p>}
    <div><Link href="#/system/sources/cvelist">View archive status</Link></div>
   </Stack></section>}
 <section aria-labelledby="vendor-modules-heading"><Stack gap={3}>
   <h2 id="vendor-modules-heading">Vendors</h2>
   <p className="settings-section-description">Pausing stops new sync cycles and retains advisories, inventory and work history. An active sync may finish.</p>
   {lab&&<p className="settings-section-description">Available CVEs are based on the last indexed snapshot. Off modules are not indexed.</p>}
   {!lab&&data?.items.some(row=>Array.isArray(row.products))&&<p id="vendor-product-selection-description" className="settings-section-description">Imports include advisories matching any selected product; available catalogs follow the selection. Unclear scope and retained evidence remain evaluated.</p>}
   {loadError&&<Stack gap={3}><InlineNotification kind="error" lowContrast title="Could not load vendors." subtitle={data?'Showing last loaded vendor settings. Refresh before making changes.':undefined} hideCloseButton/>
    <div><Button kind="secondary" size="sm" onClick={()=>retryLoad(value=>value+1)}>Retry</Button></div></Stack>}
   {error&&<InlineNotification kind="error" title={error} hideCloseButton/>}
   {rows?<TableView id="vendor-modules" title="Vendors" rows={rows}
    headers={[[ 'name','Vendor'],['retained',lab?'Retained CVEs':STORED_ADVISORIES],['catalog','Catalog'],['available','Status'],['automatic','Enabled',false]]}
    toolbarHeader={!lab?<CatalogCountDefinitions productCount/>:undefined}
    rowHeader="name" compactQuery={compactQuery} compactColumns={['name']} compactControls={false} pageSizes={[10,25,50]}
    searchLabel="Search vendors" emptyMessage="No matching vendors"
    expandedLabel={row=>'Coverage for '+vendorName(row.id)} expand={row=><RowDetailPanel><Layer><Stack gap={5}>
     <VendorCoverage row={row} lab={lab}/>
     {!lab&&Array.isArray(row.entry.products)&&<ProductSelection key={row.id+row.entry.product_generation+JSON.stringify(row.entry.selected_products)} row={row.entry} canManage={data.can_manage} vendor={vendorName(row.id)} unavailable={loadError} confirmed={savedVendor===row.id} onSaved={()=>{setSavedVendor(row.id);setProductRevision(value=>value+1);}}/>}
     {row.id==='microsoft'&&!lab&&<Grid fullWidth><Column sm={4} md={8} lg={16}><MicrosoftReleaseDetails status={msrcStatus}/></Column></Grid>}
     {(row.id!=='microsoft'||lab)&&<Grid fullWidth><Column sm={4} md={8} lg={16}><Accordion size="sm"><AccordionItem title="Coverage details"><Stack gap={3}>
      <dl className="record-facts"><div><dt>Advisory source</dt><dd>{row.sourceLabel}</dd></div>{row.productCatalogLabel&&<div><dt>Catalog</dt><dd><CatalogOverview row={row.entry}/></dd></div>}</dl>
      {(lab||['palo_alto','juniper','mikrotik','ubiquiti'].includes(row.id))&&<p>{row.id==='ubiquiti'&&!lab?'Official product and download catalog.':coverage(row.id,row.entry.source_kind==='native',lab)}</p>}
      <CatalogDetails row={row.entry} showRecords={false} summaryCountsVisible productSelectionVisible={!lab&&Array.isArray(row.entry.products)}/>
      {row.entry.archive_missing_count>0&&<p>{row.entry.archive_missing_count.toLocaleString('en')} previously retained CVE records are unresolved (missing or conflicting in the current snapshot). Last verified evidence is retained.</p>}
     </Stack></AccordionItem></Accordion></Column></Grid>}
    </Stack></Layer></RowDetailPanel>}/>:
   !loadError&&<InlineLoading description="Loading vendors"/>}
  </Stack></section></Stack>;
}
