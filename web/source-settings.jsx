import React,{useCallback,useEffect,useRef,useState} from 'react';
import {Button,Column,Form,Grid,InlineLoading,InlineNotification,Select,SelectItem,Stack,TextInput,Tile,Toggle} from '@carbon/react';
import {CveVendors} from './cvelist-vendors.jsx';
import {SourceControlRow,SourceState,SourceRunTimes} from './source-control-row.jsx';
import {api} from './live-api.mjs';
import {CiscoCheckerControl} from './cisco-checker-controls.jsx';
import {formatRegionalDateTime} from './display-datetime.mjs';
import {FortiosCatalogSync} from './fortios-catalog-sync.jsx';
import {loadFortios,loadProductReleases} from './firmware-releases.mjs';

const path='/api/kev/sync';
const label={
 not_configured:'CISA KEV sync is not configured for this installation. To set it up, ask the administrator to check the server configuration.',
 unavailable:'Beacon cannot check CISA KEV sync. If the problem persists, ask the administrator to check the sync service.',
 disabled:'Automatic sync is off.',
 running:'CISA KEV sync is running.',
 ready:'Automatic sync is on.',
 cooldown:'Automatic sync is on.',
};

function KevControl(){
 const [state,setState]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(false);
 const action=useRef(null),version=useRef(0);
 useEffect(()=>{
  const controller=new AbortController();
  const update=async()=>{
   if(action.current)return;
   const pending=version.current;
   try{
    const next=await api(path,{signal:controller.signal});
    if(!controller.signal.aborted&&pending===version.current)setState(next);
   }catch{
    if(!controller.signal.aborted&&pending===version.current)setState({phase:'unavailable'});
   }
  };
  update();
  const timer=setInterval(update,10000);
  return ()=>{controller.abort();action.current?.abort();clearInterval(timer);};
 },[]);
 async function toggle(enabled){
  if(action.current||!state?.can_manage)return;
  const controller=new AbortController();
  action.current=controller;version.current++;
  setBusy(true);setError(false);
  try{
   const next=await api(path+(enabled?'/enabled':'/disabled'),{method:'PUT',signal:controller.signal});
   if(!controller.signal.aborted)setState(next);
  }catch{
   if(!controller.signal.aborted)setError(true);
  }finally{
   version.current++;action.current=null;
   if(!controller.signal.aborted)setBusy(false);
  }
 }
 const status=<p role="status">{state?(label[state.phase]??label.unavailable):'Checking CISA KEV status…'}
  {state?.phase==='disabled'&&state.running?' The current run will finish.':''}</p>;
 const control=state?.can_manage&&<Toggle id="kev-periodic-sync" size="sm" aria-label="Automatic CISA KEV sync" labelA="Off" labelB="On"
  toggled={state.enabled===true} aria-disabled={busy||undefined} onToggle={toggle}/>;
 return <SourceControlRow compact title="CISA KEV" status={<SourceState phase={state?.phase}/>} toggle={control}
  times={state&&<SourceRunTimes unavailable={state?.phase==='unavailable'} finished={state?.last_finished_at} success={state?.last_success_at} result={state?.last_result}/>}
  feedback={error&&<InlineNotification kind="error" hideCloseButton title="Could not update CISA KEV sync."
   subtitle="Check the sync status and try again."/>}>
  <p className="settings-section-description">CISA’s Known Exploited Vulnerabilities catalog tracks CVEs with evidence of exploitation. A listing does not confirm that your devices are exposed.</p>
  {React.cloneElement(status,{role:undefined})}
  {state?.catalog_released_at?<p>Verified catalog: {formatRegionalDateTime(state.catalog_released_at)}.</p>:
   state&&<p>No verified CISA KEV catalog is available. Beacon cannot tell whether a CVE is listed.</p>}
  {state?.last_result==='failed'&&<p>Last sync failed. Any previously verified catalog remains available.</p>}
 </SourceControlRow>;
}

const releaseFamilies=[
 ['fortiswitch','FortiSwitchOS'],['fortiap','FortiAP'],['fortiap-w2','FortiAP-W2'],
 ['fortimanager','FortiManager'],['fortianalyzer','FortiAnalyzer'],
 ['forticlient-ems','FortiClient EMS'],['fortiauthenticator','FortiAuthenticator'],
 ['cisco-asa','Cisco ASA','compatibility data'],
 ['cisco-ftd','Cisco FTD','7.6 release notes and Firepower 1000 compatibility data'],
 ['cisco-ise','Cisco ISE','Published 3.1–3.5 patch histories; model compatibility not verified'],
];

export function SourceSettings({Page,useLoad,vendorName}){
 const context=useLoad(signal=>api('/api/context',{signal}),[]);
 const [selection,setSelection]=useState({}),[historyRevision,setHistoryRevision]=useState(0);
 const onSelectionChange=useCallback(items=>{
  const next=Object.fromEntries(items.map(row=>[row.vendor,row.enabled]));
  setSelection(previous=>JSON.stringify(previous)===JSON.stringify(next)?previous:next);
 },[]);
 const syncCompleted=useCallback(signal=>{
  api('/api/fortios-releases',{signal}).then(({items})=>{
   if(!signal.aborted){loadFortios(items);window.dispatchEvent(new Event('fortios-catalog-changed'));}
  }).catch(()=>{});
 },[]);
 const productsSynced=useCallback(signal=>{
  api('/api/product-releases',{signal}).then(({items})=>{
   if(!signal.aborted){loadProductReleases(items);window.dispatchEvent(new Event('fortios-catalog-changed'));}
  }).catch(()=>{});
 },[]);
 const vendorDetails=useCallback(row=>{
  if(row.vendor==='microsoft')return <ul className="settings-source-list"><MicrosoftSource key={String(row.enabled)}/></ul>;
  if(!['fortinet','cisco'].includes(row.vendor))return null;
  return <Stack gap={3}><h3>Firmware catalogs</h3>
   <p className="settings-section-description">Product selection limits catalog refresh. Existing verified catalogs are retained. Automatic sync preferences are preserved.</p>
   <ul className="settings-source-list">
    {row.vendor==='fortinet'&&<FortiosCatalogSync key={String(row.enabled)+JSON.stringify(row.selected_products)} compact onSynced={syncCompleted}/>}
    {releaseFamilies.filter(([key])=>row.vendor==='cisco'?key.startsWith('cisco-'):!key.startsWith('cisco-')).map(([key,name,evidence])=>
     <FortiosCatalogSync key={key+String(row.enabled)+JSON.stringify(row.selected_products)} compact sourceKey={key} name={name} evidence={evidence}
      path={'/api/product-releases/'+key+'/sync'} onSynced={productsSynced} manual={false}/>)}
   </ul>
  </Stack>;
 },[syncCompleted,productsSynced]);
 const modules=context.value?.vendor_modules===true;
 return <Page className="settings-subpage" title="Sources" description="Manage vendor modules, advisory enrichment and firmware catalogs. Check vendor advisory sync in System status."
  returnLink={['#/settings','Settings']}>
  <Stack gap={6}>
   {context.value?.vendor_modules&&<AdvisoryHistory onSaved={()=>setHistoryRevision(value=>value+1)}/>}
   {(context.value?.cve_list_lab||context.value?.vendor_modules)&&<CveVendors vendorName={vendorName} lab={context.value.cve_list_lab===true} onSelectionChange={onSelectionChange} historyRevision={historyRevision} renderDetails={modules?vendorDetails:undefined}/>}
   <section aria-labelledby="advisory-source-controls"><Stack gap={3}>
    <h2 id="advisory-source-controls">Advisory enrichment</h2>
    <ul className="settings-source-list"><KevControl/><CiscoCheckerControl key={String(selection.cisco)} compact/></ul>
   </Stack></section>
   {!modules&&<section aria-labelledby="vendor-source-controls"><Stack gap={3}>
    <h2 id="vendor-source-controls">Microsoft advisories</h2>
    <ul className="settings-source-list"><MicrosoftSource key={String(selection.microsoft)}/></ul>
   </Stack></section>}
   {!modules&&<section aria-labelledby="firmware-source-controls"><Stack gap={3}>
    <h2 id="firmware-source-controls">Firmware catalogs</h2>
    <p className="settings-section-description">These sources populate the catalog. They do not change firmware recorded in Inventory or upgrade devices.</p>
    <ul className="settings-source-list">
     <FortiosCatalogSync key={String(selection.fortinet)} compact onSynced={syncCompleted}/>
     {releaseFamilies.map(([key,name,evidence])=><FortiosCatalogSync key={key+String(selection[key.startsWith('cisco-')?'cisco':'fortinet'])} compact sourceKey={key} name={name} evidence={evidence}
       path={'/api/product-releases/'+key+'/sync'} onSynced={productsSynced} manual={false}/>)}
    </ul>
   </Stack></section>}
  </Stack>
 </Page>;
}

function AdvisoryHistory({onSaved}){
 const path='/api/sources/history';
 const [state,setState]=useState(null),[draft,setDraft]=useState(''),[busy,setBusy]=useState(false),[notice,setNotice]=useState('');
 useEffect(()=>{
  let active=true;
  api(path).then(result=>{
   if(active&&[1,2,3].includes(result.years)){setState(result);setDraft(String(result.years));}
   else if(active)setNotice('load-error');
  }).catch(()=>{if(active)setNotice('load-error');});
  return()=>{active=false;};
 },[]);
 async function save(event){
  event.preventDefault();
  if(busy||!state?.can_manage||draft===String(state.years))return;
  setBusy(true);setNotice('');
  try{
   const next=await api(path+'/'+draft,{method:'PUT'});
   setState(next);setDraft(String(next.years));setNotice('saved');onSaved();
  }catch{setNotice('save-error');}
  finally{setBusy(false);}
 }
 return <section aria-labelledby="advisory-history-heading"><Stack gap={3}>
  <h2 id="advisory-history-heading">Advisory history</h2>
  <Tile aria-label="Advisory history settings"><Grid fullWidth><Column sm={4} md={6} lg={8}><Form onSubmit={save}><Stack gap={3}>
   <p className="settings-section-description">Choose how far back enabled vendors import advisories. Existing evidence and work history are retained. The shared Git cache contains the whole public CVE List; the history window controls local indexing.</p>
   {state?state.can_manage?<><Select id="advisory-history-years" labelText="History window" value={draft} disabled={busy}
    helperText={'Saved history starts January 1, '+state.cutoff_year+' (UTC).'} onChange={event=>{setDraft(event.target.value);setNotice('');}}>
    <SelectItem value="1" text="Current calendar year"/>
    <SelectItem value="2" text="2 calendar years"/>
    <SelectItem value="3" text="3 calendar years"/>
   </Select>
   <div className="field-actions"><Button type="submit" size="md" disabled={busy||draft===String(state.years)}>Save history window</Button></div>
   </>:<dl className="record-facts"><div><dt>History window</dt><dd>{state.years===1?'Current calendar year':state.years+' calendar years'}</dd></div>
    <div><dt>Starts (UTC)</dt><dd>{state.cutoff_year}-01-01</dd></div></dl>:notice!=='load-error'&&<InlineLoading description="Loading history settings…"/>}
   {notice&&<InlineNotification lowContrast hideCloseButton kind={notice==='saved'?'success':'error'}
    title={notice==='saved'?'History window saved. Enabled sources apply it on their next sync.':notice==='save-error'?'Could not save the history window.':'Could not load history settings.'}/>}
  </Stack></Form></Column></Grid></Tile>
 </Stack></section>;
}

export const microsoftMonthLabel=value=>{
 const m=String(value??'').match(/^(\d{4})-([A-Za-z]{3})$/);
 const n=m&&['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'].indexOf(m[2])+1;
 return n?m[1]+'-'+String(n).padStart(2,'0'):value;
};
function MicrosoftSource(){
 const [state,setState]=useState(null),[error,setError]=useState(false),[busy,setBusy]=useState(false);
 const [month,setMonth]=useState(()=>new Date().toISOString().slice(0,7));
 useEffect(()=>{
  let timer,active=true;
  async function check(){
   try{
    const result=await api('/api/sources/msrc');
    if(active){setState(result);if(result.queued||!result.module_paused&&result.available)timer=setTimeout(check,5000);}
   }catch{if(active)setError(true);}
  }
  if(!busy)check();
  return()=>{active=false;clearTimeout(timer);};
 },[busy]);
 async function sync(){
  setBusy(true);setError(false);
  try{await api('/api/sources/msrc?month='+encodeURIComponent(month),{method:'POST'});}
  catch{setError(true);}
  finally{setBusy(false);}
 }
 const status=state?.module_paused?'Vendor module paused':state?.available===false?'Unavailable in offline mode':
  state?.queued?(state.running?'Syncing · ':'Queued · ')+microsoftMonthLabel(state.queued):
  state?.index_status==='FAILED'?'Microsoft index unavailable':
  state?.status?microsoftMonthLabel(state.month)+' · '+({COMPLETE:'Synced',FAILED:'Sync failed',INCOMPLETE:'Incomplete'}[state.status]??'Status unavailable'):state?.available?'Waiting for first sync':'Checking…';
 return <SourceControlRow compact title="Microsoft Security Response Center"
  status={<p role="status">{status}</p>}
  times={<SourceRunTimes finished={state?.finished} success={state?.success} result={state?.status==='COMPLETE'?'success':'failed'}/>}
  feedback={error&&<InlineNotification lowContrast kind="error" title="Microsoft sync unavailable" hideCloseButton/>}
  >
  <p className="settings-section-description">Enable Microsoft in Vendor modules to automatically discover Windows Server advisory revisions and import newer or missing months first. Unchanged months are not downloaded again.</p>
  {state?.index_checked&&<p>Last index check: {formatRegionalDateTime(state.index_checked)}.</p>}
  {state?.known_months>0&&<p>Verified releases: {state.confirmed_months} of {state.known_months}. Missing or changed releases leave coverage incomplete.</p>}
  {state?.can_manage&&state.available!==false&&<Stack gap={3}>
   <TextInput id="msrc-month" type="month" labelText="Release month" value={month} onChange={event=>setMonth(event.target.value)}/>
   <Button kind="secondary" size="sm" onClick={sync} disabled={busy||state.module_paused||!month||!!state.queued}>Sync month</Button>
  </Stack>}
 </SourceControlRow>;
}
