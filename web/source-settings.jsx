import React,{useCallback,useEffect,useRef,useState} from 'react';
import {Button,InlineNotification,Stack,TextInput,Toggle} from '@carbon/react';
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
 const [selection,setSelection]=useState({});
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
 return <Page className="settings-subpage" title="Sources" description="Manage vendor modules, advisory enrichment and firmware catalogs. Check vendor advisory sync in System status."
  returnLink={['#/settings','Settings']}>
  <Stack gap={6}>
   {(context.value?.cve_list_lab||context.value?.vendor_modules)&&<CveVendors vendorName={vendorName} lab={context.value.cve_list_lab===true} onSelectionChange={onSelectionChange}/>}
   <section aria-labelledby="advisory-source-controls"><Stack gap={3}>
    <h2 id="advisory-source-controls">Advisory enrichment</h2>
    <ul className="settings-source-list"><KevControl/><CiscoCheckerControl key={String(selection.cisco)} compact/></ul>
   </Stack></section>
   <section aria-labelledby="vendor-source-controls"><Stack gap={3}>
    <h2 id="vendor-source-controls">Microsoft advisories</h2>
    <ul className="settings-source-list"><MicrosoftSource key={String(selection.microsoft)}/></ul>
   </Stack></section>
   <section aria-labelledby="firmware-source-controls"><Stack gap={3}>
    <h2 id="firmware-source-controls">Firmware catalogs</h2>
    <p className="settings-section-description">These sources populate the catalog. They do not change firmware recorded in Inventory or upgrade devices.</p>
    <ul className="settings-source-list">
     <FortiosCatalogSync key={String(selection.fortinet)} compact onSynced={syncCompleted}/>
     {releaseFamilies.map(([key,name,evidence])=><FortiosCatalogSync key={key+String(selection[key.startsWith('cisco-')?'cisco':'fortinet'])} compact sourceKey={key} name={name} evidence={evidence}
       path={'/api/product-releases/'+key+'/sync'} onSynced={productsSynced} manual={false}/>)}
    </ul>
   </Stack></section>
  </Stack>
 </Page>;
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
    if(active){setState(result);if(result.queued||result.automatic_enabled)timer=setTimeout(check,5000);}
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
 async function toggle(enabled){
  if(busy||!state?.available)return;
  setBusy(true);setError(false);
  try{
   const next=await api('/api/sources/msrc/automatic/'+(enabled?'enabled':'disabled'),{method:'PUT'});
   setState(current=>({...current,...next}));
  }catch{setError(true);}
  finally{setBusy(false);}
 }
 const status=state?.module_paused?'Vendor module paused':state?.available===false?'Unavailable in offline mode':
  state?.queued?(state.running?'Syncing · ':'Queued · ')+microsoftMonthLabel(state.queued):
  state?.index_status==='FAILED'?'Microsoft index unavailable':
  state?.status?microsoftMonthLabel(state.month)+' · '+({COMPLETE:'Synced',FAILED:'Sync failed',INCOMPLETE:'Incomplete'}[state.status]??'Status unavailable'):state?.automatic_enabled?'Automatic sync on':'No release synced';
 return <SourceControlRow compact title="Microsoft Security Response Center"
  status={<p role="status">{status}</p>}
  times={<SourceRunTimes finished={state?.finished} success={state?.success} result={state?.status==='COMPLETE'?'success':'failed'}/>}
  feedback={error&&<InlineNotification lowContrast kind="error" title="Microsoft sync unavailable" hideCloseButton/>}
  toggle={state?.can_manage&&state.available!==false&&<Toggle id="msrc-periodic-sync" size="sm" labelA="Off" labelB="On"
   aria-label="Automatic Microsoft advisory sync" toggled={state.automatic_enabled===true} disabled={state.module_paused===true} aria-disabled={busy||undefined} onToggle={toggle}/>}>
  <p className="settings-section-description">Automatically discover Windows Server advisory revisions and import newer or missing months first. Unchanged months are not downloaded again.</p>
  {state?.index_checked&&<p>Last index check: {formatRegionalDateTime(state.index_checked)}.</p>}
  {state?.known_months>0&&<p>Verified releases: {state.confirmed_months} of {state.known_months}. Missing or changed releases leave coverage incomplete.</p>}
  {state?.can_manage&&state.available!==false&&<Stack gap={3}>
   <TextInput id="msrc-month" type="month" labelText="Release month" value={month} onChange={event=>setMonth(event.target.value)}/>
   <Button kind="secondary" size="sm" onClick={sync} disabled={busy||state.module_paused||!month||!!state.queued}>Sync month</Button>
  </Stack>}
 </SourceControlRow>;
}
