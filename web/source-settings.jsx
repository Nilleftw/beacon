import React,{useCallback,useEffect,useRef,useState} from 'react';
import {InlineNotification,Stack,Toggle} from '@carbon/react';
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
  <p>CISA’s Known Exploited Vulnerabilities catalog tracks CVEs with evidence of exploitation. A listing does not confirm that your devices are exposed.</p>
  {React.cloneElement(status,{role:undefined})}
  {state?.catalog_released_at?<p>Verified catalog: {formatRegionalDateTime(state.catalog_released_at)}.</p>:
   state&&<p>No verified CISA KEV catalog is available. Beacon cannot tell whether a CVE is listed.</p>}
  {state?.last_result==='failed'&&<p>Last sync failed. Any previously verified catalog remains available.</p>}
 </SourceControlRow>;
}

const releaseFamilies=[
 ['fortimanager','FortiManager'],['fortianalyzer','FortiAnalyzer'],
 ['forticlient-ems','FortiClient EMS'],['fortiauthenticator','FortiAuthenticator'],
 ['cisco-asa','Cisco ASA','compatibility data'],
 ['cisco-ftd','Cisco FTD','7.6 release notes and Firepower 1000 compatibility data'],
];

export function SourceSettings({Page}){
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
 return <Page className="settings-subpage" title="Sources" description="Manage sources that add context to advisories and populate firmware catalogs. Check vendor advisory sync in System status."
  returnLink={['#/settings','Settings']}>
  <Stack gap={6}>
   <section aria-labelledby="advisory-source-controls"><Stack gap={3}>
    <h2 id="advisory-source-controls">Advisory enrichment</h2>
    <ul className="settings-source-list"><KevControl/><CiscoCheckerControl compact/></ul>
   </Stack></section>
   <section aria-labelledby="firmware-source-controls"><Stack gap={3}>
    <h2 id="firmware-source-controls">Firmware catalogs</h2>
    <p>These sources populate the catalog. They do not change firmware recorded in Inventory or upgrade devices.</p>
    <ul className="settings-source-list">
     <FortiosCatalogSync compact onSynced={syncCompleted}/>
     {releaseFamilies.map(([key,name,evidence])=><FortiosCatalogSync key={key} compact sourceKey={key} name={name} evidence={evidence}
       path={'/api/product-releases/'+key+'/sync'} onSynced={productsSynced} manual={false}/>)}
    </ul>
   </Stack></section>
  </Stack>
 </Page>;
}
