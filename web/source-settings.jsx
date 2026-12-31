import React,{useCallback,useEffect,useRef,useState} from 'react';
import {Button,Column,Form,Grid,InlineLoading,InlineNotification,Link,Select,SelectItem,Stack,Toggle} from '@carbon/react';
import {CveVendors} from './cvelist-vendors.jsx';
import {SourceControlRow,SourceState,SourceRunTimes} from './source-control-row.jsx';
import {api} from './live-api.mjs';
import {CiscoCheckerControl} from './cisco-checker-controls.jsx';
import {formatRegionalDateTime} from './display-datetime.mjs';
import {loadFortios,loadProductReleases} from './firmware-releases.mjs';
import {LegacyMicrosoftSource} from './msrc-source.jsx';
export {microsoftMonthLabel} from './msrc-source.jsx';

const path='/api/kev/sync';
const label={
 not_configured:'CISA KEV sync is not configured for this installation. Ask the administrator to check the server configuration.',
 unavailable:'Could not check CISA KEV sync. Ask the administrator to check the sync service if this persists.',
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
 const detail=state&&(label[state.phase]??(state.phase==='disabled'&&state.running?'The current run will finish.':!state.can_manage&&typeof state.enabled==='boolean'?'Automatic sync is '+(state.enabled?'on.':'off.'):null));
 const control=state?.can_manage&&<Toggle id="kev-periodic-sync" size="sm" aria-label="Automatic CISA KEV sync" labelA="Off" labelB="On"
  toggled={state.enabled===true} aria-disabled={busy||undefined} onToggle={toggle}/>;
 return <SourceControlRow compact title="CISA KEV" status={<SourceState phase={state?.phase}/>} toggle={control}
  times={state&&<SourceRunTimes unavailable={state?.phase==='unavailable'} finished={state?.last_finished_at} success={state?.last_success_at} result={state?.last_result}/>}
  feedback={error&&<InlineNotification kind="error" hideCloseButton title="Could not update CISA KEV sync."
   subtitle="Check the sync status and try again."/>}>
  <p className="settings-section-description">CISA KEV lists CVEs with evidence of exploitation, not confirmed device exposure.</p>
  {detail&&<p>{detail}</p>}
  {state?.catalog_released_at?<p>Verified catalog: {formatRegionalDateTime(state.catalog_released_at)}.</p>:
   state&&<p>No verified CISA KEV catalog is available. Beacon cannot tell whether a CVE is listed.</p>}
  {state?.last_result==='failed'&&<p>Last sync failed. Any previously verified catalog remains available.</p>}
 </SourceControlRow>;
}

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
 const nativeCatalogChanged=useCallback(signal=>{syncCompleted(signal);productsSynced(signal);},[syncCompleted,productsSynced]);
 const modules=context.value?.vendor_modules===true;
 return <Page className="settings-subpage" title="Sources" description={<>Detailed sync and catalog status in <Link href="#/system">System status</Link>.</>}
  returnLink={['#/settings','Settings']}>
  <Stack gap={6}>
   {context.error?<Stack gap={3}>
    <InlineNotification kind="error" lowContrast hideCloseButton title="Could not load source settings."/>
    <div><Button kind="secondary" size="sm" onClick={context.retry}>Retry</Button></div>
   </Stack>:!context.value?<InlineLoading description="Loading source settings…"/>:<>
   {context.value?.vendor_modules&&<AdvisoryHistory onSaved={()=>setHistoryRevision(value=>value+1)}/>}
   {(context.value?.cve_list_lab||context.value?.vendor_modules)&&<CveVendors vendorName={vendorName} lab={context.value.cve_list_lab===true} onSelectionChange={onSelectionChange} onNativeCatalogChange={nativeCatalogChanged} historyRevision={historyRevision}/>}
   <section aria-labelledby="advisory-source-controls"><Stack gap={3}>
    <h2 id="advisory-source-controls">Advisory enrichment</h2>
    <ul className="settings-source-list"><KevControl/><CiscoCheckerControl key={String(selection.cisco)} compact/></ul>
   </Stack></section>
   {!modules&&<section aria-labelledby="vendor-source-controls"><Stack gap={3}>
    <h2 id="vendor-source-controls">Microsoft advisories</h2>
    <ul className="settings-source-list"><LegacyMicrosoftSource key={String(selection.microsoft)}/></ul>
   </Stack></section>}
   </>}
  </Stack>
 </Page>;
}

function AdvisoryHistory({onSaved}){
 const path='/api/sources/history';
 const [state,setState]=useState(null),[draft,setDraft]=useState(''),[busy,setBusy]=useState(false),[notice,setNotice]=useState(''),[loadAttempt,retryLoad]=useState(0);
 useEffect(()=>{
  let active=true;
  api(path).then(result=>{
   if(active&&[1,2,3].includes(result.years)){setState(result);setDraft(String(result.years));setNotice('');}
   else if(active)setNotice('load-error');
  }).catch(()=>{if(active)setNotice('load-error');});
  return()=>{active=false;};
 },[loadAttempt]);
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
  <Form aria-label="Advisory history settings" onSubmit={save}><Stack gap={3}>
   {state?<Grid fullWidth withRowGap className="advisory-history-fields">
    <Column sm={4} md={3} lg={4}>{state.can_manage?<Select id="advisory-history-years" labelText="Calendar years" size="md" inline aria-describedby="advisory-history-cutoff" value={draft} disabled={busy}
     onChange={event=>{setDraft(event.target.value);setNotice('');}}>
     <SelectItem value="1" text="1"/><SelectItem value="2" text="2"/><SelectItem value="3" text="3"/>
    </Select>:<dl className="record-facts"><div><dt>Calendar years</dt><dd>{state.years}</dd></div></dl>}</Column>
    <Column sm={4} md={3} lg={4}><dl className="record-facts"><div><dt>{draft!==String(state.years)?'Saved history starts (UTC)':'History starts (UTC)'}</dt><dd id="advisory-history-cutoff">{state.cutoff_year}-01-01</dd></div></dl></Column>
    {state.can_manage&&<Column sm={4} md={2} lg={4}><Button type="submit" size="md" disabled={busy||draft===String(state.years)}>Save history</Button></Column>}
   </Grid>:notice!=='load-error'&&<InlineLoading description="Loading history settings…"/>}
   <p className="settings-section-description">Includes the current calendar year. Existing advisories and work history are retained.</p>
   {notice&&<InlineNotification lowContrast hideCloseButton kind={notice==='saved'?'success':'error'}
    title={notice==='saved'?'History window saved. Enabled sources apply it on their next sync.':notice==='save-error'?'Could not save the history window.':'Could not load history settings.'}/>}
   {notice==='load-error'&&<div><Button kind="secondary" size="sm" onClick={()=>{setNotice('');retryLoad(value=>value+1);}}>Retry</Button></div>}
  </Stack></Form>
 </Stack></section>;
}
