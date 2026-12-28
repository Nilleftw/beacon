import React,{useEffect,useRef,useState} from 'react';
import {Button,InlineNotification,Toggle} from '@carbon/react';
import {SourceControlRow,SourceState,SourceRunTimes} from './source-control-row.jsx';
import {api} from './live-api.mjs';
import {formatRegionalDateTime} from './display-datetime.mjs';

const labels=name=>({
 not_configured:'Sync is not configured for this installation.',
 unavailable:'The '+name+' sync worker is unavailable.',
 disabled:'Automatic sync is off.',
 queued:'A '+name+' sync is queued.',
 running:name+' sync is running.',
 cooldown:'Wait five minutes between sync runs.',
 ready:name+' sync is ready.',
});

export function FortiosCatalogSync({
 onSynced,name='FortiOS',sourceKey='fortios',path='/api/fortios-releases/sync',manual=true,
 evidence='release notes',compact=false,
}){
 const title=name+' catalog sync';
 const [state,setState]=useState(null);
 const [busy,setBusy]=useState(false);
 const [error,setError]=useState(false);
 const requestVersion=useRef(0);
 const lastSuccess=useRef(null);
 const action=useRef(null);
 useEffect(()=>{
  const controller=new AbortController();
  const update=async()=>{
   const version=requestVersion.current;
   try{
    const next=await api(path,{signal:controller.signal});
    if(controller.signal.aborted||version!==requestVersion.current)return;
    const timestamp=next.last_success_at;
    if(timestamp&&timestamp!==lastSuccess.current)onSynced(controller.signal);
    lastSuccess.current=timestamp;
    setState(next);
   }catch{
    if(!controller.signal.aborted&&version===requestVersion.current)
     setState({phase:'unavailable'});
   }
  };
  update();
  const timer=setInterval(update,10000);
  return ()=>{controller.abort();action.current?.abort();clearInterval(timer);};
 },[onSynced,path]);
 const send=async(method,suffix='')=>{
  if(action.current)return;
  const controller=new AbortController();
  action.current=controller;
  requestVersion.current++;
  setBusy(true);
  setError(false);
  try{
   const next=await api(path+suffix,{method,signal:controller.signal});
   if(!controller.signal.aborted)setState(next);
  }catch{
   if(!controller.signal.aborted)setError(true);
  }finally{
   requestVersion.current++;
   action.current=null;
   if(!controller.signal.aborted)setBusy(false);
  }
 };
 const status=<p role="status">{state?.module_paused?'Vendor module paused. Source preferences are retained.':state?.product_excluded?'Product excluded. Source preferences are retained.':state?(labels(name)[state.phase]??labels(name).unavailable):'Checking sync status…'}
  {state?.phase==='disabled'&&state.running?' The current run will finish.':''}</p>;
 const control=state?.can_manage&&<Toggle id={sourceKey+'-periodic-sync'} size={compact?'sm':'md'} {...(compact?{'aria-label':'Automatic '+name+' sync'}:{labelText:'Automatic '+name+' sync'})}
  labelA="Off" labelB="On" toggled={state.enabled===true} disabled={busy||state.module_paused===true||state.product_excluded===true}
  onToggle={checked=>send('PUT',checked?'/enabled':'/disabled')}/>;
 return <SourceControlRow compact={compact} title={title} status={compact?<SourceState phase={state?.module_paused?'disabled':state?.product_excluded?'product excluded':state?.phase}/>:status} toggle={control}
  times={compact&&state&&<SourceRunTimes unavailable={state?.phase==='unavailable'} finished={state?.last_finished_at} success={state?.last_success_at} result={state?.last_result}/>}
  feedback={error&&<InlineNotification kind="error" hideCloseButton title={'Could not update '+name+' sync.'}
   subtitle="Check the sync status and try again."/>}>
  {!compact&&<p className="settings-section-description">Fetches official {name} {evidence}. Does not change installed firmware.</p>}
  {compact&&React.cloneElement(status,{role:undefined})}
  {compact&&<p className="settings-section-description">Source: official {name} {evidence}.</p>}
  {!compact&&state?.last_finished_at&&state.last_result!=='success'&&<p>Last run: {formatRegionalDateTime(state.last_finished_at)} ({state.last_result}).</p>}
  {!compact&&state?.last_success_at&&<p>Last successful sync: {formatRegionalDateTime(state.last_success_at)}.</p>}
  {state?.can_manage&&manual&&<div><Button size="sm" kind="secondary" aria-disabled={busy||state.module_paused||state.product_excluded||state.phase!=='ready'}
   onClick={()=>{if(!busy&&!state.module_paused&&!state.product_excluded&&state.phase==='ready')send('POST');}}>Sync now</Button></div>}
 </SourceControlRow>;
}
