import React,{useEffect,useRef,useState} from 'react';
import {Button,InlineNotification,PasswordInput,Stack,TextInput,Toggle} from '@carbon/react';
import {SourceControlRow,SourceState,SourceRunTimes} from './source-control-row.jsx';
import {api} from './live-api.mjs';
import {formatRegionalDateTime} from './display-datetime.mjs';

const path='/api/cisco-checker';
const phases={
 not_configured:'Cisco Software Checker is not configured for this installation.',
 unavailable:'No recent status from Cisco Software Checker. Check whether Beacon is offline or the checker and checker-plan services have stopped.',
 unconfigured:'Set up Cisco API credentials before enabling lookups.',
 disabled:'Authenticated lookups are off. An in-progress lookup may finish.',
 'vendor paused':'Cisco vendor module paused. Saved preferences are retained.',
 starting:'Authenticated lookups are on. Waiting for the lookup service to start.',
 'waiting for fresh assessment':'Waiting for a fresh assessment.',
 idle:'On. No lookups are pending.',
 active:'On. The lookup service completed its last pass.',
 'retry scheduled':'A retry is scheduled.',
 'invalid configuration':'The lookup service could not read its configuration.',
 deferred:'Lookups are waiting for a later run.',
};

export function CiscoCheckerControl({compact=false}){
 const [state,setState]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const [credentialsOpen,setCredentialsOpen]=useState(false),[saved,setSaved]=useState(false);
 const version=useRef(0),action=useRef(null),manageButton=useRef(null);
 useEffect(()=>{
  const controller=new AbortController();
  const update=async()=>{
   const started=version.current;
   if(action.current)return;
   try{
    const next=await api(path,{signal:controller.signal});
    if(!controller.signal.aborted&&version.current===started)setState(next);
   }catch{
    if(!controller.signal.aborted&&version.current===started)setState({phase:'unavailable'});
   }
  };
  update();
  const timer=setInterval(update,10000);
  return()=>{controller.abort();action.current?.abort();clearInterval(timer);};
 },[]);
 async function toggle(checked){
  if(action.current||!state?.can_manage||!(checked?state?.can_enable:state?.can_disable))return;
  const controller=new AbortController();
  action.current=controller;
  version.current++;
  setBusy(true);setError('');
  try{
   const next=await api(path,{method:'PUT',json:{enabled:checked},signal:controller.signal});
   if(!controller.signal.aborted)setState(next);
  }catch(e){
   if(!controller.signal.aborted)setError(e.code==='CISCO_CHECKER_UNCONFIGURED'
    ?'The Checker is unavailable or missing Cisco API credentials.'
    :'Could not update Cisco Software Checker. Try again.');
  }finally{
   version.current++;action.current=null;
   if(!controller.signal.aborted)setBusy(false);
  }
 }
 async function saveCredentials(event){
  event.preventDefault();
  if(action.current||!state?.can_manage||!state?.can_configure)return;
  const form=event.currentTarget;
  const fields=new FormData(form);
  const controller=new AbortController();
  action.current=controller;version.current++;
  setBusy(true);setError('');setSaved(false);
  try{
   const next=await api(path+'/credentials',{method:'PUT',json:{
    client_id:String(fields.get('client-id')??'').trim(),
    client_secret:String(fields.get('client-secret')??'').trim(),
   },signal:controller.signal});
   if(!controller.signal.aborted){
    setState(next);form.reset();setCredentialsOpen(false);setSaved(true);
    requestAnimationFrame(()=>manageButton.current?.focus());
   }
  }catch(e){
   if(!controller.signal.aborted){
    form.querySelector('input[type="password"]')?.focus();
    setError(e.code==='CISCO_CHECKER_INVALID_CREDENTIALS'?
     'Check the Cisco client ID and secret. Spaces are not allowed.':'Could not save Cisco API credentials.');
   }
  }finally{
   version.current++;action.current=null;
   if(!controller.signal.aborted)setBusy(false);
  }
 }
 const status=<p role="status">{state?.phase==='unconfigured'&&state.credentials_saved?'Credentials saved. Waiting for the lookup service to read them.':state?(phases[state.phase]??phases.unavailable):'Checking Cisco Software Checker status…'}
   {state?.requested&&!state.enabled?' The saved setting is on, but no lookups can run right now.':''}</p>;
 const control=state?.can_manage&&<Toggle id="cisco-checker-enabled" size={compact?"sm":"md"} {...(compact?{'aria-label':'Authenticated Cisco lookups'}:{labelText:'Authenticated Cisco lookups'})}
    labelA="Off" labelB="On" toggled={state.enabled===true}
    aria-disabled={busy||undefined} disabled={state.phase==='vendor paused'||!(state.enabled?state.can_disable:state.can_enable)}
    onToggle={toggle}/>;
 return <SourceControlRow compact={compact} title="Cisco Software Checker" status={compact?<SourceState phase={state?.phase} requested={state?.requested&&!state.enabled&&state.phase!=='unconfigured'}/>:status} toggle={control}
  times={compact&&state&&<SourceRunTimes unavailable={state?.phase==='unavailable'} lookup success={state?.last_lookup_at} successLabel="Last successful lookup" successSuffix={state?.last_lookup_confirmed===true?' (fix confirmed)':state?.last_lookup_confirmed===false?' (fix not confirmed)':''}/>}
  feedback={<>  {saved&&<InlineNotification kind="success" hideCloseButton title="Cisco API credentials saved."/>}
  {error&&<InlineNotification kind="error" hideCloseButton title={error}/>}
</>}>
  {compact&&React.cloneElement(status,{role:undefined})}
  <p className="settings-section-description">Checks Cisco for the first fixed ASA and FTD releases. Cisco API credentials are required. This is separate from public advisory sync.</p>
  {!compact&&state?.last_lookup_at&&<p>Last successful lookup: {formatRegionalDateTime(state.last_lookup_at)}
   {state.last_lookup_confirmed===true?' (fix confirmed)':state.last_lookup_confirmed===false?' (fix not confirmed)':''}.</p>}

  {state?.can_manage&&state.phase!=='vendor paused'&&state.requested&&!state.enabled&&state.can_disable&&
    <Button size="sm" kind="secondary" disabled={busy} onClick={()=>toggle(false)}>Turn off saved setting</Button>}
  {state?.can_manage&&state?.can_configure&&<>
   <div><Button ref={manageButton} kind="secondary" size="sm" disabled={busy}
    aria-expanded={credentialsOpen} aria-controls="cisco-checker-credentials"
    onClick={()=>{setSaved(false);setError('');setCredentialsOpen(open=>!open);}}>
    {state.credentials_saved?'Replace Cisco API credentials':'Configure Cisco API credentials'}
   </Button></div>
   {credentialsOpen&&<form id="cisco-checker-credentials" aria-label="Cisco API credentials" onSubmit={saveCredentials}>
    <Stack gap={4}>
     <p className="settings-section-description">Credentials cannot be viewed after saving. Saving does not turn on authenticated lookups.</p>
     <TextInput id="cisco-client-id" name="client-id" labelText="Client ID" autoComplete="off"
      required maxLength={1024} disabled={busy}/>
     <PasswordInput id="cisco-client-secret" name="client-secret" labelText="Client secret"
      autoComplete="new-password" required maxLength={1024} disabled={busy}/>
     <div><Button type="submit" size="sm" disabled={busy}>Save credentials</Button></div>
    </Stack>
   </form>}
  </>}

 </SourceControlRow>;
}
