import React,{useEffect,useState} from 'react';
import {Button,ButtonSet,Column,Form,Grid,InlineLoading,InlineNotification,Stack,TextInput,Tile} from '@carbon/react';
import {api} from './live-api.mjs';
import {useCompactLayout} from './data-table.jsx';

const path='/api/settings/security';
const fields=[
 ['failed_attempts','Failed attempts',3,10,'consecutive failures'],
 ['initial_seconds','Initial lockout (seconds)',30,300,'seconds'],
 ['maximum_minutes','Maximum lockout (minutes)',1,60,'minutes'],
];

export function SecuritySettings({Page,operator}){
 const [draft,setDraft]=useState(null),[saved,setSaved]=useState(null),[status,setStatus]=useState('loading');
 useEffect(()=>{
  if(!operator)return;
  const controller=new AbortController();
  api(path,{signal:controller.signal}).then(values=>{
   if(!controller.signal.aborted){setDraft(values);setSaved(values);setStatus('ready');}
  }).catch(()=>{if(!controller.signal.aborted)setStatus('failed');});
  return()=>controller.abort();
 },[operator]);
 const busy=status==='saving';
 const changed=saved&&draft&&fields.some(([key])=>Number(draft[key])!==Number(saved[key]));
 const errors={};
 if(draft){
  for(const [key,,min,max] of fields){
   if(!/^\d+$/.test(draft[key])||draft[key]<min||draft[key]>max)errors[key]='Enter a whole number from '+min+' to '+max+'.';
  }
  if(!Object.keys(errors).length&&draft.initial_seconds>draft.maximum_minutes*60)
   errors.maximum_minutes='The maximum must be at least as long as the initial lockout.';
 }
 async function save(event){
  event.preventDefault();
  if(busy||!changed||Object.keys(errors).length)return;
  setStatus('saving');
  try{
   const json=Object.fromEntries(fields.map(([key])=>[key,Number(draft[key])]));
   const values=await api(path,{method:'PUT',json});
   setDraft(values);setSaved(values);setStatus('saved');
  }catch{setStatus('failed');}
 }
 return <Page className="settings-subpage settings-record-page" title="Security" returnLink={['#/settings','Settings']}>
  {!operator?<InlineNotification kind="error" hideCloseButton title="Only Operators can manage security settings."/>:
   <Stack gap={6}><SessionDuration/><Tile><Grid fullWidth><Column sm={4} md={8} lg={12}><Form onSubmit={save} noValidate><Stack gap={5}>
    <h2>Local sign-in</h2>
    <p>Microsoft sign-in is unaffected.</p>
    <p>After the first lockout, each further failure doubles the wait up to the maximum. Attempts during lockout do not extend it; successful sign-in clears the count.</p>
    {status==='loading'&&<InlineLoading description="Loading settings…"/>}
    {draft&&<Grid fullWidth withRowGap>{fields.map(([key,label,min,max,unit])=>
     <Column key={key} sm={4} md={8} lg={4}><TextInput key={key} id={'security-'+key} labelText={label} inputMode="numeric" value={String(draft[key])}
      disabled={busy} helperText={min+' to '+max+' '+unit} invalid={Boolean(errors[key])} invalidText={errors[key]}
      onChange={event=>{setDraft({...draft,[key]:event.target.value});setStatus('ready');}}/></Column>)}</Grid>}
    <p>Password reset required after 100 consecutive failures. Saving does not clear an existing lockout.</p>
    {status==='failed'&&<InlineNotification kind="error" lowContrast hideCloseButton title={draft?'Could not save settings. Try again.':'Could not load settings. Reload the page.'}/>}
    {status==='saved'&&<InlineNotification kind="success" lowContrast hideCloseButton title="Security settings saved."/>}
    {draft&&<div><Button type="submit" disabled={busy||!changed||Boolean(Object.keys(errors).length)}>{busy?'Saving…':'Save changes'}</Button></div>}
   </Stack></Form></Column></Grid></Tile></Stack>}
 </Page>;
}

const sessionPath='/api/settings/session-policy';
const sessionDefaults={idle_minutes:30,maximum_minutes:480};
const sessionFields=[['idle_minutes','Idle timeout (minutes)',5,60],['maximum_minutes','Maximum session duration (minutes)',15,1440]];
const policyValues=value=>Object.fromEntries(sessionFields.map(([key])=>[key,value[key]]));
function isSessionPolicy(value){
 return value&&['idle_minutes','maximum_minutes','effective_idle_minutes','effective_maximum_minutes'].every(key=>Number.isSafeInteger(value[key])&&value[key]>0)&&
  (value.deployment_maximum_minutes===null||Number.isSafeInteger(value.deployment_maximum_minutes)&&value.deployment_maximum_minutes>0);
}
function SessionDuration(){
 const compact=useCompactLayout();
 const [saved,setSaved]=useState(null),[draft,setDraft]=useState(null),[status,setStatus]=useState('loading');
 const [reload,setReload]=useState(0);
 useEffect(()=>{
  const controller=new AbortController();setStatus('loading');
  api(sessionPath,{signal:controller.signal}).then(value=>{
   if(controller.signal.aborted)return;
   if(!isSessionPolicy(value)){setStatus('load-failed');return;}
   setSaved(value);setDraft(policyValues(value));setStatus('ready');
  }).catch(()=>{if(!controller.signal.aborted)setStatus('load-failed');});
  return()=>controller.abort();
 },[reload]);
 const errors={};
 if(draft){
  for(const [key,,min,max] of sessionFields)if(!/^\d+$/.test(String(draft[key]))||Number(draft[key])<min||Number(draft[key])>max)errors[key]='Enter a whole number from '+min+' to '+max+'.';
  if(!Object.keys(errors).length&&Number(draft.idle_minutes)>Number(draft.maximum_minutes))errors.maximum_minutes='The maximum must be at least as long as the idle timeout.';
 }
 const busy=status==='saving',valid=draft&&!Object.keys(errors).length;
 const changed=saved&&draft&&sessionFields.some(([key])=>Number(draft[key])!==saved[key]);
 const cap=saved?.deployment_maximum_minutes;
 const nextMaximum=valid?Math.min(Number(draft.maximum_minutes),cap??Infinity):null;
 const nextIdle=valid?Math.min(Number(draft.idle_minutes),nextMaximum):null;
 const savedLimited=saved&&(saved.idle_minutes!==saved.effective_idle_minutes||saved.maximum_minutes!==saved.effective_maximum_minutes);
 const draftLimited=valid&&cap!=null&&(nextIdle!==Number(draft.idle_minutes)||nextMaximum!==Number(draft.maximum_minutes));
 const hostLimit=cap!=null&&(savedLimited||draftLimited);
 const otherLimits=savedLimited&&cap==null?[
  ...(saved.idle_minutes!==saved.effective_idle_minutes?['Idle timeout: '+saved.effective_idle_minutes+' minutes']:[]),
  ...(saved.maximum_minutes!==saved.effective_maximum_minutes?['Maximum session duration: '+saved.effective_maximum_minutes+' minutes']:[]),
 ].join('; '):null;
 const tightening=valid&&saved&&(nextIdle<saved.effective_idle_minutes||nextMaximum<saved.effective_maximum_minutes);
 async function save(event){
  event.preventDefault();if(!valid||busy||!changed)return;
  setStatus('saving');
  try{
   const value=await api(sessionPath,{method:'PUT',json:Object.fromEntries(sessionFields.map(([key])=>[key,Number(draft[key])]))});
   if(!isSessionPolicy(value))throw new Error('Invalid response');
   setSaved(value);setDraft(policyValues(value));setStatus('saved');
  }catch(error){setStatus(error.status===422?'invalid':'save-failed');}
 }
 const saveButton=<Button type="submit" disabled={busy||!valid||!changed}>{busy?'Saving…':'Save session duration'}</Button>;
 const resetButton=<Button kind="secondary" type="button" disabled={busy||!draft||sessionFields.every(([key])=>Number(draft[key])===sessionDefaults[key])} onClick={()=>{setDraft({...sessionDefaults});setStatus('ready');}}>Reset to defaults</Button>;
 return <Tile><Grid fullWidth><Column sm={4} md={8} lg={12}><Form onSubmit={save} noValidate aria-label="Session duration"><Stack gap={5}>
  <h2>Session duration</h2>
  <p>Mouse, keyboard or wheel activity renews the idle timeout; background polling does not. Maximum duration starts at sign-in.</p>
  {status==='loading'&&<InlineLoading description="Loading session policy…"/>}
  {status==='load-failed'&&<><InlineNotification kind="error" lowContrast hideCloseButton title="Could not load session duration."/><div><Button kind="secondary" onClick={()=>setReload(value=>value+1)}>Retry</Button></div></>}
  {draft&&status!=='load-failed'&&<>
   <Grid fullWidth withRowGap>{sessionFields.map(([key,label,min,max])=><Column key={key} sm={4} md={8} lg={6}><TextInput id={'session-'+key} labelText={label} inputMode="numeric" value={String(draft[key])} disabled={busy}
    helperText={min+' to '+max+' minutes'} invalid={Boolean(errors[key])} invalidText={errors[key]}
    onChange={event=>{setDraft(previous=>({...previous,[key]:event.target.value}));setStatus('ready');}}/></Column>)}</Grid>
   {hostLimit&&<InlineNotification kind="info" lowContrast hideCloseButton title={"Installation limits sessions to "+cap+" minutes."}/>}
   {otherLimits&&<InlineNotification kind="info" lowContrast hideCloseButton title="Session limits differ from the saved policy" subtitle={otherLimits}/>}
   <p>Shorter limits apply immediately; longer limits apply after the next sign-in.</p>
   <p>Microsoft sessions remain subject to Conditional Access and identity-provider freshness. Nonrenewable sessions cannot exceed the 30-minute role-freshness limit; renewable sessions independently check current Microsoft roles.</p>
   {tightening&&<InlineNotification kind="warning" lowContrast hideCloseButton title="Saving may sign out existing sessions" subtitle="This includes your current session if it has already exceeded the new limits."/>}
   {status==='invalid'&&<InlineNotification kind="error" lowContrast hideCloseButton title="Session policy rejected. Check both durations and try again."/>}
   {status==='save-failed'&&<InlineNotification kind="error" lowContrast hideCloseButton title="Could not save session duration. Try again."/>}
   {status==='saved'&&<InlineNotification kind="success" lowContrast hideCloseButton title="Session duration saved."/>}
   {compact?<Stack gap={3}><div>{saveButton}</div><div>{resetButton}</div></Stack>:<Grid fullWidth><Column sm={4} md={6} lg={8}><ButtonSet fluid>{saveButton}{resetButton}</ButtonSet></Column></Grid>}
  </>}
 </Stack></Form></Column></Grid></Tile>;
}
