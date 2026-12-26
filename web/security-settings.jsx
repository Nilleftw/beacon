import React,{useEffect,useState} from 'react';
import {Button,Column,Form,Grid,InlineLoading,InlineNotification,Stack,TextInput,Tile} from '@carbon/react';
import {api} from './live-api.mjs';

const path='/api/settings/security';
const fields=[
 ['failed_attempts','Failed attempts',3,10,'consecutive failures'],
 ['initial_seconds','Initial lockout (seconds)',30,300,'seconds'],
 ['maximum_minutes','Maximum lockout (minutes)',1,60,'minutes'],
];

export function SecuritySettings({Page,operator}){
 const [draft,setDraft]=useState(null),[status,setStatus]=useState('loading');
 useEffect(()=>{
  if(!operator)return;
  const controller=new AbortController();
  api(path,{signal:controller.signal}).then(values=>{
   if(!controller.signal.aborted){setDraft(values);setStatus('ready');}
  }).catch(()=>{if(!controller.signal.aborted)setStatus('failed');});
  return()=>controller.abort();
 },[operator]);
 const busy=status==='saving';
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
  if(busy||Object.keys(errors).length)return;
  setStatus('saving');
  try{
   const json=Object.fromEntries(fields.map(([key])=>[key,Number(draft[key])]));
   setDraft(await api(path,{method:'PUT',json}));setStatus('saved');
  }catch{setStatus('failed');}
 }
 return <Page title="Security" description="Protect local passwords across all workspaces. Microsoft sign-in is unaffected." returnLink={['#/settings','Settings']}>
  {!operator?<InlineNotification kind="error" hideCloseButton title="Only Operators can manage security settings."/>:
   <Tile><Grid fullWidth><Column sm={4} md={6} lg={8}><Form onSubmit={save} noValidate><Stack gap={5}>
    <h2>Local sign-in</h2>
    <p>After the first lockout, each failed attempt doubles the wait up to the maximum. Attempts during a lockout do not extend it. A successful sign-in clears the count.</p>
    {status==='loading'&&<InlineLoading description="Loading settings…"/>}
    {draft&&fields.map(([key,label,min,max,unit])=>
     <TextInput key={key} id={'security-'+key} labelText={label} inputMode="numeric" value={String(draft[key])}
      disabled={busy} helperText={min+' to '+max+' '+unit} invalid={Boolean(errors[key])} invalidText={errors[key]}
      onChange={event=>{setDraft({...draft,[key]:event.target.value});setStatus('ready');}}/>)}
    <p>After 100 consecutive failures, the password must be reset. Changing these settings does not clear an existing lockout.</p>
    {status==='failed'&&<InlineNotification kind="error" lowContrast hideCloseButton title={draft?'Could not save settings. Try again.':'Could not load settings. Reload the page.'}/>}
    {status==='saved'&&<InlineNotification kind="success" lowContrast hideCloseButton title="Security settings saved."/>}
    {draft&&<div><Button type="submit" disabled={busy||Boolean(Object.keys(errors).length)}>{busy?'Saving…':'Save changes'}</Button></div>}
   </Stack></Form></Column></Grid></Tile>}
 </Page>;
}
