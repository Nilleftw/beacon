import React,{useEffect,useRef,useState} from 'react';
import {Button,Checkbox,InlineLoading,InlineNotification,Modal,Stack,TextInput,Toggle} from '@carbon/react';
import {api} from './live-api.mjs';
import {formatRegionalDateTime} from './display-datetime.mjs';

const path='/api/account/advisory-subscription';
const groups=[
 {id:'network',label:'Network & Security',vendors:[['fortinet','Fortinet'],['cisco','Cisco']]},
 {id:'servers',label:'Servers',vendors:[['microsoft','Windows Server']]},
];
const vendorIds=groups.flatMap(group=>group.vendors.map(([id])=>id));
const knownVendors=value=>vendorIds.filter(id=>Array.isArray(value)&&value.includes(id));
const outcomes={PENDING:'Queued',RUNNING:'Sending',ACCEPTED:'Accepted by relay',FAILED:'Failed',UNCERTAIN:'Delivery uncertain',CANCELLED:'Cancelled'};
const unavailableReasons={
 ENTRA_NOT_SUPPORTED:'This Microsoft Entra ID sign-in does not use managed Beacon app roles.',
 ENTRA_SIGN_IN:'Sign in again with an eligible Microsoft account to manage notifications.',
 ENTRA_APPROVAL:'Directory authorization synchronization is required before Microsoft accounts can subscribe.',
 ENTRA_SYNC_REQUIRED:'Check your current Microsoft account authorization before subscribing.',
 ENTRA_SYNC_PENDING:'Your account access is being checked automatically. If this persists, ask your administrator to check the directory sync configuration.',
 ENTRA_VERIFY:'Verify a mailbox for notifications. Your Microsoft sign-in address is not used automatically.',
 VERIFY_EMAIL:'Verify your recovery email in Account before enabling personal notifications.',
 NO_ADVISORY_ACCESS:'Your account does not have permission to read advisories.',
 ORIGIN_REQUIRED:'Contact your administrator to configure the HTTPS address used for unsubscribe links.',
 ADDRESS_CHANGED:'Your verified email address changed. Enable notifications again if you want to receive future advisories at this address.',
};
const reasonText=reason=>unavailableReasons[String(reason??'').toUpperCase()]??'Personal notifications are not available for this account. A verified local recovery email and permission to read advisories are required.';

function ScopeCheck({id,label,keys,selected,disabled,onToggle}) {
 const all=keys.every(key=>selected.includes(key));
 const partial=!all&&keys.some(key=>selected.includes(key));
 return <Checkbox id={'advisory-subscription-'+id} labelText={label} checked={all}
  indeterminate={partial} disabled={disabled} onChange={()=>onToggle(keys,!all)}/>;
}

export function AdvisorySubscription({onClose}) {
 const [data,setData]=useState(null),[enabled,setEnabled]=useState(false),[vendors,setVendors]=useState([]);
 const [busy,setBusy]=useState(false),[loadError,setLoadError]=useState(false),[error,setError]=useState('');
 const [attempt,retry]=useState(0),[saved,setSaved]=useState(false);
 const [email,setEmail]=useState(''),[code,setCode]=useState(''),[replace,setReplace]=useState(false);
 const pending=useRef(false);
 async function checkAccess(){
  if(pending.current)return;
  pending.current=true;setBusy(true);setError('');setSaved(false);
  try{apply(await api(path+'/sync',{method:'POST',json:{}}));}
  catch{setError('Could not request an authorization check. Sign in again and retry.');}
  finally{setBusy(false);pending.current=false;}
 }
 async function mailbox(json){
  if(pending.current)return;
  pending.current=true;setBusy(true);setError('');setSaved(false);
  try{
   apply(await api(path+'/mailbox',{method:'POST',json}));
   setCode('');setEmail('');setReplace(false);
  }catch{
   setError(json.code?'Code invalid or expired. Request a new code in this session.':'Check your email address and wait a minute before requesting another code.');
  }finally{setBusy(false);pending.current=false;}
 }
 function apply(result) {
  setData(result);setEnabled(result.enabled===true);setVendors(knownVendors(result.vendors));
 }
 useEffect(()=>{
  const controller=new AbortController();setLoadError(false);
  api(path,{signal:controller.signal}).then(result=>{
   if(!controller.signal.aborted)apply(result);
  }).catch(()=>{if(!controller.signal.aborted)setLoadError(true);});
  return()=>controller.abort();
 },[attempt]);
 useEffect(()=>{
  if(data?.reason!=='ENTRA_SYNC_PENDING'||data.enabled)return;
  const timer=setTimeout(()=>retry(n=>n+1),4000);
  return()=>clearTimeout(timer);
 },[data]);
 const changed=Boolean(data&&(enabled!==data.enabled||knownVendors(data.vendors).join(',')!==vendors.join(',')));
 const canSave=Boolean(data&&changed&&!busy&&!replace&&(!enabled||data.available&&vendors.length));
 const scopeDisabled=busy||!enabled||!data?.available;
 function toggle(keys,checked) {
  setVendors(current=>vendorIds.filter(id=>keys.includes(id)?checked:current.includes(id)));
  setSaved(false);setError('');
 }
 async function save(){
  if(!canSave||pending.current)return;
  pending.current=true;setBusy(true);setError('');setSaved(false);
  try{
   apply(await api(path,{method:'PUT',json:{enabled,vendors,...(data.entra&&enabled?{verification:data.verification}:{})}}));setSaved(true);
  }catch(e){
   setError(e?.status===403||e?.status===409?'Your account eligibility changed. Close this dialog and reopen it to check your current settings.':
    e?.status===422?'Check that you have selected at least one vendor.':'Could not save your notification settings. Try again.');
  }finally{setBusy(false);pending.current=false;}
 }
 function close(){if(!pending.current)onClose();}
 return <Modal open size="sm" modalHeading="Advisory notifications" primaryButtonText="Save" secondaryButtonText={saved?'Close':'Cancel'}
  primaryButtonDisabled={!canSave} onRequestClose={close} onRequestSubmit={save}>
  <Stack gap={4}>
   <p>Receive email about new advisories with confirmed matches for devices you can access.</p>
   {loadError?<Stack gap={3}><InlineNotification kind="error" hideCloseButton title="Unable to load your notification settings"/>
    <div><Button kind="secondary" size="md" onClick={()=>retry(x=>x+1)}>Try again</Button></div></Stack>:
    !data?<InlineLoading description="Loading notification settings…"/>:<>
    {!data.available&&<InlineNotification kind="info" lowContrast hideCloseButton title={data.reason==='ENTRA_VERIFY'?(data.pending?'Check your email':'Verify your email'):'Notifications unavailable'} subtitle={data.pending?'If mail delivery is configured, a code will arrive shortly.':reasonText(data.reason)}/>}
    {['ENTRA_SYNC_REQUIRED','ENTRA_SYNC_PENDING'].includes(data.reason)&&<>
     <div><Button kind="secondary" size="md" disabled={busy||data.reason==='ENTRA_SYNC_PENDING'} onClick={checkAccess}>Check Microsoft access</Button></div>
     {data.sync_status==='OFFLINE'&&<p>Authorization sync is not running. Ask your Beacon administrator to configure it in the server deployment.</p>}
    </>}
    {data.entra&&data.reason!=='ORIGIN_REQUIRED'&&<>
     {data.pending&&<>
      <TextInput id="advisory-code" labelText="Verification code" autoComplete="one-time-code" value={code}
       helperText="Enter the code from your email within 10 minutes using this account." disabled={busy} onChange={event=>setCode(event.target.value)}/>
      <div><Button kind="secondary" size="md" disabled={busy||!code.trim()} onClick={()=>mailbox({code:code.trim()})}>Verify email</Button></div>
     </>}
     {(data.available||data.pending)&&!replace?<div><Button kind="ghost" size="md" disabled={busy} onClick={()=>setReplace(true)}>{data.pending?'Request another code':'Change email'}</Button></div>:<>
      <TextInput id="advisory-email" labelText="Notification email" type="email" autoComplete="email" value={email}
       helperText={data.available?'Requesting a code stops delivery to your current address immediately.':'Use a mailbox only you control.'}
       disabled={busy} onChange={event=>setEmail(event.target.value)}/>
      <div><Button kind="secondary" size="md" disabled={busy||!email.trim()} onClick={()=>mailbox({email:email.trim()})}>Send code</Button></div>
     </>}
    </>}
    {data.available&&data.reason==='ADDRESS_CHANGED'&&<InlineNotification kind="warning" lowContrast hideCloseButton title="Verified email changed" subtitle={reasonText(data.reason)}/>}
    {(data.email_masked||data.reason==='VERIFY_EMAIL')&&<p className="advisory-subscription-recipient">Recipient: {data.email_masked||'No verified recovery email'}</p>}
    {(data.available||data.enabled)&&<>
    <Toggle id="advisory-subscription-enabled" labelText="Personal advisory notifications" labelA="Off" labelB="On" toggled={enabled}
     disabled={busy||(!data.available&&!enabled)} onToggle={value=>{setEnabled(value);setSaved(false);setError('');}}/>
    <fieldset className="advisory-subscription-tree">
     <legend>Vendors</legend>
     <Stack gap={2}>
      <ScopeCheck id="all" label="All" keys={vendorIds} selected={vendors} disabled={scopeDisabled} onToggle={toggle}/>
      <ul>
       {groups.map(group=><li key={group.id}>
        <Stack gap={2}>
         <ScopeCheck id={group.id} label={group.label} keys={group.vendors.map(([id])=>id)} selected={vendors} disabled={scopeDisabled} onToggle={toggle}/>
         <ul>{group.vendors.map(([id,label])=><li key={id}><Checkbox id={'advisory-subscription-'+id} labelText={label} checked={vendors.includes(id)}
          disabled={scopeDisabled} onChange={(_,event)=>toggle([id],event.checked)}/></li>)}</ul>
        </Stack>
       </li>)}
      </ul>
     </Stack>
    </fieldset>
    {enabled&&data.available&&!vendors.length&&<p role="status">Select at least one vendor to enable notifications.</p>}
    <p>Selecting All or a group selects its currently supported vendors only. Future vendors are not selected automatically.</p>
    </>}
    {(data.available||data.enabled||data.last_result)&&<p role="status">Last result: {outcomes[data.last_result?.status]??'No notifications yet'}{data.last_result&&' · '+formatRegionalDateTime(data.last_result.completed_at??data.last_result.created_at)}</p>}
    {saved&&<p role="status">Notification settings saved. No email was sent by saving.</p>}
    {error&&<InlineNotification kind="error" hideCloseButton title={error}/>}
   </>}
  </Stack>
 </Modal>;
}
