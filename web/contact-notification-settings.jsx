import React,{useEffect,useRef,useState} from 'react';
import {Button,Checkbox,InlineLoading,InlineNotification,Modal,OverflowMenuItem,Stack,TextInput} from '@carbon/react';
import {Add} from '@carbon/react/icons';
import {RowOverflowMenu,TableView,useCompactLayout} from './data-table.jsx';
import {api} from './live-api.mjs';
import {formatRegionalDateTime} from './display-datetime.mjs';

const path='/api/settings/notification-contacts';
const blank={name:'',role:'',email:'',critical:true,high:false,kev:true};
const outcomes={PENDING:'Queued',RUNNING:'Sending',ACCEPTED:'Accepted by relay',FAILED:'Failed',UNCERTAIN:'Delivery uncertain',CANCELLED:'Cancelled'};
const actions={add:'Add contact',edit:'Edit contact',verify:'Request confirmation',cancel:'Cancel confirmation',enable:'Enable notifications',disable:'Disable notifications',remove:'Remove contact'};
const confirmationLabels={PENDING:'Confirmation queued',RUNNING:'Sending confirmation',ACCEPTED:'Confirmation requested',FAILED:'Confirmation failed',UNCERTAIN:'Confirmation delivery uncertain',CANCELLED:'Confirmation cancelled',EXPIRED:'Confirmation expired'};
const confirmationStatus=row=>row.verified?'Confirmed':confirmationLabels[String(row.verification_status).toUpperCase()]??'Not confirmed';
const waitingConfirmation=row=>!row.verified&&['PENDING','RUNNING','ACCEPTED','UNCERTAIN'].includes(row.verification_status);
const subscriptionStatus=row=>row.enabled&&row.verified?'Enabled':'Disabled';
const priorityLabel=row=>[row.critical&&'Critical',row.high&&'High',row.kev&&'CISA KEV'].filter(Boolean).join(', ')||'—';
function ContactActions({row,compact,onOpen,canVerify}) {
 const trigger=useRef(null);
 return <RowOverflowMenu ref={trigger} aria-label={'Actions for '+row.name} iconDescription={'Actions for '+row.name} size={compact?'md':'sm'}>
  <OverflowMenuItem itemText={actions.edit} onClick={()=>onOpen('edit',row,trigger.current)}/>
  {!row.verified&&!['PENDING','RUNNING'].includes(row.verification_status)&&<OverflowMenuItem itemText={actions.verify} disabled={!canVerify} onClick={()=>onOpen('verify',row,trigger.current)}/>}
  {waitingConfirmation(row)&&<OverflowMenuItem itemText={actions.cancel} onClick={()=>onOpen('cancel',row,trigger.current)}/>}
  {row.enabled?<OverflowMenuItem itemText={actions.disable} onClick={()=>onOpen('disable',row,trigger.current)}/>:row.verified&&
   <OverflowMenuItem itemText={actions.enable} onClick={()=>onOpen('enable',row,trigger.current)}/>}
  <OverflowMenuItem itemText={actions.remove} hasDivider isDelete onClick={()=>onOpen('remove',row,trigger.current)}/>
 </RowOverflowMenu>;
}

export function ContactNotificationSettings({customer,smtpEnabled,workerReady,onModalStateChange}) {
 const compact=useCompactLayout();
 const [rows,setRows]=useState(null),[loadError,setLoadError]=useState(false),[reload,retry]=useState(0),[stale,setStale]=useState(false);
 const [dialog,setDialog]=useState(null),[form,setForm]=useState(blank),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
 const pending=useRef(false),launcher=useRef(null),addButton=useRef(null),formRef=useRef(null);
 const target=dialog?.row;
 const editing=dialog?.action==='edit',adding=dialog?.action==='add',isForm=editing||adding;
 const url=(suffix='')=>path+suffix+'?workspace_id='+encodeURIComponent(customer);
 const canVerify=smtpEnabled!==false&&workerReady!==false;
 const valid=Boolean(form.name.trim()&&(editing||form.email.trim())&&(form.critical||form.high||form.kev));
 useEffect(()=>{
  const controller=new AbortController();setLoadError(false);setStale(false);
  api(url(),{signal:controller.signal}).then(result=>{
   if(!controller.signal.aborted){
    if(!Array.isArray(result.items)){setLoadError(true);return;}
    setRows(result.items);
   }
  }).catch(()=>{if(!controller.signal.aborted)setLoadError(true);});
  return()=>controller.abort();
 },[customer,reload]);
 // Quietly refresh only when a contact may have new delivery/consent state.
 // Never replace an open dialog's draft or reset the table while waiting.
 const polling=Boolean(rows?.some(row=>row.enabled||waitingConfirmation(row)||['PENDING','RUNNING'].includes(row.last_result?.status)));
 useEffect(()=>{
  if(!polling||dialog||loadError)return;
  const controller=new AbortController();let inFlight=false;
  const timer=setInterval(async()=>{
   if(inFlight||document.visibilityState!=='visible')return;
   inFlight=true;
   try{
    const result=await api(url(),{signal:controller.signal});
    if(!controller.signal.aborted){
     if(!Array.isArray(result.items)){setStale(true);return;}
     setRows(previous=>JSON.stringify(previous)===JSON.stringify(result.items)?previous:result.items);
     setStale(false);
    }
   }catch{if(!controller.signal.aborted)setStale(true);}
   finally{inFlight=false;}
  },10000);
  return()=>{clearInterval(timer);controller.abort();};
 },[customer,polling,dialog,loadError]);
 function open(action,row,element){
  launcher.current=element;setError('');setNotice('');
  setForm(row?{name:row.name,role:row.role??'',email:'',critical:row.critical,high:row.high??false,kev:row.kev}:blank);
  setDialog({action,row});onModalStateChange?.(true);
 }
 function close(force=false){
  if(pending.current&&!force)return;
  setDialog(null);setForm(blank);setError('');onModalStateChange?.(false);
  requestAnimationFrame(()=>{const element=launcher.current;if(element?.isConnected)element.focus({preventScroll:true});else addButton.current?.focus({preventScroll:true});});
 }
 const update=(field,value)=>setForm(current=>({...current,[field]:value}));
 async function submit(event){
  event?.preventDefault();
  if(!dialog||pending.current||(isForm&&!valid)||(adding&&!canVerify))return;
  pending.current=true;setBusy(true);setError('');
  const {action,row}=dialog;
  try{
   const addingHigh=editing&&form.high&&!row.high;
   const body={name:form.name.trim(),role:form.role.trim(),critical:form.critical,high:form.high,kev:form.kev};
   if(adding)await api(url(),{method:'POST',json:{...body,email:form.email.trim()}});
   else if(editing||action==='enable'){
    const changedAddress=editing&&Boolean(form.email.trim());
    await api(url('/'+encodeURIComponent(row.id)),{method:'PUT',json:{...body,enabled:!changedAddress&&!addingHigh&&(action==='enable'||row.enabled),...(changedAddress?{email:form.email.trim()}:{})}});
   }else if(action==='remove')await api(url('/'+encodeURIComponent(row.id)),{method:'DELETE'});
   else await api(url('/'+encodeURIComponent(row.id)+'/'+(action==='cancel'?'disable':action)),{method:'POST'});
   setNotice(addingHigh?'Contact saved. Request confirmation for High severity.':({add:'Contact added. Confirmation email queued.',edit:'Contact saved. No email was sent.',verify:'Confirmation email requested.',cancel:'Confirmation cancelled.',enable:'Notifications enabled for this contact.',disable:'Notifications disabled for this contact.',remove:'Contact removed.'})[action]);
   if(action==='remove')launcher.current=addButton.current;
   close(true);retry(value=>value+1);
  }catch(e){
   setError(e?.code==='SMTP_ENABLE_FIRST'?'Enable SMTP delivery in Settings before requesting confirmation.':e?.code==='SMTP_WORKER_UNAVAILABLE'?'The SMTP service is unavailable. Try again when it is ready.':e?.code==='NOTIFICATION_ORIGIN_REQUIRED'?'Ask the administrator to configure Beacon’s public HTTPS address.':e?.status===409?'The contact changed or is no longer eligible. Close this dialog and refresh the contact list.':
    e?.status===422?'Check the contact details and notification priorities.':
    e?.status===429?'Please wait before requesting another confirmation.':'The request could not be completed. Try again.');
  }finally{setBusy(false);pending.current=false;}
 }
 const tableRows=(rows??[]).map(row=>{
  const verification=confirmationStatus(row),subscription=subscriptionStatus(row),priority=priorityLabel(row);
  const last=row.last_result;
  const lastResult=last?[
   outcomes[String(last.status).toUpperCase()]??'Status unavailable',
   formatRegionalDateTime(last.completed_at??last.created_at),
  ].join(' · '):'—';
  const action=<ContactActions row={row} compact={compact} onOpen={open} canVerify={canVerify}/>;
  return {...row,role:row.role||'—',verification,subscription,priority,lastResult,action,
   sortValues:{name:row.name},searchValues:[row.name,row.role,row.email_masked,verification,subscription,priority,lastResult],
   name:compact?<div className="managed-account-compact"><Stack gap={2}>
     <strong>{row.name}</strong>{row.role&&<span>{row.role}</span>}<span>{row.email_masked}</span>
     <span>{verification} · {subscription}</span><span>{priority}</span>{last&&<small>{lastResult}</small>}
    </Stack>{action}</div>:row.name};
 });
 const explanation={
  verify:'Request an email containing a confirmation link for this contact. No vulnerability details will be sent until the address is confirmed and notifications are enabled.',
  cancel:'Cancel the current confirmation link. Notifications will remain disabled.',
  enable:'Enable future vulnerability notifications for this confirmed address. Existing findings will not be sent.',
  disable:'Stop future vulnerability notifications for this contact.',
  remove:'Remove this contact and stop future vulnerability notifications. This action cannot be undone.',
 }[dialog?.action];
 return <section aria-label="External customer contacts"><Stack gap={4}>
  <h2>External customer contacts</h2>
  <p className="settings-section-description">These contacts belong only to the selected customer. They do not have Beacon accounts or workspace access. Adding a contact queues a confirmation email. Editing a contact does not send email.</p>
  <p className="settings-section-description">Confirmation is required before enabling notifications. Messages include the customer name, CVE IDs and match counts. They never include hostnames or IP addresses.</p>
  {notice&&<p role="status">{notice}</p>}
  {stale&&<p role="status">Status refresh is unavailable. The last known contact status is shown.</p>}
  {loadError?<InlineNotification hideCloseButton kind="error" title="Unable to load external contacts." subtitle="Refresh to try again."/>:rows===null?
   <InlineLoading description="Loading external contacts…"/>:
   <TableView id="notification-contacts" title="External customer contacts" rows={tableRows}
    headers={[['name','Name'],['role','Role'],['email_masked','Email'],['verification','Confirmation'],['subscription','Notifications'],['priority','Priority'],['lastResult','Last result'],['action','Actions',false]]}
    rowHeader="name" compactSearch={compact} compactColumns={['name']} compactControls={false} countLabels={['contact','contacts']}
    emptyMessage="No external contacts for this customer."
    tools={<Button ref={addButton} renderIcon={Add} onClick={event=>open('add',null,event.currentTarget)}>{actions.add}</Button>}/>}
  {loadError&&<div><Button kind="secondary" onClick={()=>retry(x=>x+1)}>Refresh contacts</Button></div>}
 </Stack>
 {dialog&&<Modal open size="sm" modalHeading={actions[dialog.action]} primaryButtonText={adding?'Add and send confirmation':editing?'Save contact':actions[dialog.action]} secondaryButtonText="Cancel"
   danger={dialog.action==='remove'} primaryButtonDisabled={busy||(isForm&&!valid)||(adding&&!canVerify)} onRequestClose={()=>close()}
   onRequestSubmit={()=>isForm?formRef.current?.requestSubmit():submit()}>
   {isForm?<form ref={formRef} onSubmit={submit}><Stack gap={4}>
    {error&&<InlineNotification kind="error" hideCloseButton title={error}/>}
    {adding&&<p>{canVerify?'The contact will receive a confirmation email. Vulnerability notifications remain disabled until confirmed and explicitly enabled.':'Enable SMTP delivery and wait for the service to be ready before adding a contact.'}</p>}
    <TextInput id="contact-name" labelText="Name" value={form.name} onChange={event=>update('name',event.target.value)} required maxLength={120} disabled={busy}/>
    <TextInput id="contact-role" labelText="Role (optional)" value={form.role} onChange={event=>update('role',event.target.value)} maxLength={80} disabled={busy}/>
    <TextInput id="contact-email" type="email" labelText={editing?'New email address (optional)':'Email address'} required={adding}
     helperText={editing?'Current address: '+target.email_masked+'. Leave blank to keep it. A new address requires confirmation and disables notifications.':'Used for confirmation and opted-in notifications.'}
     value={form.email} onChange={event=>update('email',event.target.value)} maxLength={254} disabled={busy}/>
    <fieldset><legend>Notify about any selected priority</legend>
     <Checkbox id="contact-critical" labelText="Critical severity" checked={form.critical} onChange={(_,event)=>update('critical',event.checked)} disabled={busy}/>
     <Checkbox id="contact-high" labelText="High severity" checked={form.high} onChange={(_,event)=>update('high',event.checked)} disabled={busy}/>
     <Checkbox id="contact-kev" labelText="CISA KEV" checked={form.kev} onChange={(_,event)=>update('kev',event.checked)} disabled={busy}/>
     {editing&&form.high&&!target.high&&<p className="settings-section-description">Adding High severity requires a new confirmation. Notifications remain disabled until confirmed and enabled again.</p>}
    </fieldset>
   </Stack></form>:<Stack gap={4}>
    {error&&<InlineNotification kind="error" hideCloseButton title={error}/>}
    <strong>{target.name}</strong><p>{target.email_masked}</p>
    <p>{explanation}</p>
   </Stack>}
 </Modal>}
 </section>;
}
