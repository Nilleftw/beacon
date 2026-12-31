import React,{forwardRef,useEffect,useId,useImperativeHandle,useRef,useState} from 'react';
import {Button,InlineLoading,InlineNotification,Select,SelectItem,Stack,TextInput} from '@carbon/react';
import {api} from './live-api.mjs';
import {brandImage} from './report-email-brand.mjs';
import {ReportEmailPreview} from './report-email-preview.jsx';

const allowedTags=new Set(['DIV','TABLE','TBODY','THEAD','TR','TH','TD','P','H2','H3','STRONG','SPAN','A','IMG','WBR','UL','LI']);
const attrs=new Set(['lang','style','role','width','cellspacing','cellpadding','align','scope','alt','href','target','rel','src']);

// The server template is canonical. Reject any unexpected active markup rather
// than displaying arbitrary server HTML in the application; only its stable
// brand CID is replaced with the existing local image for preview.
export function canonicalReportPreview(value){
 if(typeof value?.html!=='string'||typeof value?.plain!=='string')throw new Error('Invalid report preview');
 const doc=new DOMParser().parseFromString(value.html,'text/html');
 if(doc.head.children.length)throw new Error('Invalid report preview');
 for(const el of doc.body.querySelectorAll('*')){
  if(!allowedTags.has(el.tagName))throw new Error('Invalid report preview');
  for(const a of el.attributes){
   if(!attrs.has(a.name))throw new Error('Invalid report preview');
   if(a.name==='style'&&/url\s*\(|expression\s*\(|@|\\/i.test(a.value))throw new Error('Invalid report preview');
   if(a.name==='src'&&(el.tagName!=='IMG'||!['cid:beacon-wordmark',brandImage].includes(a.value)))throw new Error('Invalid report preview');
   if(a.name==='href'){
    const url=new URL(a.value);
    if(el.tagName!=='A'||url.protocol!=='https:'||url.username||url.password)throw new Error('Invalid report preview');
   }
  }
  if(el.tagName==='IMG')el.setAttribute('src',brandImage);
 }
 return {html:doc.body.innerHTML,plain:value.plain};
}
const terminalStatuses=new Set(['ACCEPTED','FAILED','UNCERTAIN','CANCELLED']);
const queuedStatuses=new Set(['PENDING','RUNNING']);
const statusMessages={
 PENDING:'Email queued. Waiting to send.',
 RUNNING:'Email is being sent.',
 ACCEPTED:'Email accepted by the mail server.',
 FAILED:'Email could not be sent.',
 UNCERTAIN:'Delivery could not be confirmed. Check before sending another copy.',
 CANCELLED:'Email was cancelled before delivery.',
};
const errors={
 SMTP_ENABLE_FIRST:'Set up and enable SMTP in Settings before sending email.',
 REPORT_MAIL_PREVIEW_CHANGED:'The report or recipient changed. Prepare a new preview before sending.',
 REPORT_MAIL_PREVIEW_EXPIRED:'This preview expired. Prepare a new preview before sending.',
 REPORT_MAIL_THROTTLED:'Too many report emails. Try again later.',
 DEMO_ACTION_DISABLED:'Sending email is unavailable in the interactive demo.',
};
const errorMessage=e=>errors[e?.code]||(e?.status===403?'You do not have permission to send this report.':e?.status===503?'Email delivery is unavailable. Try again later.':'Could not prepare or send the email. Try again.');
const isAddress=value=>/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(value.trim())&&value.trim().length<=254;

export const ReportMailSend=forwardRef(function ReportMailSend({kind,advisory,customerId,locale,onBack,onDone,onPrimary},ref){
 const id=useId(),heading=useRef(null),notification=kind==='notification';
 const [contacts,setContacts]=useState(null),[ready,setReady]=useState(false),[choice,setChoice]=useState('manual'),[address,setAddress]=useState('');
 const [preview,setPreview]=useState(null),[email,setEmail]=useState(null),[status,setStatus]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[check,setCheck]=useState(0);
 const submitting=useRef(false);
 const [recipients,setRecipients]=useState([]),[items,setItems]=useState([]);
 useEffect(()=>{heading.current?.focus({preventScroll:true});},[]);
 useEffect(()=>{
  const controller=new AbortController();
  const params=new URLSearchParams({...customerId?{customer_id:customerId}:{},...notification?{purpose:'notification'}:{}});
  const query=params.size?'?'+params:'';
  api('/api/report-mail/recipients'+query,{signal:controller.signal}).then(result=>{
   if(controller.signal.aborted)return;
   setContacts(Array.isArray(result.items)?result.items:[]);setReady(result.smtp_ready===true);
   if(result.smtp_ready!==true)setError('Email delivery is unavailable. Check SMTP in Settings.');
  },e=>{if(!controller.signal.aborted){setContacts([]);setError(errorMessage(e));}});
  return()=>controller.abort();
 },[customerId,notification]);
 const selected=contacts?.find(contact=>contact.kind+':'+contact.id===choice);
 const valid=choice==='manual'?isAddress(address):Boolean(selected);
 const draftRecipient=choice==='manual'?{address:address.trim()}:selected?.kind==='contact'?{contact_id:selected.id}:{account_id:selected?.id};
 const recipientKey=choice==='manual'?'address:'+address.trim().toLowerCase():choice;
 const canAdd=valid&&recipients.length<10&&!recipients.some(entry=>entry.key===recipientKey);
 function addRecipient(){
  if(!canAdd)return;
  setRecipients(previous=>[...previous,{key:recipientKey,recipient:draftRecipient,label:choice==='manual'?address.trim():selected.name+' ('+selected.email_masked+')'}]);
  setAddress('');setChoice('manual');
 }
 const sent=Boolean(status&&status!=='PREVIEW');
 const known=terminalStatuses.has(status)||queuedStatuses.has(status);
 const retryable=!preview&&!busy&&ready&&(notification?recipients.length>0:valid);
 const action=sent?(terminalStatuses.has(status)||status==='BATCH_DONE')?{label:'Done',disabled:false}:{label:'Close',disabled:false}:
  preview?{label:'Send email',disabled:busy||!ready}:{label:'Preview email',disabled:!retryable};
 useEffect(()=>{onPrimary(action);},[action.label,action.disabled,onPrimary]);
 function edit(){
  setPreview(null);setEmail(null);setStatus(null);setError('');setItems([]);
 }
 async function prepare(){
  if(!retryable||submitting.current)return;
  submitting.current=true;setBusy(true);setError('');
  try{
   const result=await api('/api/report-mail/preview?area='+(advisory.vendorKey==='microsoft'?'servers':'network'),
    {method:'POST',json:{kind,vendor:advisory.vendorKey,advisory_id:advisory.key,locale,...(customerId?{customer_id:customerId}:{}),...(notification?{recipients:recipients.map(entry=>entry.recipient)}:{recipient:draftRecipient})}});
   if(typeof result?.subject!=='string')throw new Error('Invalid preview');
   if(notification){
    if(typeof result.batch_id!=='string'||!Array.isArray(result.items)||result.items.length<1||result.items.length>10||
       result.items.some(item=>item.status!=='PREVIEW'||typeof item.id!=='string'||typeof item.recipient!=='string'))throw new Error('Invalid preview');
    setItems(result.items);
   }else if(result?.status!=='PREVIEW'||typeof result.id!=='string'||typeof result.recipient!=='string')throw new Error('Invalid preview');
   setEmail(canonicalReportPreview(result));setPreview(result);setStatus('PREVIEW');
   requestAnimationFrame(()=>{const el=heading.current;const scroll=el?.closest('.cds--modal-content');if(scroll)scroll.scrollTop=0;el?.focus({preventScroll:true});});
  }catch(e){setError(errorMessage(e));}finally{setBusy(false);submitting.current=false;}
 }
 async function send(){
  if(!preview||status!=='PREVIEW'||submitting.current)return;
  submitting.current=true;setBusy(true);setError('');
  try{
   const result=await api(notification?'/api/report-mail/batch-send':'/api/report-mail/'+encodeURIComponent(preview.id)+'/send',
    {method:'POST',json:notification?{batch_id:preview.batch_id}:{}});
   if(notification){
    setItems(previous=>previous.map(item=>({...item,status:result.items?.find(entry=>entry.id===item.id)?.status??'CHECKING'})));
    setStatus('CHECKING');
   }else setStatus(result.status);
   setCheck(value=>value+1);
  }catch(e){
   if(e?.code==='REPORT_MAIL_PREVIEW_CHANGED'||e?.code==='REPORT_MAIL_PREVIEW_EXPIRED'){edit();setError(errorMessage(e));}
   else {
    // Network loss can occur after successful queuing. Never repeat the send
    // automatically; read the existing request instead.
    setStatus('CHECKING');setError(errorMessage(e));setCheck(value=>value+1);
   }
  }finally{setBusy(false);submitting.current=false;}
 }
 useEffect(()=>{
  if(!preview||!queuedStatuses.has(status)&&status!=='CHECKING')return;
  const controller=new AbortController();let timer;
  async function poll(){
   try{
    if(notification){
     const result=await Promise.all(items.map(async item=>{
      try{const response=await api('/api/report-mail/'+encodeURIComponent(item.id),{signal:controller.signal});return {...item,status:response.status};}
      catch{return {...item,status:'CHECK_FAILED'};}
     }));
     if(controller.signal.aborted)return;
     setItems(result);
     if(result.some(item=>item.status==='CHECK_FAILED')){setStatus('CHECK_FAILED');setError('Could not check every recipient. Check status again before sending another copy.');}
     else if(result.every(item=>item.status==='PREVIEW')){setStatus('NOT_QUEUED');setError('The batch was not queued. Prepare a new preview if needed.');}
     else if(result.every(item=>terminalStatuses.has(item.status))){setStatus('BATCH_DONE');setError('');}
     else timer=setTimeout(poll,1500);
     return;
    }
    const result=await api('/api/report-mail/'+encodeURIComponent(preview.id),{signal:controller.signal});
    if(controller.signal.aborted)return;
    if(result.status==='PREVIEW'){
     setStatus('NOT_QUEUED');setError('The email was not queued. Prepare a new preview if needed.');return;
    }
    setStatus(result.status);setError('');
    if(queuedStatuses.has(result.status))timer=setTimeout(poll,1500);
   }catch(e){if(!controller.signal.aborted){setStatus('CHECK_FAILED');setError('Could not check delivery. Check the email status again before sending another copy.');}}
  }
  timer=setTimeout(poll,750);
  return()=>{clearTimeout(timer);controller.abort();};
 },[preview?.id,preview?.batch_id,status,check]);
 useImperativeHandle(ref,()=>({submit:()=>sent?onDone():preview?send():prepare()}));
 return <Stack gap={4}>
  <h3 ref={heading} tabIndex={-1}>{preview?'Review email':notification?'Send advisory notification':'Send report by email'}</h3>
  {!sent&&<div><Button size="sm" kind="ghost" onClick={onBack} disabled={busy}>{notification?'Back to scope':'Back to report'}</Button></div>}
  {contacts===null&&<InlineLoading description="Checking email settings…"/>}
  {error&&<InlineNotification lowContrast hideCloseButton kind="warning" title={error}/>}
  {!preview&&contacts!==null&&ready&&<>
   <Select id={id+'-recipient'} labelText="Recipient" value={choice} onChange={event=>setChoice(event.target.value)} disabled={busy}>
    <SelectItem value="manual" text="Enter an email address"/>
    {contacts.map(contact=><SelectItem key={contact.kind+':'+contact.id} value={contact.kind+':'+contact.id} text={contact.name+' ('+contact.email_masked+')'}/>)}
   </Select>
   {choice==='manual'&&<TextInput id={id+'-address'} labelText="Email address" type="email" autoComplete="email" value={address} disabled={busy} onChange={event=>setAddress(event.target.value)}/>}
   {notification&&<>
    <div><Button kind="secondary" size="sm" disabled={!canAdd||busy} onClick={addRecipient}>Add recipient</Button></div>
    <p>{recipients.length} of 10 recipients</p>
    {recipients.length>0&&<ul>{recipients.map(entry=><li key={entry.key} style={{overflowWrap:"anywhere"}}>{entry.label} <Button size="sm" kind="ghost" onClick={()=>setRecipients(previous=>previous.filter(value=>value.key!==entry.key))}>Remove</Button></li>)}</ul>}
   </>}
   <p>{kind==='notification'?'Preview an email about current affected devices before sending. No subscription is created.':kind==='internal'?'Preview internal work information before sending; verify the recipient. No subscription is created.':'Preview only the selected customer’s totals before sending (no device names or internal notes). No subscription is created.'}</p>
  </>}
  {preview&&<>
   <div style={{overflowWrap:"anywhere"}}><p><strong>To:</strong> {!notification&&preview.recipient}</p>
    {notification&&<ul>{items.map(item=><li key={item.id} style={{overflowWrap:"anywhere"}}>{item.recipient}{sent?' — '+(statusMessages[item.status]??(item.status==='CHECK_FAILED'?'Status unavailable':item.status==='PREVIEW'?'Not queued':'Checking delivery')):''}</li>)}</ul>}
    <p><strong>Subject:</strong> {preview.subject}</p></div>
   {status==='PREVIEW'&&<div><Button kind="ghost" size="sm" disabled={busy} onClick={edit}>{notification?'Change recipients':'Change recipient'}</Button></div>}
   {sent&&!notification&&<InlineNotification kind={status==='ACCEPTED'?'success':known&&queuedStatuses.has(status)?'info':'warning'}
    lowContrast hideCloseButton title={statusMessages[status]??(status==='CHECKING'?'Checking delivery…':'Delivery not confirmed.')}/>}
   {status==='CHECK_FAILED'&&<div><Button size="sm" kind="ghost" onClick={()=>{setStatus('CHECKING');setCheck(value=>value+1);}}>Check status</Button></div>}
   {status==='NOT_QUEUED'&&<div><Button size="sm" kind="ghost" onClick={edit}>Prepare new preview</Button></div>}
   {email&&<ReportEmailPreview email={email}/>}
  </>}
  {busy&&<InlineLoading description={preview?'Queuing email…':'Preparing email…'}/>}
 </Stack>;
});
