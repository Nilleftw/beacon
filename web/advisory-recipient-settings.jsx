import React,{useEffect,useRef,useState} from 'react';
import {Button,Checkbox,InlineLoading,InlineNotification,Modal,OverflowMenuItem,RadioButton,RadioButtonGroup,Stack,TextInput,Tile} from '@carbon/react';
import {Add} from '@carbon/react/icons';
import {api} from './live-api.mjs';
import {RowOverflowMenu,TableView,useCompactLayout} from './data-table.jsx';
import {AdvisoryCustomerScope,AdvisoryScopeLayout} from './advisory-customer-scope.jsx';
import {AdvisoryVendorScope,advisoryVendorLabel,knownAdvisoryVendors} from './advisory-vendor-scope.jsx';
import {defaultRecipientVendorIds} from './advisory-vendors.mjs';

const path='/api/settings/advisory-recipients';
const blank=()=>({email:'',scope:'customers',customer_ids:[],vendors:[...defaultRecipientVendorIds],priority:'all',critical:false,high:false,kev:false});
const selectedPriority=row=>row.critical||row.high||row.kev?'selected':'all';
const priorityText=row=>[row.critical&&'Critical',row.high&&'High',row.kev&&'KEV'].filter(Boolean).join(', ')||'All';
const confirmations={PENDING:'Confirmation queued',RUNNING:'Sending confirmation',ACCEPTED:'Awaiting confirmation',VERIFIED:'Confirmed',EXPIRED:'Confirmation expired',FAILED:'Confirmation failed',UNCERTAIN:'Confirmation delivery uncertain',CANCELLED:'Confirmation cancelled',UNSUBSCRIBED:'Unsubscribed'};
const externalStatus=row=>row.verification_status==='VERIFIED'?(row.enabled?'Active':'Disabled'):confirmations[row.verification_status]??'Not confirmed';
const pendingExternal=row=>['PENDING','RUNNING'].includes(row.verification_status);
const waitingExternal=row=>['PENDING','RUNNING','ACCEPTED','UNCERTAIN'].includes(row.verification_status);
const addressValid=value=>/^[^@\s]+@[^@\s]+$/.test(value.trim())&&value.trim().length<=254;

function PriorityScope({id,form,change,disabled}){
 const filtered=form.priority==='selected';
 return <Stack gap={3}>
  <RadioButtonGroup legendText="Priority" name={id+'-priority'} orientation="vertical" valueSelected={form.priority}
   disabled={disabled} onChange={value=>change(value==='all'?{priority:value,critical:false,high:false,kev:false}:{priority:value,critical:true,high:false,kev:true})}>
   <RadioButton id={id+'-priority-all'} value="all" labelText="All severities"/>
   <RadioButton id={id+'-priority-selected'} value="selected" labelText="Selected priorities"/>
  </RadioButtonGroup>
  {filtered&&<fieldset><legend>Match any of</legend><Stack gap={2}>
   {[['critical','Critical'],['high','High'],['kev','CISA KEV']].map(([key,label])=><Checkbox key={key} id={id+'-'+key} labelText={label} checked={form[key]} disabled={disabled} onChange={(_,event)=>change({[key]:event.checked})}/>)}
  </Stack></fieldset>}
 </Stack>;
}
function RecipientActions({row,compact,onOpen,canSend}){
 const trigger=useRef(null);
 return <RowOverflowMenu ref={trigger} aria-label={'Actions for '+row.email_masked} iconDescription={'Actions for '+row.email_masked} size={compact?'md':'sm'}>
  <OverflowMenuItem itemText="Edit recipient" onClick={()=>onOpen('edit',row,trigger.current)}/>
  {waitingExternal(row)&&<OverflowMenuItem itemText="Cancel confirmation" onClick={()=>onOpen('cancel',row,trigger.current)}/>}
  {row.enabled?<OverflowMenuItem itemText="Disable notifications" onClick={()=>onOpen('disable',row,trigger.current)}/>:row.verification_status==='VERIFIED'&&<OverflowMenuItem itemText="Enable notifications" onClick={()=>onOpen('enable',row,trigger.current)}/>}
  {row.verification_status!=='VERIFIED'&&!pendingExternal(row)&&<OverflowMenuItem itemText="Resend confirmation" disabled={!canSend} onClick={()=>onOpen('verify',row,trigger.current)}/>}
  <OverflowMenuItem itemText="Remove recipient" hasDivider isDelete onClick={()=>onOpen('remove',row,trigger.current)}/>
 </RowOverflowMenu>;
}
const dialogNames={add:'Add recipient',edit:'Edit recipient',disable:'Disable notifications',enable:'Enable notifications',verify:'Resend confirmation',cancel:'Cancel confirmation',remove:'Remove recipient'};

export function AdvisoryRecipientSettings({smtpEnabled,workerReady}){
 const compact=useCompactLayout();
 const [data,setData]=useState(null),[loadError,setLoadError]=useState(false),[reload,retry]=useState(0);
 const [dialog,setDialog]=useState(null),[form,setForm]=useState(blank),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
 const addButton=useRef(null),launcher=useRef(null),pending=useRef(false),formRef=useRef(null);
 const canSend=smtpEnabled!==false&&workerReady!==false;
 const adding=dialog?.action==='add',editing=dialog?.action==='edit',isForm=adding||editing;
 const change=fields=>setForm(current=>({...current,...fields}));
 const invalidCustomers=form.scope==='customers'&&(!form.customer_ids.length||form.customer_ids.some(id=>!data?.customers.some(row=>row.id===id)));
 const valid=Boolean((editing&&!form.email.trim()||addressValid(form.email))&&form.vendors.length&&!invalidCustomers&&(form.priority==='all'||form.critical||form.high||form.kev));
 useEffect(()=>{
  const controller=new AbortController();setLoadError(false);
  api(path,{signal:controller.signal}).then(result=>{if(!controller.signal.aborted){if(!Array.isArray(result.items)||!Array.isArray(result.customers)){setLoadError(true);return;}setData(result);}})
   .catch(()=>{if(!controller.signal.aborted)setLoadError(true);});
  return()=>controller.abort();
 },[reload]);
 useEffect(()=>{
  if(dialog||loadError||!data?.items.some(waitingExternal))return;
  const controller=new AbortController();let inFlight=false;
  const timer=setInterval(async()=>{if(inFlight||document.visibilityState!=='visible')return;inFlight=true;try{
   const result=await api(path,{signal:controller.signal});if(!controller.signal.aborted&&Array.isArray(result.items)&&Array.isArray(result.customers))setData(previous=>JSON.stringify(previous)===JSON.stringify(result)?previous:result);
  }catch{/* Preserve last known state; explicit Refresh stays available. */}finally{inFlight=false;}},10000);
  return()=>{clearInterval(timer);controller.abort();};
 },[dialog,loadError,data?.items]);
 function open(action,row,element){
  launcher.current=element;setError('');setNotice('');
  setForm(row?{email:'',scope:row.scope,customer_ids:row.customer_ids??[],vendors:knownAdvisoryVendors(row.vendors),priority:selectedPriority(row),critical:row.critical,high:row.high,kev:row.kev}:blank());
  setDialog({action,row});
 }
 function close(force=false){if(pending.current&&!force)return;setDialog(null);setForm(blank());setError('');requestAnimationFrame(()=>{const target=launcher.current;if(target?.isConnected)target.focus({preventScroll:true});else addButton.current?.focus({preventScroll:true});});}
 async function submit(event){
  event?.preventDefault();if(!dialog||pending.current||isForm&&!valid||adding&&!canSend)return;
  pending.current=true;setBusy(true);setError('');
  const {action,row}=dialog;
  try{
   const payload={vendors:form.vendors,critical:form.priority==='selected'&&form.critical,high:form.priority==='selected'&&form.high,kev:form.priority==='selected'&&form.kev,
    scope:form.scope,customer_ids:form.scope==='all'?[]:form.customer_ids};
   let result;
   if(adding)result=await api(path,{method:'POST',json:{kind:'external',email:form.email.trim(),...payload}});
   else if(action==='edit'||action==='enable'||action==='disable'||action==='cancel')result=await api(path+'/'+encodeURIComponent(row.id),{method:'PUT',json:{...payload,enabled:action==='enable'||action==='edit'&&row.enabled,...(editing&&form.email.trim()?{email:form.email.trim()}:{})}});
   else result=await api(path+'/'+encodeURIComponent(row.id)+(action==='verify'?'/verify':''),{method:action==='verify'?'POST':'DELETE',...(action==='verify'?{json:{}}:{})});
   if(result&&Array.isArray(result.items)&&Array.isArray(result.customers))setData(result);else retry(n=>n+1);
   setNotice(({add:'Confirmation email queued.',edit:'Recipient saved.',enable:'Notifications enabled.',disable:'Notifications disabled.',cancel:'Confirmation cancelled.',verify:'Confirmation email queued.',remove:'Recipient removed.'})[action]);
   if(action==='remove')launcher.current=addButton.current;
   close(true);
  }catch(e){setError(e?.code==='SMTP_OR_ORIGIN_REQUIRED'?'Enable SMTP and configure Beacon’s canonical HTTPS address first.':e?.code==='SMTP_WORKER_UNAVAILABLE'?'SMTP service is unavailable.':e?.status===429?'Wait before requesting another confirmation.':e?.status===409?'The recipient or customer scope changed. Refresh and retry.':e?.status===422?'Check the recipients, customers, vendors and priority selections.':e?.status===403?'You do not have permission to change these recipients.':'Could not save this notification recipient. Check SMTP settings and try again.');}
  finally{pending.current=false;setBusy(false);}
 }
 const scopeLabel=row=>row.scope==='all'?'All customers':(row.customer_ids??[]).map(id=>data?.customers.find(c=>c.id===id)?.name??'Unavailable customer').join(', ')||'No customers';
 const rows=(data?.items??[]).map(row=>({
  id:row.id,recipient:row.email_masked,customers:scopeLabel(row),vendors:advisoryVendorLabel(row.vendors),priority:priorityText(row),status:externalStatus(row),
  action:<RecipientActions row={row} compact={compact} onOpen={open} canSend={canSend}/>
 })).map(row=>({
  ...row,sortValues:{recipient:row.recipient},searchValues:[row.recipient,row.customers,row.vendors,row.priority,row.status],
  recipient:compact?<div className="managed-account-compact"><Stack gap={2}><strong>{row.recipient}</strong><span>{row.customers}</span><span>{row.vendors}</span><span>{row.priority}</span><span>{row.status}</span></Stack>{row.action}</div>:row.recipient
 }));
 const explanations={cancel:'Cancel this confirmation link. Notifications remain disabled.',disable:'Stop future notification emails to this address.',enable:'Resume future notification emails for this confirmed address.',verify:'Send another confirmation email. Notifications are not sent before the recipient confirms.',remove:'Remove this recipient and stop future notifications.'};
 return <Tile><Stack gap={4}>
  <h2>Advisory recipients</h2>
  <p className="settings-section-description">Email recipients without a Beacon account, across one or more customers.</p>
  {!canSend&&<InlineNotification hideCloseButton lowContrast kind="info" title="SMTP delivery is unavailable." subtitle="Enable SMTP delivery to send confirmations."/>}
  {notice&&<p role="status">{notice}</p>}
  {loadError?<InlineNotification hideCloseButton kind="error" title="Unable to load recipients."/>:!data?<InlineLoading description="Loading recipients…"/>:<TableView id="advisory-recipients" title="Advisory recipients" rows={rows}
   headers={[["recipient","Recipient"],["customers","Customers"],["vendors","Vendors"],["priority","Priority"],["status","Status"],["action","Actions",false]]}
   rowHeader="recipient" compactColumns={['recipient']} compactControls={false} countLabels={['recipient','recipients']} emptyMessage={!rows.length?"No advisory recipients configured.":undefined}
   tools={<Button ref={addButton} renderIcon={Add} onClick={event=>open('add',null,event.currentTarget)}>{dialogNames.add}</Button>}/>}
  {loadError&&<div><Button kind="secondary" onClick={()=>retry(n=>n+1)}>Refresh recipients</Button></div>}
 </Stack>
 {dialog&&<Modal open size={isForm?'lg':'sm'} hasScrollingContent={isForm} modalHeading={dialogNames[dialog.action]}
  primaryButtonText={adding?'Add and send confirmation':editing?'Save recipient':dialogNames[dialog.action]} secondaryButtonText="Cancel"
  danger={dialog.action==='remove'} primaryButtonDisabled={busy||isForm&&!valid||adding&&!canSend} onRequestClose={()=>close()}
  onRequestSubmit={()=>isForm?formRef.current?.requestSubmit():submit()}>
  {isForm?<form ref={formRef} onSubmit={submit}><Stack gap={5}>
   {error&&<InlineNotification hideCloseButton kind="error" title={error}/>}
    <TextInput id="advisory-recipient-email" labelText={editing?'New email address (optional)':'Email address'} type="email" value={form.email} maxLength={254}
     required={adding} disabled={busy} helperText={editing?'Current address: '+dialog.row.email_masked+'. Leave blank to keep it.':'Recipient confirms before delivery.'} onChange={event=>change({email:event.target.value})}/>
    {editing&&<p className="settings-section-description">{dialog.row.verification_status==='VERIFIED'?'A new address or broader customer, vendor or priority selection pauses delivery and requests new confirmation.':'Changing the address or subscription scope requests new confirmation.'}</p>}
    <AdvisoryScopeLayout customers={<AdvisoryCustomerScope id="advisory-recipient" scope={form.scope} customerIds={form.customer_ids} customers={data.customers} disabled={busy} onChange={(scope,customer_ids)=>change({scope,customer_ids})}/>} vendors={<Stack gap={5}>
    <AdvisoryVendorScope id="advisory-recipient-vendors" selected={form.vendors} disabled={busy} onChange={vendors=>change({vendors})}/>
    <PriorityScope id="advisory-recipient" form={form} change={change} disabled={busy}/></Stack>}/>
    <p className="settings-section-description">Emails include customer names, matched products, CVEs and match counts, not private device details.</p>
  </Stack></form>:<Stack gap={4}>{error&&<InlineNotification kind="error" hideCloseButton title={error}/>}<strong>{dialog.row.email_masked}</strong><p>{explanations[dialog.action]}</p></Stack>}
 </Modal>}
 </Tile>;
}
