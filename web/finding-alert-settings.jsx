import React,{useEffect,useState} from 'react';
import {Button,Checkbox,Column,Form,Grid,InlineLoading,InlineNotification,Select,SelectItem,Stack,Tile,Toggle} from '@carbon/react';
import {api} from './live-api.mjs';
import {formatRegionalDateTime} from './display-datetime.mjs';
import {ContactNotificationSettings} from './contact-notification-settings.jsx';

const path='/api/settings/vulnerability-notifications';
const defaults={enabled:false,critical:true,high:false,kev:true,recipient:''};
const labels={PENDING:'Queued',RUNNING:'Sending',ACCEPTED:'Accepted by relay',FAILED:'Failed',UNCERTAIN:'Delivery uncertain',CANCELLED:'Cancelled'};
export function FindingAlertSettings({smtpEnabled,workerReady,internalOnly=false}){
 const [customers,setCustomers]=useState(null),[customer,setCustomer]=useState(''),[customerError,setCustomerError]=useState(false);
 const [contactModal,setContactModal]=useState(false);
 const [data,setData]=useState(null),[form,setForm]=useState(defaults),[busy,setBusy]=useState(false),[notice,setNotice]=useState(null);
 useEffect(()=>{
  let active=true;
  (async()=>{try{
   const items=[];
   for(let offset=0;offset<=10000;offset+=100){
    const page=await api('/api/msp/workspaces?limit=100&offset='+offset);
    items.push(...page.items.filter(item=>item.can_manage));
    if(!page.has_more)break;
   }
   if(active)setCustomers(items);
  }catch{if(active){setCustomers([]);setCustomerError(true);}}})();
  return()=>{active=false;};
 },[]);
 function apply(result){
  setData(result);const sub=result.subscription;
  setForm(sub?{enabled:sub.enabled,critical:sub.critical,high:sub.high??false,kev:sub.kev,recipient:sub.recipient_id}:defaults);
 }
 useEffect(()=>{
  let active=true;setData(null);setForm(defaults);setNotice(null);
  if(internalOnly&&customer)api(path+'?workspace_id='+customer).then(result=>{if(active)apply(result);}).catch(()=>{if(active)setNotice({kind:'error',title:'Unable to load notification settings.'});});
  return()=>{active=false;};
 },[customer,internalOnly]);
 const update=(name,value)=>setForm(current=>({...current,[name]:value}));
 async function save(event){
  event.preventDefault();setBusy(true);setNotice(null);
  try{
   apply(await api(path+'?workspace_id='+customer,{method:'PUT',json:form}));
   setNotice({kind:'success',title:'Notification settings saved.',subtitle:'No email was sent.'});
  }catch{setNotice({kind:'error',title:'Unable to save notification settings.',subtitle:'Check the recipient and priority selections.'});}
  finally{setBusy(false);}
 }
 return <Tile aria-label={internalOnly?'Vulnerability notifications':undefined}><Stack gap={5}><Grid fullWidth><Column sm={4} md={6} lg={8}><Stack gap={4}>
  <h2>{internalOnly?'Legacy internal notifications':'Single-customer notification contacts'}</h2>
  <p className="settings-section-description">{internalOnly?'Manage existing internal customer notification rules. For new personal subscriptions, use My notifications.':'External email contacts for the selected customer, without Beacon access.'}</p>
  {smtpEnabled===false&&<InlineNotification kind="info" lowContrast hideCloseButton title="SMTP delivery is paused." subtitle="Turn on SMTP delivery to send future notifications."/>}
  {smtpEnabled===null&&<p>SMTP delivery is controlled by the installation configuration.</p>}
  {workerReady===false&&<InlineNotification kind="info" lowContrast hideCloseButton title="SMTP worker unavailable." subtitle="No notifications can be sent while the service is offline."/>}
  {customers===null?<InlineLoading description="Loading customers…"/>:<Select id="alert-customer" labelText="Customer" value={customer} disabled={busy||contactModal} onChange={event=>setCustomer(event.target.value)}>
   <SelectItem value="" text="Select a customer"/>
   {customers.map(item=><SelectItem key={item.id} value={item.id} text={item.name}/>)}
  </Select>}
  {customerError&&<InlineNotification kind="error" hideCloseButton title="Unable to load customers."/>}
  {customers?.length===0&&!customerError&&<p>No customers available.</p>}
  {internalOnly&&customer&&!data&&!notice&&<InlineLoading description="Loading notification settings…"/>}
  {internalOnly&&data&&<Form onSubmit={save}><Stack gap={4}>
   <h3>Internal notifications</h3>
   <Toggle id="alert-enabled" labelText="Email notifications" labelA="Off" labelB="On" toggled={form.enabled} disabled={busy} onToggle={value=>update('enabled',value)}/>
   <Select id="alert-recipient" labelText="Recipient" helperText="Choose an active local Operator or Technician with a verified email address." value={form.recipient} disabled={busy||!form.enabled} onChange={event=>update('recipient',event.target.value)}>
    <SelectItem value="" text="Select a verified account"/>
    {form.recipient&&!data.recipients.some(item=>item.principal_id===form.recipient)&&<SelectItem value={form.recipient} text="Previously selected account (unavailable)"/>}
    {data.recipients.map(item=><SelectItem key={item.principal_id} value={item.principal_id} text={item.name}/>)}
   </Select>
   {form.enabled&&data.recipients.length===0&&<p>No eligible recipients. Verify an email address under Account first.</p>}
   {data.subscription?.enabled&&!data.subscription.recipient_valid&&<InlineNotification kind="warning" hideCloseButton title="Recipient no longer verified or eligible." subtitle="Select an eligible account and save again to resume notifications."/>}
   <fieldset><legend>Notify about any selected priority</legend>
    <Checkbox id="alert-critical" labelText="Critical severity" checked={form.critical} disabled={busy||!form.enabled} onChange={(_,event)=>update('critical',event.checked)}/>
    <Checkbox id="alert-high" labelText="High severity" checked={form.high} disabled={busy||!form.enabled} onChange={(_,event)=>update('high',event.checked)}/>
    <Checkbox id="alert-kev" labelText="CISA KEV" checked={form.kev} disabled={busy||!form.enabled} onChange={(_,event)=>update('kev',event.checked)}/>
   </fieldset>
   <div><Button type="submit" disabled={busy||(form.enabled&&(!form.critical&&!form.high&&!form.kev||!data.recipients.some(item=>item.principal_id===form.recipient)))}>{busy?'Saving…':'Save notifications'}</Button></div>
   <p role="status">Last result: {labels[data.last_result?.status]??'No notifications yet'}{data.last_result&&', '+formatRegionalDateTime(data.last_result.completed_at??data.last_result.created_at)}</p>
   <p className="settings-section-description">Up to 25 matches per email, at most once every 15 minutes per customer. Email includes the customer name, CVE IDs and match counts, never hostnames or IP addresses. Relay acceptance does not guarantee delivery.</p>
  </Stack></Form>}
  {notice?.kind==='success'&&<p role="status">{notice.title} {notice.subtitle}</p>}
  {notice?.kind==='error'&&<InlineNotification hideCloseButton {...notice}/>}
 </Stack></Column></Grid>
 {!internalOnly&&customer&&<ContactNotificationSettings key={customer} customer={customer} smtpEnabled={smtpEnabled} workerReady={workerReady} onModalStateChange={setContactModal}/>}
 </Stack></Tile>;
}
