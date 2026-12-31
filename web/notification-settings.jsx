import React,{useEffect,useState} from 'react';
import {Button,Column,Form,Grid,InlineLoading,InlineNotification,Link,Stack,TextInput,Tile} from '@carbon/react';
import {api} from './live-api.mjs';
import {FindingAlertSettings} from './finding-alert-settings.jsx';
import {AdvisoryRecipientSettings} from './advisory-recipient-settings.jsx';
import {AdvisorySubscription} from './advisory-subscription.jsx';
import {AssignmentNotificationPreferences,notificationSettingsHref} from './assignment-notifications.jsx';
import {SectionNavigation} from './settings-navigation.jsx';

function NotificationTest({state}){
 const [recipient,setRecipient]=useState(''),[test,setTest]=useState(null),[sending,setSending]=useState(false);
 const pending=['QUEUED','PENDING','RUNNING'].includes(test?.status);
 useEffect(()=>{
  if(!pending)return;
  const controller=new AbortController(),started=Date.now();
  const timer=setInterval(async()=>{
   if(Date.now()-started>180000){setTest(current=>({...current,status:'UNCERTAIN'}));return;}
   try{
    const next=await api('/api/settings/smtp/test/'+test.id,{signal:controller.signal});
    if(!controller.signal.aborted)setTest(current=>({...current,status:next.status}));
   }catch{if(!controller.signal.aborted)setTest(current=>({...current,status:'UNCERTAIN'}));}
  },3000);
  return()=>{clearInterval(timer);controller.abort();};
 },[pending,test?.id]);
 async function send(event){
  event.preventDefault();if(sending||pending||!state.enabled||state.worker_ready===false)return;
  setSending(true);
  try{setTest(await api('/api/settings/smtp/test',{method:'POST',json:{id:crypto.randomUUID(),recipient:recipient.trim(),kind:'notification'}}));setRecipient('');}
  catch(e){setTest({status:e?.status===429?'THROTTLED':'ERROR'});}
  finally{setSending(false);}
 }
 const labels={QUEUED:'Test notification queued.',PENDING:'Test notification queued.',RUNNING:'Sending test notification.',
  ACCEPTED:'The relay accepted the test notification. Check the recipient’s inbox.',FAILED:'Test notification failed. Check SMTP settings.',
  UNCERTAIN:'Delivery uncertain. Check the inbox before retrying.',THROTTLED:'Wait for the previous test to finish.',ERROR:'Could not queue the test notification.'};
 return <Tile><Grid fullWidth><Column sm={4} md={6} lg={8}><Form onSubmit={send}><Stack gap={3}>
  <h2>Send a test notification</h2><p className="settings-section-description">Send a synthetic vulnerability notification. No actual customer or vulnerability data is included.</p>
  {!state.enabled&&<p role="status">Enable SMTP delivery to send a test notification.</p>}
  {state.worker_ready===false&&<p role="status">SMTP service is unavailable.</p>}
  <TextInput id="notification-test-recipient" type="email" labelText="Recipient email address" value={recipient} required maxLength={254}
   disabled={sending||pending} onChange={event=>setRecipient(event.target.value)}/>
  <div><Button kind="secondary" type="submit" disabled={!state.enabled||state.worker_ready===false||sending||pending||!recipient.trim()}>Send test notification</Button></div>
  {test&&<p role="status">{labels[test.status]??labels.ERROR}</p>}
 </Stack></Form></Column></Grid></Tile>;
}

export function NotificationSettings({Page,operator,section,personalOnly=false}){
 const recipients=operator===true&&section==='recipients';
 const legacy=operator===true&&section==='legacy-internal';
 const administrative=recipients||legacy;
 const [state,setState]=useState(null),[loadAttempt,retryLoad]=useState(0);
 useEffect(()=>{
  if(!administrative)return;
  const controller=new AbortController();
  api('/api/settings/smtp',{signal:controller.signal}).then(data=>{if(!controller.signal.aborted)setState(data);})
   .catch(()=>{if(!controller.signal.aborted)setState({unavailable:true});});
  return()=>controller.abort();
 },[administrative,loadAttempt]);
 const items=[['My notifications',notificationSettingsHref],...(operator?[['Recipients',notificationSettingsHref+'/recipients']]:[]),...(legacy?[['Legacy internal',notificationSettingsHref+'/legacy-internal']]:[])];
 return <Page className="settings-subpage notification-settings-page" title="Notifications"
  returnLink={personalOnly?['#/notifications','Notifications']:['#/settings','Settings']}>
  <SectionNavigation label="Notification settings" items={items} current={administrative?notificationSettingsHref+'/'+section:items[0][1]}/>
  <Stack gap={5}>
   {!administrative?<><AdvisorySubscription/><AssignmentNotificationPreferences/></>:<>
    <p className="settings-section-description">Email delivery uses your <Link href="#/settings/smtp">SMTP settings</Link>.</p>
    {!state?<InlineLoading description="Loading notification settings…"/>:state.unavailable&&!state.can_manage_alerts?<Stack gap={3}><InlineNotification kind="error" lowContrast hideCloseButton title="Notification settings are unavailable."/>
     <div><Button kind="secondary" size="sm" onClick={()=>{setState(null);retryLoad(value=>value+1);}}>Retry</Button></div></Stack>:
     state.can_manage_alerts||state.can_manage?legacy?<FindingAlertSettings internalOnly smtpEnabled={state.source==='settings'?state.enabled:null} workerReady={state.worker_ready}/>:<><AdvisoryRecipientSettings smtpEnabled={state.source==='settings'?state.enabled:null} workerReady={state.worker_ready}/><FindingAlertSettings smtpEnabled={state.source==='settings'?state.enabled:null} workerReady={state.worker_ready}/><NotificationTest state={state}/></>:
     <p>Your account cannot manage customer notifications.</p>}
   </>}
  </Stack>
 </Page>;
}
