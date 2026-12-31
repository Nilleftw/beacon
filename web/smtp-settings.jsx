import React,{useEffect,useState} from 'react';
import {Button,Column,Form,Grid,InlineLoading,InlineNotification,PasswordInput,Select,SelectItem,Stack,TextInput,Tile,Toggle} from '@carbon/react';
import {api} from './live-api.mjs';

const path='/api/settings/smtp';
const testLabels={
 WORKER_MISSING:'The SMTP diagnostic service is unavailable. Check whether Beacon is offline or the smtp service has stopped.',
 QUEUED:'Test email queued. Waiting to send.',
 PENDING:'Test email queued. Waiting to send.',
 RUNNING:'Sending the test email.',
 ACCEPTED:'The relay accepted the test email. Check the inbox to confirm delivery.',
 FAILED:'The test email could not be sent. Check the SMTP settings and relay logs.',
 UNCERTAIN:'Beacon could not confirm whether the relay accepted the message. Check the inbox before trying again.',
};
const fields=data=>({enabled:data.enabled===true,host:data.host??'',port:String(data.port??587),
 tls:data.tls??'starttls',sender:data.sender??'',username:data.username??''});

export function SmtpSettings({Page}){
 const [state,setState]=useState(null),[loadAttempt,retryLoad]=useState(0),[form,setForm]=useState(()=>fields({}));
 const [password,setPassword]=useState(''),[busy,setBusy]=useState(false),[notice,setNotice]=useState(null);
 const [recipient,setRecipient]=useState(''),[test,setTest]=useState(null),[sending,setSending]=useState(false);
 const saved=state&&fields(state);
 const dirty=Boolean(saved&&(password||Object.keys(saved).some(key=>saved[key]!==form[key])));
 const testPending=test&&['QUEUED','PENDING','RUNNING'].includes(test.status);
 useEffect(()=>{
  if(!testPending)return;
  const controller=new AbortController();
  const started=Date.now();
  const timer=setInterval(async()=>{
   if(Date.now()-started>180000){
    setTest(current=>current?.id===test.id?{...current,status:'UNCERTAIN'}:current);
    return;
   }
   try{
    const next=await api(path+'/test/'+test.id,{signal:controller.signal});
    if(!controller.signal.aborted)setTest(current=>current?.id===test.id?{...current,status:next.status}:current);
   }catch{
    if(!controller.signal.aborted)setTest(current=>current?.id===test.id?{...current,status:'UNCERTAIN'}:current);
   }
  },3000);
  return ()=>{clearInterval(timer);controller.abort();};
 },[test?.id,testPending]);
 async function sendTest(event){
  event.preventDefault();
  if(sending||busy||dirty||testPending||!state?.enabled||state.worker_ready===false)return;
  setSending(true);setNotice(null);
  try{
   const next=await api(path+'/test',{method:'POST',json:{id:crypto.randomUUID(),recipient:recipient.trim()}});
   setTest(next);setRecipient('');
  }catch(error){
   setTest({status:error?.code==='SMTP_WORKER_UNAVAILABLE'?'WORKER_MISSING':error?.status===429?'THROTTLED':'ERROR'});
  }finally{setSending(false);}
 }
 function apply(data){
  setState(data);
  setForm(fields(data));
  setPassword('');
 }
 useEffect(()=>{
  const controller=new AbortController();
  api(path,{signal:controller.signal}).then(data=>{
   if(!controller.signal.aborted)apply(data);
  }).catch(()=>{
   if(!controller.signal.aborted)setState({unavailable:true});
  });
  return ()=>controller.abort();
 },[loadAttempt]);
 useEffect(()=>{
  if(!state?.can_manage||state.worker_ready==null)return;
  const controller=new AbortController();
  const timer=setInterval(async()=>{
   try{
    const next=await api(path,{signal:controller.signal});
    if(!controller.signal.aborted)setState(current=>({...current,worker_ready:next.worker_ready}));
   }catch{/* The server checks availability again before queueing. */}
  },10000);
  return ()=>{clearInterval(timer);controller.abort();};
 },[state?.can_manage,state?.worker_ready]);
 const update=(key,value)=>setForm(current=>({...current,[key]:value}));
 async function save(event){
  event.preventDefault();
  if(busy||!state.can_manage)return;
  setBusy(true);setNotice(null);
  try{
   const json={...form,host:form.host.trim(),sender:form.sender.trim(),username:form.username.trim(),port:Number(form.port)};
   if(password&&json.username)json.password=password;
   const data=await api(path,{method:'PUT',json});
   apply(data);
   setNotice({kind:'success',title:data.enabled?(data.worker_ready===false?'SMTP settings saved.':'SMTP settings saved. You can now send a test email.'):
    'SMTP settings saved with delivery off. Turn on SMTP delivery and save to send a test email.',
    subtitle:'No email was sent.'});
  }catch(error){
   setNotice({kind:'error',title:'Could not save SMTP settings.',subtitle:error?.status===422?
    'Check the server, port, encryption and sender. If you changed the server, port, encryption or username, re-enter the password or token.':
    'Try again. If this keeps happening, ask the Beacon administrator to check the server configuration.'});
   setPassword('');
  }finally{setBusy(false);}
 }
 return <Page title="SMTP"
  returnLink={['#/settings','Settings']}>
  <Tile aria-label="SMTP"><Grid fullWidth><Column sm={4} md={6} lg={8}><Stack gap={4}>
  {!state?<InlineLoading description="Loading SMTP settings…"/>:state.unavailable?<Stack gap={3}><InlineNotification kind="error" lowContrast hideCloseButton title="SMTP settings are unavailable."/>
   <div><Button kind="secondary" size="sm" onClick={()=>{setState(null);retryLoad(value=>value+1);}}>Retry</Button></div></Stack>:
   <p role="status">{state.source==='settings'?(state.enabled?'Saved status: SMTP delivery is on.':'Saved status: SMTP delivery is off.'):
    'No settings saved here. Beacon uses the SMTP configuration on the server, if one is set.'}</p>}
  {state&&!state.unavailable&&!state.can_manage&&<p>{state.managed?'Your account cannot edit SMTP settings or send a test email.':'This installation does not allow SMTP settings to be edited here.'}</p>}
  {state?.can_manage&&<Form aria-label="SMTP settings" onSubmit={save}><Stack gap={4}>
   <Toggle id="smtp-enabled" labelText="SMTP delivery" labelA="Off" labelB="On" toggled={form.enabled}
    disabled={busy} onToggle={value=>update('enabled',value)}/>
   <TextInput id="smtp-host" labelText="SMTP server" helperText="Use the relay hostname or IP address, without a URL or port." required maxLength={253} value={form.host}
    disabled={busy} onChange={event=>update('host',event.target.value)}/>
   <Select id="smtp-tls" labelText="Encryption" value={form.tls} disabled={busy} onChange={event=>{
    const tls=event.target.value;
    setForm(current=>({...current,tls,port:['465','587'].includes(current.port)?(tls==='implicit'?'465':'587'):current.port}));
   }}>
    <SelectItem value="starttls" text="STARTTLS"/>
    <SelectItem value="implicit" text="Implicit TLS"/>
   </Select>
   <TextInput id="smtp-port" labelText="Port" type="number" min={1} max={65535} required value={form.port}
    disabled={busy} onChange={event=>update('port',event.target.value)}/>
   <TextInput id="smtp-sender" labelText="From address" helperText="Use a sender address accepted by your relay." type="email" required maxLength={254} value={form.sender}
    disabled={busy} onChange={event=>update('sender',event.target.value)}/>
   <TextInput id="smtp-username" labelText="Username (optional)" maxLength={256} value={form.username}
    autoComplete="off" disabled={busy} onChange={event=>{
     update('username',event.target.value);if(!event.target.value)setPassword('');
    }}/>
   {form.username.trim()&&<PasswordInput id="smtp-password" labelText="Password or SMTP token" maxLength={1024}
    helperText={state.secret_set?'Leave blank to keep the saved credential if the server, port, encryption and username are unchanged.':
     undefined} value={password}
    autoComplete="new-password" disabled={busy} onChange={event=>setPassword(event.target.value)}/>}
   {dirty&&<p role="status">Save your changes before sending a test email.</p>}
   <div><Button type="submit" disabled={busy}>{busy?'Saving…':'Save SMTP settings'}</Button></div>
  {notice?.kind==='success'&&!dirty&&<p role="status">{notice.title} {notice.subtitle}</p>}
  {notice?.kind==='error'&&<InlineNotification hideCloseButton {...notice}/>}
  </Stack></Form>}
  {state?.can_manage&&state.enabled&&<Form aria-label="Send a test email" onSubmit={sendTest}><Stack gap={3}>
   <h3>Send a test email</h3>
   {state.worker_ready===false&&<p role="status">{testLabels.WORKER_MISSING}</p>}
   <TextInput id="smtp-test-recipient" labelText="Recipient email address" type="email" required maxLength={254}
    value={recipient} disabled={sending||testPending} onChange={event=>setRecipient(event.target.value)}/>
   <div><Button kind="secondary" type="submit" disabled={busy||dirty||sending||testPending||state.worker_ready===false}>Send test email</Button></div>
   {test&&<p role="status">{testLabels[test.status]??(test.status==='THROTTLED'?
    'Wait for the previous test to finish before sending another.':'Could not queue the test email.')}</p>}
  </Stack></Form>}
  </Stack></Column></Grid></Tile>
 </Page>;
}
