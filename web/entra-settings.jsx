import React,{useEffect,useRef,useState} from 'react';
import {Button,Column,Dropdown,Form,Grid,InlineLoading,InlineNotification,Modal,PasswordInput,Stack,Tag,TextInput,Tile,Toggle} from '@carbon/react';
import {Copy,Launch} from '@carbon/react/icons';
import {api} from './live-api.mjs';

const path='/api/settings/entra';
const initialFields=config=>({tenant_id:config?.tenant_id??'',client_id:config?.client_id??'',client_secret:''});
const idPattern='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';

function GraphAuthorization(){
 const endpoint=path+'/advisory-sync';
 const [state,setState]=useState(null),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 const [client,setClient]=useState(''),[secret,setSecret]=useState(''),[person,setPerson]=useState(null);
 const [editing,setEditing]=useState(false),[confirm,setConfirm]=useState(false);
 const pending=useRef(false);
 useEffect(()=>{
  let stopped=false;
  async function load(){
   try{
    const next=await api(endpoint);
    if(!stopped){setState(next);setClient(next.draft?.client_id??'');setEditing(!next.draft);}
   }catch{if(!stopped)setError('Could not load notification authorization settings.');}
  }
  void load();return()=>{stopped=true;};
 },[]);
 useEffect(()=>{
  if(state?.test!=='PENDING')return;
  let stopped=false;
  const timer=setInterval(async()=>{
   try{const next=await api(endpoint);if(!stopped)setState(next);}catch{if(!stopped)setError('Could not check the Microsoft Graph test result.');}
  },2000);
  return()=>{stopped=true;clearInterval(timer);};
 },[state?.test]);
 async function mutate(operation,payload){
  if(pending.current)return;
  pending.current=true;setBusy(true);setError('');
  try{
   const next=await api(endpoint+(operation==='save'?'':'/'+operation),{method:operation==='save'?'PUT':'POST',json:payload});
   setState(next);setSecret('');setEditing(false);setConfirm(false);
  }catch{setSecret('');setError(operation==='save'?'Could not save this Graph configuration. Use a separate application and its secret Value.':
   operation==='test'?'Could not start the test. Select a user who has signed in to Beacon.':
   'Could not change notification authorization. Check the current configuration and test.');}
  finally{pending.current=false;setBusy(false);}
 }
 function save(event){event.preventDefault();void mutate('save',{client_id:client.trim(),client_secret:secret,revision:state.draft?.revision??null});}
 const ready=state?.test==='ALLOWED'&&state.test_fresh&&state.worker_ready;
 if(!state)return error?<InlineNotification kind="error" title={error} lowContrast hideCloseButton/>:<InlineLoading description="Loading notification authorization…"/>;
 return <Tile className="entra-graph-settings" role="region" aria-label="Microsoft advisory notification authorization"><Grid fullWidth><Column sm={4} md={6} lg={8}><Stack gap={4}>
  <h2>Advisory notification authorization</h2>
  <div role="status"><Tag type={state.enabled?'green':'gray'}>{state.enabled?'On':'Off'}</Tag></div>
  <p className="settings-section-description">Enable automatic access checks for Microsoft accounts that opt in to advisory notifications. This requires a separate Microsoft Entra application with read-only Microsoft Graph application permissions.</p>
  {!state.available?<InlineNotification kind="info" lowContrast title="Notification authorization is unavailable in this deployment." hideCloseButton/>:<>
   <p className="settings-section-description">Grant admin consent for Application.Read.All and User.Read.All on the separate app registration. Assign Beacon app roles directly to users; group-only assignments are not supported. Local sign-in and local notifications are unaffected.</p>
   <a className="cds--link" href="https://github.com/Nilleftw/beacon/blob/main/docs/vulnerability-notifications.md" target="_blank" rel="noopener noreferrer">Configuration guide <Launch size={16}/></a>
   {error&&<InlineNotification kind="error" lowContrast title={error} hideCloseButton/>}
   {editing?<Form onSubmit={save}><Stack gap={4}>
    {state.enabled&&<InlineNotification kind="warning" title="Saving changes pauses Microsoft notifications and clears existing enrollments." lowContrast hideCloseButton/>}
    <TextInput id="entra-graph-client" labelText="Graph application (client) ID" required pattern={idPattern} maxLength={36} value={client} onChange={event=>setClient(event.target.value)} disabled={busy}/>
    <PasswordInput id="entra-graph-secret" labelText="Graph client secret" autoComplete="new-password" value={secret} onChange={event=>setSecret(event.target.value)} required={client!==state.draft?.client_id} maxLength={4096} disabled={busy}
     helperText={client===state.draft?.client_id?'Leave blank to retain the saved value.':'Enter the secret Value, not its Secret ID. Beacon does not display saved secrets.'}/>
    <div className="entra-draft-actions"><Button type="submit" size="md" disabled={busy}>Save draft</Button><Button size="md" kind="secondary" disabled>Test Graph access</Button>{state.draft&&<Button kind="ghost" size="md" disabled={busy} onClick={()=>{setEditing(false);setSecret('');setClient(state.draft.client_id);}}>Cancel</Button>}</div>
   </Stack></Form>:<>
    <TextInput id="entra-graph-saved-id" labelText="Graph application (client) ID" readOnly value={state.draft?.client_id??''}/>
    {!state.matching&&<InlineNotification kind="warning" lowContrast title="Save and test this configuration again because Microsoft sign-in or the installation changed." hideCloseButton/>}
    {!state.enabled&&state.matching&&<Stack gap={3}>
     <Dropdown id="entra-graph-test-person" titleText="Test Microsoft account" label="Select an account" items={state.candidates??[]} selectedItem={person}
      itemToString={item=>item?item.name+(item.handle&&item.handle!==item.name?' ('+item.handle+')':''):''} onChange={({selectedItem})=>setPerson(selectedItem)} disabled={busy||state.test==='PENDING'}/>
     {!state.candidates?.length&&<p>Sign in once with an authorized Microsoft account, then return here.</p>}
     {state.test==='PENDING'&&<InlineLoading description="Checking Microsoft Graph access…"/>}
     {state.test==='ALLOWED'&&<InlineNotification kind="success" lowContrast title="Graph access test passed." subtitle="The selected account has a supported direct role and is enabled." hideCloseButton/>}
     {['DENIED','UNAVAILABLE'].includes(state.test)&&<InlineNotification kind="error" lowContrast title="Graph access test did not pass." subtitle="Check the permissions, admin consent and direct role for the selected account." hideCloseButton/>}
     <div className="entra-draft-actions"><Button size="md" kind="secondary" disabled={!person||busy||state.test==='PENDING'} onClick={()=>mutate('test',{revision:state.draft.revision,person:person.id})}>Test Graph access</Button>
      <Button size="md" disabled={!ready||busy} onClick={()=>mutate('enable',{revision:state.draft.revision})}>Enable notifications</Button></div>
    </Stack>}
    {state.enabled&&<p className="settings-section-description">Microsoft subscribers are checked automatically before mail is sent. If authorization cannot be confirmed, no message is sent.</p>}
    <div className="entra-draft-actions"><Button size="md" kind="ghost" disabled={busy} onClick={()=>setEditing(true)}>Edit draft</Button>
     {state.enabled&&<Button size="md" kind="danger--ghost" disabled={busy} onClick={()=>setConfirm(true)}>Disable authorization</Button>}</div>
   </>}
  </>}
 </Stack></Column></Grid>
 {confirm&&<Modal open danger modalHeading="Disable Microsoft notification authorization?" primaryButtonText="Disable authorization" secondaryButtonText="Cancel" onRequestClose={()=>setConfirm(false)} onRequestSubmit={()=>mutate('disable',{revision:state.draft.revision})}>
  <p>Microsoft subscriptions and pending notifications are stopped. Local notifications are unaffected. Subscribers will need to enroll again after authorization is enabled.</p>
 </Modal>}
 </Tile>;
}

function EntraConfiguration(){
 const [state,setState]=useState(null),[loadError,setLoadError]=useState(false),[busy,setBusy]=useState('');
 const [fields,setFields]=useState(initialFields),[editing,edit]=useState(false),[notice,setNotice]=useState(null);
 const [testRevision,setTestRevision]=useState(null),[testLink,setTestLink]=useState(null);
 const [confirm,showConfirm]=useState(false);
 const pending=useRef(false),copy=useRef(null),heading=useRef(null),form=useRef(null),disableLauncher=useRef(null);
 const setMessage=(kind,title,subtitle)=>setNotice({kind,title,subtitle});

 useEffect(()=>{
  const controller=new AbortController();
  api(path,{signal:controller.signal}).then(data=>{
   if(!controller.signal.aborted){setState(data);setFields(initialFields(data.draft??data.active_config));edit(!data.draft&&!data.active);}
  }).catch(()=>{if(!controller.signal.aborted)setLoadError(true);});
  return()=>controller.abort();
 },[]);

 function focus(ref){requestAnimationFrame(()=>ref.current?.focus({preventScroll:true}));}
 function startEditing(){
  setFields(initialFields(state.draft??state.active_config));setNotice(null);edit(true);
  requestAnimationFrame(()=>form.current?.querySelector('input')?.focus());
 }
 function clearTest(){setTestRevision(null);setTestLink(null);}
 async function run(action,fn,onError){
  if(pending.current)return;
  pending.current=true;setBusy(action);setNotice(null);
  try{await fn();}catch(error){
   if(onError)onError();
   if(error?.code==='ENTRA_SETUP_ORIGIN_REQUIRED'){
    setMessage('error','Open Beacon using the same address as the redirect URI, then test again.');
    return;
   }
   const explanation={ENTRA_TENANT_LOCKED:'Changing the active Entra directory requires a migration on the Beacon server.',
    ENTRA_SECRET_REQUIRED:'Enter a client secret for this app registration.',
    ENTRA_INVALID_SETTINGS:'Check the IDs and client secret.',
    ENTRA_TEST_REQUIRED:'Test the saved draft before enabling it.',
    ENTRA_PROVIDER_UNAVAILABLE:'Could not reach Microsoft. Try again when it is available.'}[error?.code];
   if(explanation){setMessage('error',explanation);return;}
   setMessage('error',error?.status===409?'The saved configuration changed.':
    {save:'Could not save this draft.',test:'Could not start the test sign-in.',enable:'Could not enable Microsoft sign-in.',
     disable:'Could not disable Microsoft sign-in.',refresh:'Could not refresh the sign-in status.'}[action],
    error?.status===409?'Refresh the status and try again.':undefined);
  }finally{pending.current=false;setBusy('');}
 }
 async function refresh({quiet=false}={}){
  await run('refresh',async()=>{
   const next=await api(path);
   setState(next);
   if(testRevision&&next.draft?.revision!==testRevision){
    clearTest();setMessage('info','The draft changed while you were testing.','Test the currently saved draft before enabling it.');
   }else if(testRevision&&next.draft?.tested){
    clearTest();setMessage('success','Microsoft test sign-in passed.',next.active?'Apply the tested draft to replace the active settings.':'Turn on Microsoft sign-in to activate the tested draft.');
   }else if(testRevision&&!quiet)setMessage('info','Test sign-in not confirmed.','Finish the sign-in in the other tab, then check again.');
  });
 }

 useEffect(()=>{
  if(!testRevision||testLink)return;
  const onFocus=()=>{void refresh({quiet:true});};
  window.addEventListener('focus',onFocus);
  return()=>window.removeEventListener('focus',onFocus);
 },[testRevision,testLink]);

 async function save(event){
  event.preventDefault();
  await run('save',async()=>{
   await api(path,{method:'PUT',json:{tenant_id:fields.tenant_id.trim(),client_id:fields.client_id.trim(),client_secret:fields.client_secret,expected_revision:state.draft?.revision??null}});
   const next=await api(path);
   setState(next);setFields(initialFields(next.draft));edit(false);clearTest();
   setMessage('success','Draft saved.','Test Microsoft sign-in before enabling it.');focus(heading);
  },()=>setFields(current=>({...current,client_secret:''})));
 }

 async function test(){
  if(pending.current||!state.draft)return;
  const revision=state.draft.revision;
  const popup=window.open('about:blank','_blank');
  if(popup)popup.opener=null;
  await run('test',async()=>{
   const {url}=await api(path+'/test',{method:'POST',json:{revision}});
   // Only accept a local auth route or Microsoft's tenant authorize endpoint.
   if(typeof url!=='string')throw new Error('Invalid test URL');
   const target=new URL(url,location.origin);
   const localAuth=target.origin===location.origin&&target.pathname.startsWith('/auth/');
   const microsoft=target.origin==='https://login.microsoftonline.com'&&/^\/[a-fA-F0-9-]+\/oauth2\/v2\.0\/authorize$/.test(target.pathname);
   if((!localAuth&&!microsoft)||target.username||target.password||target.hash)
    throw new Error('Invalid test URL');
   if(popup&&!popup.closed)popup.location.replace(target.href);
   else setTestLink(target.href);
   setTestRevision(revision);
   setMessage('info','Complete your Microsoft sign-in in the new tab.','Return here and select Check test result. This test does not change your Beacon session.');
  },()=>popup?.close());
 }

 async function promote(enable){
  if(!state?.available||state.managed||pending.current||testRevision||
   (enable?editing||!state.draft?.tested||state.draft.revision===state.active_config?.revision:!state.active))return;
  await run(enable?'enable':'disable',async()=>{
   await api(path+(enable?'/enable':'/disable'),{method:'POST',json:{revision:enable?state.draft.revision:state.active_config?.revision}});
   const next=await api(path);
   setState(next);setFields(initialFields(next.draft??next.active_config));edit(!next.draft&&!next.active);clearTest();
   if(!enable)showConfirm(false);
   setMessage('success',enable?'Microsoft sign-in is enabled.':'Microsoft sign-in is disabled.','Local sign-in remains available.');focus(heading);
  });
 }

 async function copyUri(){
  try{await navigator.clipboard.writeText(state.redirect_uri);setMessage('success','Redirect URI copied.');}
  catch{copy.current?.select();setMessage('info','Redirect URI selected.','Copy it using your browser or keyboard.');}
 }

 const draft=state?.draft;
 const pendingDraft=draft&&draft.revision!==state?.active_config?.revision;
 const canEnable=Boolean(pendingDraft&&draft.tested&&!editing);
 const switchDisabled=Boolean(state?.managed||!state?.available||busy||testRevision||(!state?.active&&!canEnable));
 function toggleSignIn(checked){
  if(switchDisabled||pending.current||confirm)return;
  if(checked&&!state.active&&canEnable)void promote(true);
  else if(!checked&&state.active){disableLauncher.current=document.getElementById('entra-sign-in-enabled');showConfirm(true);}
 }
 const preserveSecret=[draft,state?.active_config].some(config=>config?.tenant_id===fields.tenant_id.trim()&&config?.client_id===fields.client_id.trim());
 return <Stack gap={5}><Tile role="region" aria-label="Microsoft Entra ID"><Grid fullWidth><Column sm={4} md={6} lg={8}><Stack gap={5}>
  <h2 tabIndex={-1} ref={heading}>Microsoft Entra ID</h2>
  {!state&&!loadError?<InlineLoading description="Loading single sign-on settings…"/>:loadError?
   <InlineNotification kind="error" lowContrast title="Single sign-on settings are unavailable." hideCloseButton/>:<>
   <Toggle id="entra-sign-in-enabled" labelText="Microsoft sign-in" labelA="Off" labelB="On"
    toggled={state.active===true} disabled={switchDisabled} aria-describedby="entra-sign-in-prerequisite" onToggle={toggleSignIn}/>
   <p id="entra-sign-in-prerequisite" className="settings-section-description">{state.managed?'Managed by the server.':!state.available?'Single sign-on setup is unavailable.':state.active?'Microsoft sign-in is active.':canEnable?'The saved draft passed the test. Turn on Microsoft sign-in to activate it.':'Save and test a configuration draft before turning on Microsoft sign-in.'} Local sign-in remains available. Saving a draft does not change the active sign-in settings.</p>
   {!state.managed&&<p className="settings-section-description">Assign a Microsoft Entra application role to each user before testing: Beacon.Viewer, Beacon.Technician or Beacon.Operator.</p>}


   {state.managed&&<p>Microsoft sign-in is configured on the Beacon server and cannot be changed here.</p>}
   {!state.available&&!state.managed&&<InlineNotification kind="info" lowContrast title="Setup is unavailable."
    subtitle="Set Beacon’s external HTTPS address and allow single sign-on setup on the server first." hideCloseButton/>}
   {state.redirect_uri&&<Stack gap={3}>
    <TextInput id="entra-redirect-uri" labelText="Redirect URI" readOnly value={state.redirect_uri} ref={copy}
     helperText="In Microsoft Entra, add this exact URL as a Web redirect URI on the app registration for this directory."/>
    <div><Button kind="ghost" size="sm" renderIcon={Copy} onClick={copyUri}>Copy redirect URI</Button></div>
   </Stack>}
   {notice&&<InlineNotification lowContrast hideCloseButton {...notice}/>}
   {state.available&&!state.managed&&<>
    {state.active_config&&<Stack gap={3}>
     <h3>Active configuration</h3>
     <TextInput id="entra-active-tenant" labelText="Active directory (tenant) ID" readOnly value={state.active_config.tenant_id}/>
     <TextInput id="entra-active-client" labelText="Active application (client) ID" readOnly value={state.active_config.client_id}/>
    </Stack>}
    {editing?<Form ref={form} onSubmit={save}><Stack gap={4}>
     <h3>Configuration draft</h3>
     <TextInput id="entra-tenant" labelText="Directory (tenant) ID" required pattern={idPattern} maxLength={36} disabled={Boolean(busy)}
      value={fields.tenant_id} onChange={event=>setFields({...fields,tenant_id:event.target.value})}/>
     <TextInput id="entra-client" labelText="Application (client) ID" required pattern={idPattern} maxLength={36} disabled={Boolean(busy)}
      value={fields.client_id} onChange={event=>setFields({...fields,client_id:event.target.value})}/>
     <PasswordInput id="entra-secret" labelText="Client secret" autoComplete="new-password" required={!preserveSecret} maxLength={4096} disabled={Boolean(busy)}
      helperText={preserveSecret?"Leave blank to keep the saved secret. To replace it, enter the new secret Value, not its Secret ID.":"Enter the secret Value, not the Secret ID. Beacon does not display saved secrets."} value={fields.client_secret}
      onChange={event=>setFields({...fields,client_secret:event.target.value})}/>
     <div className="entra-draft-actions"><Button size="md" type="submit" disabled={Boolean(busy)}>{busy==='save'?'Saving…':'Save draft'}</Button>
      <Button kind="secondary" size="md" type="button" renderIcon={Launch} disabled>Test Microsoft sign-in</Button>
      {(draft||state.active)&&<Button kind="ghost" size="md" type="button" disabled={Boolean(busy)}
       onClick={()=>{setFields(initialFields(draft??state.active_config));edit(false);focus(heading);}}>Cancel</Button>}</div>
    </Stack></Form>:pendingDraft?<Stack gap={4}>
     <h3>Saved draft</h3>
     <TextInput id="entra-draft-tenant" labelText="Draft directory (tenant) ID" readOnly value={draft.tenant_id}/>
     <TextInput id="entra-draft-client" labelText="Draft application (client) ID" readOnly value={draft.client_id}/>
     <p>{draft.tested?'Test sign-in passed.':'Test sign-in required.'} The client secret is stored and cannot be viewed.</p>
     <div>{draft.tested?(state.active&&<Button size="md" disabled={Boolean(busy||testRevision)} onClick={()=>promote(true)}>Apply tested draft</Button>):
      <Button size="md" renderIcon={Launch} disabled={Boolean(busy)} onClick={test}>Test Microsoft sign-in</Button>}
      <Button size="md" kind="ghost" disabled={Boolean(busy)} onClick={startEditing}>Edit draft</Button></div>
     {testLink&&<div><Button size="md" kind="tertiary" renderIcon={Launch} href={testLink} target="_blank" rel="noopener noreferrer">Open test sign-in</Button></div>}
     {(testRevision||notice?.title==='The saved configuration changed.')&&<div><Button size="md" kind="tertiary"
      disabled={Boolean(busy)} onClick={()=>refresh()}>{testRevision?'Check test result':'Refresh status'}</Button></div>}
    </Stack>:<div><Button size="md" onClick={startEditing} disabled={Boolean(busy)}>{state.active?'Edit configuration':'Create new draft'}</Button></div>}
   </>}
  </>}
 </Stack></Column></Grid>
 {confirm&&<Modal open modalHeading="Disable Microsoft sign-in?" primaryButtonText="Disable"
  secondaryButtonText="Cancel" launcherButtonRef={disableLauncher} primaryButtonDisabled={Boolean(busy)} onRequestClose={()=>{if(!busy){showConfirm(false);focus(disableLauncher);}}}
  onRequestSubmit={()=>promote(false)}>
  <p>Existing Microsoft sessions will end. Users can still sign in locally.</p>
  {notice?.kind==='error'&&<InlineNotification lowContrast hideCloseButton {...notice}/>}
 </Modal>}
 </Tile>{state?.active&&!state?.managed&&<GraphAuthorization/>}</Stack>;
}

export function EntraSettings({Page,operator}){
 const result=new URLSearchParams(location.search).get('entra-test');
 const returning=['passed','failed','missing-role'].includes(result);
 return <Page title="Single sign-on" description="Set up and test Microsoft Entra ID sign-in for Beacon.">
  {operator&&returning?<Stack gap={4}>
   <InlineNotification lowContrast kind={result==='passed'?'success':'error'} hideCloseButton
    title={result==='passed'?'Microsoft test sign-in passed.':result==='missing-role'?'Microsoft sign-in worked, but no Beacon role is assigned.':'Microsoft test sign-in did not pass.'}
    subtitle={result==='missing-role'?'Assign Beacon.Viewer, Beacon.Technician or Beacon.Operator in Microsoft Entra, then test again.':'Close this tab and check the test result in the original Beacon settings tab.'}/>
   <div><Button size="md" kind="secondary" onClick={()=>window.close()}>Close test tab</Button></div>
  </Stack>:operator?<EntraConfiguration/>:<InlineNotification kind="info" lowContrast title="Your account does not have permission to manage single sign-on." hideCloseButton/>}
 </Page>;
}
