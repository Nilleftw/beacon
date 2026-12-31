import React,{useEffect,useRef,useState} from 'react';
import {Button,Checkbox,InlineLoading,InlineNotification,Modal,OverflowMenuItem,Select,SelectItem,Stack,Tag,TextInput} from '@carbon/react';
import {Add,Copy} from '@carbon/react/icons';
import {api} from './live-api.mjs';
import {RowOverflowMenu,TableView,useCompactLayout} from './data-table.jsx';
import {formatRegionalDateTime} from './display-datetime.mjs';

const ownPath='/api/account/api-tokens';
const knownScopes={customers_read:'Customers and sites: Read',devices_read:'Devices: Read',devices_write:'Devices: Write',
 advisories_read:'Advisories and findings: Read',models_read:'Models: Read',firmware_read:'Firmware catalog: Read'};
const expiryChoices=[30,90,180,365];
const nameValid=value=>value.trim().length>0&&[...value.trim()].length<=80&&!/[\p{C}]/u.test(value);
const tokenStatus=(item,enabled)=>item.revoked_at?'Revoked':Date.parse(item.expires_at)<=Date.now()?'Expired':
 !enabled||!item.effective_scopes?.length?'No access':'Active';
const dateText=value=>value?formatRegionalDateTime(value):'Not used';
const errorMessages={API_SCOPE_DENIED:'Your permissions have changed. Reload the token list before creating a token.',
 INVALID_API_TOKEN:'Enter a valid name, permission selection and expiration.',
 API_TOKEN_LIMIT:'This account has reached the token record limit.',DEMO_ACTION_DISABLED:'Credential changes are disabled in this demo.'};

function TokenActions({item,compact,onRevoke}){
 const ref=useRef(null);
 return <RowOverflowMenu ref={ref} size={compact?'md':'sm'} aria-label={'Actions for '+item.name} iconDescription={'Actions for '+item.name}>
  <OverflowMenuItem itemText="Revoke" isDelete onClick={()=>onRevoke(item,ref.current)}/>
 </RowOverflowMenu>;
}

export function ApiTokens({Page,principal,returnLink}){
 const admin=Boolean(principal);
 const path=admin?'/api/system/accounts/'+encodeURIComponent(principal)+'/api-tokens':ownPath;
 const compact=useCompactLayout();
 const [data,setData]=useState(null),[loadError,setLoadError]=useState(''),[version,setVersion]=useState(0);
 const [dialog,setDialog]=useState(null),[name,setName]=useState(''),[scopes,setScopes]=useState([]),[days,setDays]=useState(30);
 const [secret,setSecret]=useState(''),[copied,setCopied]=useState(false),[copyFailed,setCopyFailed]=useState(false);
 const [saving,setSaving]=useState(false),[problem,setProblem]=useState(''),[notice,setNotice]=useState(''),[uncertain,setUncertain]=useState(false);
 const launcher=useRef(null),create=useRef(null),inFlight=useRef(false),mounted=useRef(false),requestRef=useRef(null);
 const [touched,setTouched]=useState(false);
 useEffect(()=>{mounted.current=true;return()=>{mounted.current=false;requestRef.current?.abort();};},[]);
 useEffect(()=>{
  const controller=new AbortController();
  setLoadError('');
  api(path,{signal:controller.signal}).then(result=>{
   if(!controller.signal.aborted&&Array.isArray(result.items)&&Array.isArray(result.scopes))setData(result);
   else if(!controller.signal.aborted){setData(null);setLoadError('Token metadata could not be loaded.');}
  },()=>{if(!controller.signal.aborted){setData(null);setLoadError('Token metadata could not be loaded.');}});
  return()=>controller.abort();
 },[path,version]);
 function close(afterRevoke=false){
  if(inFlight.current)return;
  setSecret('');setCopied(false);setCopyFailed(false);setProblem('');setDialog(null);
  requestAnimationFrame(()=>{
   const focus=afterRevoke===true?document.querySelector('main .scenario-table-scroll')??document.getElementById('main-content'):
    launcher.current?.isConnected?launcher.current:create.current?.isConnected?create.current:document.getElementById('main-content');
   focus?.focus({preventScroll:true});
  });
 }
 function beginCreate(event){
  launcher.current=event.currentTarget;setName('');setScopes([]);setDays(30);setTouched(false);setProblem('');setUncertain(false);setDialog({kind:'create'});
 }
 function beginRevoke(item,button){
  launcher.current=button;setProblem('');setUncertain(false);setDialog({kind:'revoke',item});
 }
 async function submit(){
  if(inFlight.current||uncertain)return;
  const creating=dialog?.kind==='create';
  if(!data||data.demo||creating&&(admin||!data.enabled||!nameValid(name)||!scopes.length||scopes.some(scope=>!data.scopes.some(option=>option.id===scope))))return;
  inFlight.current=true;setSaving(true);setProblem('');setNotice('');
  const controller=new AbortController();requestRef.current=controller;
  try{
   if(creating){
    const result=await api(path,{method:'POST',json:{name:name.trim(),scopes,days},signal:controller.signal});
    if(!mounted.current)return;
    if(typeof result?.token!=='string'||!result.token||!result.item)throw Error('Invalid response');
    setSecret(result.token);setCopied(false);setCopyFailed(false);setDialog({kind:'secret'});
    requestAnimationFrame(()=>document.querySelector('[data-token-copy]')?.focus());
   }else{
    await api(path+'/'+encodeURIComponent(dialog.item.id),{method:'DELETE',signal:controller.signal});
    if(!mounted.current)return;
    inFlight.current=false;
    setNotice('API token revoked.');close(true);
   }
   setVersion(value=>value+1);
  }catch(error){
   if(mounted.current){
    if(error.code!=='INVALID_API_TOKEN'){setUncertain(true);setVersion(value=>value+1);}
    setProblem(errorMessages[error.code]||(creating?'Could not confirm token creation. Close this dialog and reload the token list before trying again. Revoke a token created without a copy.':'Could not confirm revocation. Reload the token list to check its status.'));
   }
  }finally{inFlight.current=false;requestRef.current=null;if(mounted.current)setSaving(false);}
 }
 async function copy(){
  try{await navigator.clipboard.writeText(secret);if(mounted.current){setCopied(true);setCopyFailed(false);}}
  catch{if(mounted.current){setCopied(false);setCopyFailed(true);}}
 }
 const labels={...knownScopes,...Object.fromEntries((data?.scopes??[]).map(({id,label})=>[id,label]))};
 const scopeText=values=>values?.length?values.map(id=>labels[id]??id).join('; '):'None';
 const items=data?.items??[];
 const rows=items.map(item=>{
  const status=tokenStatus(item,data.enabled),permissionText=scopeText(item.scopes),effectiveText=scopeText(item.effective_scopes);
  const changed=permissionText!==effectiveText&&!(item.scopes??[]).every(id=>item.effective_scopes?.includes(id));
  const tag=<Tag type={status==='Active'?'green':'gray'} size="sm">{status}</Tag>;
  const duplicate=items.some(other=>other.id!==item.id&&other.name===item.name);
  const identifier='Token ID ending '+String(item.id).slice(-8);
  return {id:item.id,name:compact?<div className="system-record"><strong>{item.name}</strong>{duplicate&&<span>{identifier}</span>}<span>{permissionText}</span>
   {changed&&<span>Current access: {effectiveText}</span>}<span>{tag}</span><span>Created: {dateText(item.created_at)}</span>
   <span>Expires: {dateText(item.expires_at)}</span><span>Last used: {dateText(item.last_used_at)}</span></div>:duplicate?<div className="system-record"><strong>{item.name}</strong><span>{identifier}</span></div>:item.name,
   scopes:<div className="system-record"><span>{permissionText}</span>{changed&&<span>Current access: {effectiveText}</span>}</div>,
   status:tag,created:dateText(item.created_at),expires:dateText(item.expires_at),last:dateText(item.last_used_at),
   action:!data.demo&&!item.revoked_at?<TokenActions item={item} compact={compact} onRevoke={beginRevoke}/>:null,
   searchValues:[item.name,permissionText,effectiveText,status,...(duplicate?[identifier]:[])],
   sortValues:{name:item.name,scopes:permissionText,status,created:item.created_at,expires:item.expires_at,last:item.last_used_at}};
 });
 const canCreate=!admin&&data?.enabled&&!data.demo&&data.scopes.length>0&&data.items.length<100;
 return <Page className="settings-subpage system-page" title="API tokens" returnLink={returnLink} returnThroughHistory={!admin}
  actions={canCreate&&<Button ref={create} renderIcon={Add} onClick={beginCreate}>Create token</Button>}>
  <Stack gap={4}>
   {admin&&data?.account_name&&<p><strong>Account:</strong> {data.account_name}</p>}
   <p>{admin?'Token secrets are available only to their owner when created. Revocation is permanent.':'API tokens are separate from browser sign-in. Permissions cannot exceed your account access. Tokens expire and can be revoked.'}</p>
   {data?.demo?<InlineNotification kind="info" lowContrast hideCloseButton title="Fictional token metadata" subtitle="Token issuance and revocation are disabled in the demo."/>:
    data&&!data.enabled?<InlineNotification kind="info" lowContrast hideCloseButton title="API access is off" subtitle={admin?'This account cannot use programmatic credentials.':'An Operator must enable API access before you can create or use tokens.'}/>:
    data&&!admin&&!data.scopes.length?<InlineNotification kind="info" lowContrast hideCloseButton title="No API permissions available" subtitle="Your account requires a supported resource permission before issuing a token."/>:
    data&&!admin&&data.items.length>=100?<InlineNotification kind="info" lowContrast hideCloseButton title="Token record limit reached"/>:null}
   {notice&&<InlineNotification kind="success" lowContrast hideCloseButton title={notice}/>}
   {loadError?<Stack gap={3}><InlineNotification kind="error" lowContrast hideCloseButton title={loadError}/><div>
    <Button size="sm" kind="secondary" onClick={()=>setVersion(value=>value+1)}>Retry</Button></div></Stack>:
    !data?<InlineLoading description="Loading API tokens…"/>:
    <section aria-label="API token list"><TableView id={admin?'managed-api-tokens':'account-api-tokens'} title="API tokens" searchLabel="Search API tokens" rows={rows}
     headers={ [['name','Name'],['scopes','Permissions'],['status','Status'],['created','Created'],['expires','Expires'],['last','Last used'],['action','Actions',false]] }
     rowHeader="name" compactColumns={['name','action']} compactSearch={compact} countLabels={['token','tokens']}
     emptyMessage={!rows.length?"No API tokens recorded.":undefined}/></section>}
  </Stack>
  {dialog?.kind==='create'&&<Modal open size="sm" modalHeading="Create API token" primaryButtonText={saving?'Creating…':'Create token'}
   secondaryButtonText="Cancel" selectorPrimaryFocus="#api-token-name" primaryButtonDisabled={saving||uncertain||!nameValid(name)||!scopes.length}
   onRequestSubmit={submit} onRequestClose={close}>
   <Stack gap={4}>
    <TextInput id="api-token-name" labelText="Token name" value={name} maxLength={80} onBlur={()=>setTouched(true)}
     disabled={saving||uncertain} helperText="Identify the application using this token."
     invalid={touched&&!nameValid(name)} invalidText="Use 1–80 characters without control characters."
     onChange={event=>{setName(event.target.value);setProblem('');}}/>
    <Select id="api-token-expiry" labelText="Expires after" value={String(days)} disabled={saving||uncertain}
     onChange={event=>{setDays(Number(event.target.value));setProblem('');}}>
     {expiryChoices.map(value=><SelectItem key={value} value={String(value)} text={value+' days'}/>)}
    </Select>
    <fieldset><legend className="cds--label">Permissions</legend>
     {data?.scopes.map(option=><Checkbox key={option.id} id={'api-token-scope-'+option.id} labelText={option.label}
      checked={scopes.includes(option.id)} disabled={saving||uncertain} onChange={(_, {checked})=>{
       setScopes(previous=>checked?[...previous,option.id]:previous.filter(value=>value!==option.id));setProblem('');
      }}/>)}
    </fieldset>
    <p>Select only the permissions needed by the integration. Select Read as well as Write if it must read records.</p>
    {problem&&<InlineNotification kind="error" lowContrast hideCloseButton title={problem}/>}
   </Stack>
  </Modal>}
  {dialog?.kind==='secret'&&<Modal open passiveModal size="sm" modalHeading="API token created" onRequestClose={close}
   selectorPrimaryFocus="[data-token-copy]">
   <Stack gap={4}>
    <p>Copy your token now and store it securely. Beacon cannot show the token again. Closing this dialog discards this copy.</p>
    <div><Button data-token-copy="" renderIcon={Copy} onClick={copy}>Copy token</Button></div>
    {copied&&<InlineNotification kind="success" lowContrast hideCloseButton title="Token copied."/>}
    {copyFailed&&<InlineNotification kind="error" lowContrast hideCloseButton title="Could not copy the token." subtitle="Retry from a trusted secure browser. If you cannot copy it, revoke the token and create a replacement."/>}
    <div><Button kind="secondary" onClick={close}>Done</Button></div>
   </Stack>
  </Modal>}
  {dialog?.kind==='revoke'&&<Modal open danger size="sm" modalHeading="Revoke API token" primaryButtonText={saving?'Revoking…':'Revoke'}
   secondaryButtonText="Cancel" primaryButtonDisabled={saving||uncertain} onRequestSubmit={submit} onRequestClose={close}>
   <Stack gap={4}><p>Revoke <strong>{dialog.item.name}</strong>? Applications using this credential will lose access. Revocation cannot be undone.</p>
    <p>Created: {dateText(dialog.item.created_at)}<br/>Token ID ending {String(dialog.item.id).slice(-8)}</p>
    {problem&&<InlineNotification kind="error" lowContrast hideCloseButton title={problem}/>}
   </Stack>
  </Modal>}
 </Page>;
}
