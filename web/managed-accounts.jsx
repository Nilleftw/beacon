import React,{useEffect,useRef,useState} from 'react';
import {Button,Checkbox,InlineLoading,InlineNotification,Modal,OverflowMenuItem,Select,SelectItem,Stack,UnorderedList,ListItem,Table,TableBody,TableCell,TableHead,TableHeader,TableRow,TextInput} from '@carbon/react';
import {Add,Copy} from '@carbon/react/icons';
import {automationApiUiEnabled} from './release-features.mjs';
import {api,readPages} from './live-api.mjs';
import {RowOverflowMenu,TableView,useCompactLayout} from './data-table.jsx';

const actionNames={grantMail:'Allow advisory email',revokeMail:'Revoke advisory email',reset:'Reset password',profile:'Edit account',entraComment:'Edit account',create:'Create account',block:'Block account',unblock:'Unblock account',remove:'Remove account',roles:'Assign roles',team:'Assign team',custom:'Create role',api:'API access','resend-invitation':'Resend invitation','cancel-invitation':'Revoke invitation'};
const presets=[
 ['operator','Operator'],['technician','Technician'],['viewer','Viewer'],
];
// A preset's implicit permissions are inherited; only its highest explicit role is stored.
const presetIds=presets.map(([id])=>id);
const highestPreset=roles=>presetIds.find(id=>roles.includes(id));
const canonicalRoles=roles=>{
 const highest=highestPreset(roles);
 return [...(highest?[highest]:[]),...roles.filter(id=>!presetIds.includes(id))];
};

const permissionAreas=[['overview','Overview',false],['advisories','Advisories and remediation',true],['customers','Customers and sites',true],['devices','Devices',true],['firmware','Firmware catalog',false],['models','Models',true],['settings','Settings',false],['audit','Audit log',false]];
const extraPermissions=[['reports_export','Reports and export'],['decommission_devices','Decommission and restore devices']];
const permissionLabels={edit_devices:'Edit devices (legacy)',legacy_viewer_read:'Legacy Viewer read access',...Object.fromEntries(permissionAreas.flatMap(([id,label,write])=>[[id+'_read',label+': Read'],...(write?[[id+'_write',label+': Write']]:[])])),...Object.fromEntries(extraPermissions)};
function normalizePermissions(values){
 const result=new Set(values);
 for(const [id,,write] of permissionAreas)if(write&&result.has(id+'_write'))result.add(id+'_read');
 if(['firmware_read','models_read','models_write','decommission_devices'].some(id=>result.has(id)))result.add('devices_read');
 if(result.has('audit_read'))result.add('settings_read');
 if(result.has('reports_export'))result.add('advisories_read');
 return [...result];
}
function PermissionMatrix({permissions,setPermissions}){
 const forced=id=>id.endsWith('_read')&&normalizePermissions(permissions.filter(p=>p!==id)).includes(id);
 const change=(id,checked)=>setPermissions(current=>normalizePermissions(checked?[...current,id]:current.filter(item=>item!==id)));
 return <Stack gap={4}>
  <p>Custom-only roles grant just the selected areas. A preset role also grants its existing access. Write includes read. Firmware and models need device access for installed counts.</p>
  <Table size="sm" aria-label="Feature permissions">
   <TableHead><TableRow><TableHeader>Area</TableHeader><TableHeader>Read</TableHeader><TableHeader>Write</TableHeader></TableRow></TableHead>
   <TableBody>{permissionAreas.map(([id,label,write])=><TableRow key={id}><TableCell>{label}</TableCell><TableCell><Checkbox id={'perm-'+id+'-read'} labelText={label+' read'} hideLabel checked={permissions.includes(id+'_read')} disabled={forced(id+'_read')} onChange={(_, {checked})=>change(id+'_read',checked)}/></TableCell><TableCell>{write?<Checkbox id={'perm-'+id+'-write'} labelText={label+' write'} hideLabel checked={permissions.includes(id+'_write')} onChange={(_, {checked})=>change(id+'_write',checked)}/>: '—'}</TableCell></TableRow>)}</TableBody>
  </Table>
  <fieldset><legend>Additional capabilities</legend>{extraPermissions.map(([id,label])=><Checkbox key={id} id={'perm-'+id} labelText={label} checked={permissions.includes(id)} onChange={(_, {checked})=>change(id,checked)}/>)}</fieldset>
  <p>User and team administration, source and integration changes, permanent removal, linked model correction and backups remain Operator-only. Microsoft roles are managed in Entra.</p>
 </Stack>;
}

const effective=(roles,custom)=>[
 ...(roles.some(role=>presetIds.includes(role))?['Read across all customers']:[]),
 ...(roles.includes('operator')||roles.includes('technician')?['Edit inventory and findings','Change customer teams','Decommission records','Create customers','Import devices across customers']:[]),
 ...(roles.includes('operator')?['Manage accounts and roles','Permanently remove eligible inventory']:[]),
 ...(!roles.includes('operator')&&!roles.includes('technician')?
  [...new Set(custom.filter(role=>roles.includes(role.id)).flatMap(role=>role.permissions))].map(id=>permissionLabels[id]||id):[]),
];
const messages={
 ACCOUNT_PROFILE_CHANGED:'This account changed. Close the dialog and reload the page.',
 ACCOUNT_PROFILE_INVALID:'Account change could not be saved.',
 ACCOUNT_NAME_UNAVAILABLE:'This username is already in use or reserved. Choose another.',
 ACCOUNT_PROTECTED:'This account is protected or no longer supports that action.',
 ACCOUNT_ACTION_NOT_FOUND:'This account is no longer available. Reload the page to update the list.',
 ACCOUNT_CONFIRMATION_MISMATCH:'Enter the exact username to remove this account.',
 ACCOUNT_ADMIN_DENIED:'An Operator account is required.',
 ACCOUNT_EMAIL_INVALID:'Enter a valid email address.',
 ACCOUNT_RECOVERY_UNAVAILABLE:'Email delivery is not available. Check SMTP and the recovery service.',
 INVITATION_RATE_LIMIT:'Too many invitations were requested. Wait before trying again.',
 INVALID_CUSTOM_ROLE:'Choose a unique role name and at least one permission.',
};
const usernameHelp='3–20 characters: A–Z, 0–9, dots (.), underscores (_) or hyphens (-). No spaces; saved lowercase.';
const usernameInvalidText='Use 3–20 characters: A–Z, 0–9, dots (.), underscores (_) or hyphens (-). No spaces.';
const commentHelp='Up to 80 characters. No line breaks or control characters.';
const usernameFormat=value=>/^[a-zA-Z0-9_.-]{3,20}$/.test(value.trim());
const commentFormat=value=>[...value.trim()].length<=80&&!/[\p{C}\p{Z}]/u.test(value.trim().replaceAll(' ',''));
const usernameErrors={
 ACCOUNT_USERNAME_INVALID:usernameInvalidText,
 ACCOUNT_USERNAME_TAKEN:'This username is already in use or reserved. Choose another.',
 ACCOUNT_NAME_UNAVAILABLE:'This username is already in use or reserved. Choose another.',
};
function Feedback({message}){
 return message&&<InlineNotification kind="error" lowContrast title={message} hideCloseButton/>;
}
function TemporaryPassword({credential}){
 const field=useRef(null);
 const [status,setStatus]=useState('');
 async function copy(){
  try{await navigator.clipboard.writeText(credential);setStatus('copied');}
  catch{field.current?.focus();field.current?.select();setStatus('selected');}
 }
 return <Stack gap={3}>
  <Stack orientation="horizontal" gap={3} style={{alignItems:'flex-end',width:'100%'}}>
   <div style={{flex:1,minWidth:0}}>
    <TextInput id="account-temporary-password" labelText="One-time password" ref={field} value={credential} readOnly/>
   </div>
   <Button size="md" kind="secondary" renderIcon={Copy} onClick={copy} aria-label="Copy one-time password">Copy</Button>
  </Stack>
  {status&&<InlineNotification kind={status==='copied'?'success':'info'} lowContrast hideCloseButton
   title={status==='copied'?'Password copied.':'Password selected.'}
   subtitle={status==='selected'?'Copy it using your browser or keyboard.':undefined}/>}
 </Stack>;
}
function AccountActions({row,compact,onOpen,teamReady}){
 const button=useRef(null);
 if(row.protected&&!teamReady)return null;
 const blocked=row.status==='Blocked',invited=Boolean(row.invitation_status);
 return <RowOverflowMenu ref={button} aria-label={'Actions for '+row.username} iconDescription={'Actions for '+row.username}
  size={compact?'md':'sm'}>
  {!row.protected&&<OverflowMenuItem itemText="Edit account" onClick={()=>onOpen('profile',row,button.current)}/>}
  {!row.protected&&blocked&&<OverflowMenuItem itemText="Unblock" onClick={()=>onOpen('unblock',row,button.current)}/>}
  {!row.protected&&!blocked&&!row.is_self&&!invited&&<OverflowMenuItem itemText="Reset password" onClick={()=>onOpen('reset',row,button.current)}/> }
  {!row.protected&&!blocked&&invited&&<OverflowMenuItem itemText="Resend invitation" onClick={()=>onOpen('resend-invitation',row,button.current)}/>}
  {!row.protected&&!blocked&&invited&&row.invitation_status!=='CANCELLED'&&<OverflowMenuItem itemText="Revoke invitation" onClick={()=>onOpen('cancel-invitation',row,button.current)}/>}
  {!row.protected&&!blocked&&<OverflowMenuItem itemText="Assign roles" onClick={()=>onOpen('roles',row,button.current)}/>}
  {automationApiUiEnabled&&!row.protected&&!blocked&&<OverflowMenuItem itemText="API access" onClick={()=>onOpen('api',row,button.current)}/>}
  {automationApiUiEnabled&&!row.protected&&!invited&&<OverflowMenuItem itemText="API tokens" onClick={()=>{location.hash="#/system/users/api-tokens/"+encodeURIComponent(row.id);requestAnimationFrame(()=>document.getElementById("main-content")?.focus({preventScroll:true}));}}/>}
  {teamReady&&<OverflowMenuItem itemText="Assign team" onClick={()=>onOpen('team',row,button.current)}/>}
  {!row.protected&&!blocked&&!row.is_self&&<OverflowMenuItem itemText="Block" hasDivider isDelete onClick={()=>onOpen('block',row,button.current)}/>}
  {!row.protected&&!row.is_self&&<OverflowMenuItem itemText="Remove account" hasDivider={blocked} isDelete onClick={()=>onOpen('remove',row,button.current)}/>}
 </RowOverflowMenu>;
}

function MicrosoftAccountActions({row,compact,onOpen}){
 const button=useRef(null);
 return <RowOverflowMenu ref={button} aria-label={'Actions for '+row.name} iconDescription={'Actions for '+row.name}
  size={compact?'md':'sm'}>
  <OverflowMenuItem itemText="Edit account" onClick={()=>onOpen('entraComment',row,button.current)}/>
  {row.advisory_mail&&<OverflowMenuItem itemText={row.advisory_mail.approved?actionNames.revokeMail:actionNames.grantMail}
   onClick={()=>onOpen(row.advisory_mail.approved?'revokeMail':'grantMail',row,button.current)}/>}
  <OverflowMenuItem itemText="Assign team" onClick={()=>onOpen('team',row,button.current)}/>
 </RowOverflowMenu>;
}

export function ManagedAccounts({Page}){
 const compact=useCompactLayout();
 const [rows,setRows]=useState(null),[loadError,setLoadError]=useState('');
 const [custom,setCustom]=useState([]),[permissions,setPermissions]=useState([]),[apiEnabled,setApiEnabled]=useState(false);
 const [membership,setMembership]=useState(null),[membershipError,setMembershipError]=useState(''),[selectedTeam,setSelectedTeam]=useState('');
 const [version,setVersion]=useState(0),[dialog,setDialog]=useState(null);
 const [comment,setComment]=useState(''),[email,setEmail]=useState(''),[resetSent,setResetSent]=useState(false),[invitationSent,setInvitationSent]=useState(false),[createMode,setCreateMode]=useState('temporary'),[inviteRole,setInviteRole]=useState('viewer');
 const [username,setUsername]=useState(''),[roles,setRoles]=useState([]);
 const [operation,setOperation]=useState({}),[credential,setCredential]=useState('');
 const [usernameTouched,touchUsername]=useState(false);
 const nameForm=dialog?.action==='profile'||dialog?.action==='create';
 const existingName=dialog?.action==='profile'?dialog.row.username:null;
 const existingComment=['profile','entraComment'].includes(dialog?.action)?dialog.row.comment??'':'';
 const validUsername=username.trim()===existingName||usernameFormat(username);
 const validComment=comment.trim()===existingComment||commentFormat(comment);
 const usernameProblem=operation.usernameError||(usernameTouched&&!validUsername?usernameInvalidText:'');
 const commentProblem=operation.commentError||(!validComment?commentHelp:'');
 const emailInvalid=nameForm&&!dialog?.row?.recovery_email_verified&&email.trim()!==''&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
 const nameInvalid=nameForm&&(!validUsername||Boolean(operation.usernameError)||emailInvalid||(dialog?.action==='create'&&createMode==='invite'&&!email.trim()));
 const commentInvalid=['profile','entraComment'].includes(dialog?.action)&&Boolean(commentProblem);
 function changeUsername(value){setUsername(value);touchUsername(true);setOperation(previous=>({...previous,usernameError:undefined}));}
 function changeComment(value){setComment(value);setOperation(previous=>({...previous,commentError:undefined}));}
 const create=useRef(null),launcher=useRef(null),submitting=useRef(false),returnToCreate=useRef(false);
 useEffect(()=>{
  const controller=new AbortController();
  Promise.all([readPages('/api/system/accounts',50,controller.signal),
   api('/api/system/roles',{signal:controller.signal})]).then(([result,roleCatalog])=>{
   if(!controller.signal.aborted){setRows(result);setCustom(roleCatalog.items);setLoadError('');}
  },error=>{if(!controller.signal.aborted){setRows(null);setLoadError(messages[error.code]||'Accounts and roles could not be loaded.');}});
  return()=>controller.abort();
 },[version]);
 useEffect(()=>{
  const controller=new AbortController();
  api('/api/system/team-memberships',{signal:controller.signal}).then(result=>{
   if(!controller.signal.aborted&&Array.isArray(result.items)&&Array.isArray(result.teams)){
    setMembership(result);setMembershipError('');
   }
  },()=>{if(!controller.signal.aborted){setMembership(null);setMembershipError('Could not load user teams.');}});
  return()=>controller.abort();
 },[version]);
 function open(action,row,button){
  launcher.current=button;returnToCreate.current=false;
  setUsername(action==='profile'?row.username:'');touchUsername(false);setComment(row?.comment??'');setEmail(row?.recovery_email??'');setResetSent(false);setInvitationSent(false);setCreateMode('temporary');setInviteRole('viewer');setRoles(canonicalRoles(row?.roles??[]));setSelectedTeam(row?.team??'');setPermissions([]);setApiEnabled(row?.api_access===true);setOperation({});setDialog({action,row});
 }
 function close(){
  if(submitting.current)return;
  setCredential('');setResetSent(false);setInvitationSent(false);setDialog(null);
  requestAnimationFrame(()=>{
   if(!returnToCreate.current&&launcher.current?.isConnected)launcher.current.focus();
   else create.current?.focus();
  });
 }
 async function submit(){
  if(submitting.current||nameInvalid||commentInvalid)return;
  submitting.current=true;
  setOperation({pending:true});
  try{
   const {action,row}=dialog;
   if(action==='api'){
    await api('/api/system/accounts/'+encodeURIComponent(row.id)+'/api-access',{method:'PUT',json:{enabled:apiEnabled}});
    setVersion(x=>x+1);submitting.current=false;close();setOperation({});return;
   }
   if(action==='team'){
    await api('/api/system/team-memberships/'+encodeURIComponent(row.id),{method:'PUT',json:{provider:row.provider,expected_team:row.team??null,team:selectedTeam||null}});
    setVersion(x=>x+1);submitting.current=false;close();setOperation({});return;
   }
   if(action==='grantMail'||action==='revokeMail'){
    await api('/api/system/microsoft-accounts/'+encodeURIComponent(row.id)+'/advisory-mail',{method:'PUT',json:{approved:action==='grantMail',revision:row.advisory_mail.revision}});
    setVersion(x=>x+1);submitting.current=false;close();setOperation({});return;
   }
   if(action==='entraComment'){
    await api('/api/system/microsoft-accounts/'+encodeURIComponent(row.id)+'/comment',{method:'PUT',json:{comment:comment.trim()||null,expected_comment:row.comment??null}});
    setVersion(x=>x+1);submitting.current=false;close();setOperation({});return;
   }
   const url=action==='custom'?'/api/system/roles':action==='create'&&createMode==='invite'?'/api/system/accounts/invite':'/api/system/accounts'+(row?'/'+encodeURIComponent(row.id)+'/'+action:'');
   const result=await api(url,{
    method:action==='roles'||action==='profile'?'PUT':'POST',
    json:action==='profile'?{username:username.trim(),comment:comment.trim()||null,expected_username:row.username,expected_comment:row.comment??null,...(!row.recovery_email_verified&&email.trim()!==(row.recovery_email??'')?{recovery_email:email.trim()||null,expected_recovery_email:row.recovery_email??null}:{})}:action==='create'?{username:username.trim(),...(email.trim()?{recovery_email:email.trim()}: {}),...(createMode==='invite'?{role:inviteRole}:{})}:action==='remove'?{username}:action==='roles'?{roles}:action==='custom'?{name:username,permissions}:undefined,
   });
   setVersion(x=>x+1);
   if(result?.temporary_password)setCredential(result.temporary_password);
   else if(result?.reset_requested)setResetSent(true);
   else if(result?.invitation_requested)setInvitationSent(true);
   else{
    returnToCreate.current=['block','unblock','remove'].includes(action);
    submitting.current=false;close();
   }
   setOperation({});
  }catch(error){
   if(nameForm&&usernameErrors[error.code]){
    setOperation({usernameError:usernameErrors[error.code]});
    requestAnimationFrame(()=>document.getElementById(dialog.action==='profile'?'managed-account-edit-name':'managed-account-name')?.focus());
   }else if(nameForm&&error.code==='ACCOUNT_EMAIL_INVALID'){
    setOperation({emailError:messages.ACCOUNT_EMAIL_INVALID});
   }else if(['profile','entraComment'].includes(dialog.action)&&error.code==='ACCOUNT_COMMENT_INVALID'){
    setOperation({commentError:commentHelp});
    requestAnimationFrame(()=>document.getElementById('managed-account-comment')?.focus());
   }else if(error.code==='ENTRA_MAIL_CHANGED')setOperation({error:'Mail access changed. Close this dialog and reload the accounts.'});
   else if(dialog.action==='team')setOperation({error:error.status===409?'Team membership changed. Close this dialog and reload the accounts.':error.status===422?'This team is no longer available. Close this dialog and try again.':'Team membership could not be saved.'});
   else setOperation({error:messages[error.code]||'Account change could not be saved.'});
  }
  finally{submitting.current=false;}
 }
 const choices=[...presets,...custom.map(role=>[role.id,role.name])];
 const localTeams=new Map((membership?.items??[]).filter(row=>row.provider==='local').map(row=>[row.id,row.team]));
 const tableRows=(rows??[]).map(raw=>{
  const row={...raw,provider:'local',team:localTeams.get(raw.id)??null};
  const roleNames=row.protected&&row.built_in_admin?'Built-in administrator':
   row.roles?canonicalRoles(row.roles).map(role=>choices.find(([id])=>id===role)?.[1]).join(', '):'Configured';
  const action=<AccountActions row={row} compact={compact} onOpen={open} teamReady={Boolean(membership)}/>;
  return {...row,team:membership?(row.team??'Unassigned'):'—',roles:roleNames,action,sortValues:{username:row.username},
   username:compact?<div className="managed-account-compact"><Stack gap={2}><strong>{row.username}</strong><span>{row.status}, {roleNames}</span>{membership&&<span>{row.team??'Unassigned'}</span>}{row.comment&&<span className="account-comment">{row.comment}</span>}</Stack>{action}</div>:row.username};
 });

 const microsoftRows=(membership?.items??[]).filter(row=>row.provider==='entra').map(row=>{
  const action=<MicrosoftAccountActions row={row} compact={compact} onOpen={open}/>;
  const role=({admin:'Operator',analyst:'Technician',viewer:'Viewer'})[row.last_verified_role]??'Unknown';
  // Never present an account handle as a separate verified human name.
  const displayName=row.display_name&&row.display_name!==row.handle?row.display_name:null;
  return {...row,role,team:row.team??'Unassigned',handle:row.handle??'—',comment:row.comment??'—',action,
   sortValues:{name:displayName??row.handle??row.id},
   name:compact?<div className="managed-account-compact"><Stack gap={2}><strong>{displayName??row.handle??row.id}</strong>{displayName&&<span>{row.handle??'—'}</span>}<span>{role}</span><span>{row.team??'Unassigned'}</span>{row.comment&&<span className="account-comment">{row.comment}</span>}</Stack>{action}</div>:displayName??'—'};
 });

 // The existing role catalog is the same evidence used by Assign roles.
 // Built-in summaries use the existing effective-permissions presentation.
 const roleRows=[
  ...presets.map(([id,name])=>({id,name,kind:'Built-in',access:effective([id],custom)})),
  ...custom.map(role=>({id:role.id,name:role.name,kind:'Custom',access:role.permissions.map(id=>permissionLabels[id]||id)})),
 ].map(role=>{
  const access=<UnorderedList className="role-access-list">{role.access.map((permission,index)=><ListItem key={index}>{permission}</ListItem>)}</UnorderedList>;
  const name=<span className={role.kind==='Built-in'?'builtin-role-name':undefined}>{role.name}</span>;
  return {...role,sortValues:{name:role.name},searchValues:[role.name,role.kind,role.access.join('; ')],access,
   name:compact?<div className="system-record"><strong>{name}</strong><span>{role.kind}</span>{access}</div>:name};
 });

 return <Page className="settings-subpage" title="Users & roles" returnLink={['#/settings','Settings']}
  actions={rows&&<Button ref={create} renderIcon={Add} onClick={event=>open('create',null,event.currentTarget)}>Create account</Button>}>
  <Stack gap={4}>
   <Feedback message={loadError}/><Feedback message={membershipError}/>
   {rows?<section aria-labelledby="local-accounts-heading"><Stack gap={3}>
    <h2 id="local-accounts-heading">Local accounts</h2>
    <TableView id="managed-accounts" title="Local accounts" rows={tableRows}
     headers={[[ 'username','Username'],['status','Status'],['roles','Roles'],['team','Team'],['comment','Comment'],['action','Actions',false]]}
     rowHeader="username" compactColumns={['username']}/>
    </Stack></section>:!loadError&&<InlineLoading description="Loading accounts and roles…"/>}
   {membership&&<section aria-label="Microsoft accounts"><Stack gap={3}><h2>Microsoft accounts</h2>
    <p className="settings-section-description">Roles reflect the last verified sign-in; manage roles and sign-in access in Entra ID. Microsoft advisory email requires automatic directory authorization; users opt in from Account.</p>
    <TableView id="microsoft-accounts" title="Microsoft accounts" searchLabel="Search Microsoft accounts" rows={microsoftRows} headers={[[ 'name','Name'],['handle','Account'],['role','Role'],['team','Team'],['comment','Comment'],['action','Actions',false]]}
     rowHeader="name" compactColumns={['name']} emptyMessage={!microsoftRows.length?"No Microsoft users have signed in yet.":undefined}/>
   </Stack></section>}
   {rows&&<section aria-labelledby="managed-roles-heading"><Stack gap={3}>
    <h2 id="managed-roles-heading">Roles</h2>
    <p className="settings-section-description">Built-in roles are fixed. Custom roles grant selected permissions.{!custom.length&&' No custom roles created yet.'}</p>
    <TableView id="managed-roles" title="Roles" rows={roleRows}
     headers={[[ 'name','Role'],['kind','Type'],['access','Access summary',false]]}
     rowHeader="name" compactSearch={compact} compactColumns={['name']} compactControls={false} countLabels={['role','roles']}
     tools={<Button renderIcon={Add} onClick={event=>open('custom',null,event.currentTarget)}>Create role</Button>}/>
   </Stack></section>}
  </Stack>
  {dialog&&(credential?<Modal open passiveModal size="sm" modalHeading="One-time password" onRequestClose={close}>
   <Stack gap={4}>
    <p>Copy and share this password securely. Beacon shows it only once. It expires after 24 hours, and the user must choose a new password at their next sign-in.</p>
    <TemporaryPassword credential={credential}/>
   </Stack>
  </Modal>:invitationSent?<Modal open passiveModal size="sm" modalHeading="Invitation requested" onRequestClose={close}>
   <InlineNotification kind="success" lowContrast hideCloseButton title="Invitation queued" subtitle="The account cannot sign in until its recipient sets a password. Delivery status is shown in Local accounts."/>
  </Modal>:resetSent?<Modal open passiveModal size="sm" modalHeading="Password recovery requested" onRequestClose={close}>
   <InlineNotification kind="success" lowContrast hideCloseButton title="Reset link requested" subtitle="The link will be sent to the account's verified recovery email."/>
  </Modal>:<Modal open size={dialog.action==='custom'?'md':'sm'} modalHeading={actionNames[dialog.action]}
   primaryButtonText={dialog.action==='grantMail'?'Allow':dialog.action==='revokeMail'?'Revoke':dialog.action==='create'&&createMode==='invite'?'Send invitation':['profile','team','entraComment','api'].includes(dialog.action)?'Save':actionNames[dialog.action]} secondaryButtonText="Cancel"
   danger={dialog.action==='block'||dialog.action==='remove'||dialog.action==='revokeMail'}
   selectorPrimaryFocus={dialog.action==='remove'?'#managed-account-remove-name':undefined}
   primaryButtonDisabled={operation.pending||(dialog.action==='entraComment'&&comment.trim()===existingComment)||(dialog.action==='team'&&selectedTeam===(dialog.row.team??''))||(dialog.action==='api'&&apiEnabled===(dialog.row.api_access===true))||nameInvalid||commentInvalid||(dialog.action==='roles'&&!roles.length)||(dialog.action==='custom'&&(!username.trim()||!permissions.length))||(dialog.action==='remove'&&username!==dialog.row.username)}
   onRequestSubmit={submit} onRequestClose={close}>
   <Stack gap={4}>
    {['grantMail','revokeMail'].includes(dialog.action)?<>
     <p><strong>{dialog.row.name}</strong></p>
     {dialog.row.handle&&<p>{dialog.row.handle}</p>}
     <p>Microsoft object ID: {dialog.row.id}</p>
     {dialog.action==='grantMail'?<>
      <p>Allow this person to verify a mailbox and subscribe to advisory matches across all customers. Mail continues while signed out.</p>
      <p>Revoke this permission in Beacon during offboarding. Entra changes are not monitored continuously.</p>
     </>:<p>Stop future delivery, cancel queued mail and clear mailbox verification. Mail already in transit may still arrive. This does not change Microsoft sign-in.</p>}
    </>:dialog.action==='team'?<>
     <p>Assign <strong>{dialog.row.name??dialog.row.username}</strong> to a team. This does not change permissions.</p>
     <Select id="managed-account-team" labelText="Team" value={selectedTeam} disabled={operation.pending} onChange={event=>setSelectedTeam(event.target.value)}>
      <SelectItem value="" text="Unassigned"/>{membership?.teams.map(team=><SelectItem key={team} value={team} text={team}/>)}
     </Select>
    </>:dialog.action==='entraComment'?<>
     <p><strong>{dialog.row.name}</strong>{dialog.row.handle&&dialog.row.handle!==dialog.row.name?', '+dialog.row.handle:''}</p>
     <TextInput id="managed-account-comment" labelText="Comment (optional)" maxLength={80} value={comment} onChange={event=>changeComment(event.target.value)}
      invalid={Boolean(commentProblem)} invalidText={commentProblem} helperText={commentHelp}/>
    </>:dialog.action==='profile'?<>
     <TextInput id="managed-account-edit-name" labelText="Username" maxLength={Math.max(20,existingName?.length??0)} value={username} onChange={event=>changeUsername(event.target.value)}
      onBlur={()=>touchUsername(true)} invalid={Boolean(usernameProblem)} invalidText={usernameProblem}
      helperText={usernameHelp+(existingName?.length>20?' You may keep the existing longer username.':'')+' Changes affect sign-in.'}/>
     <TextInput id="managed-account-comment" labelText="Comment (optional)" maxLength={Math.max(80,existingComment.length)} value={comment} onChange={event=>changeComment(event.target.value)}
      invalid={Boolean(commentProblem)} invalidText={commentProblem} helperText={commentHelp+(existingComment.length>80?' You may keep the existing longer comment.':'')}/>
    </>:dialog.action==='create'?<><TextInput id="managed-account-name" labelText="Username" autoComplete="off"
     maxLength={20} value={username} onChange={event=>changeUsername(event.target.value)}
      onBlur={()=>touchUsername(true)} invalid={Boolean(usernameProblem)} invalidText={usernameProblem} helperText={usernameHelp}/>
     <Select id="account-creation-method" labelText="Account setup" value={createMode} onChange={event=>setCreateMode(event.target.value)}>
      <SelectItem value="temporary" text="One-time password"/><SelectItem value="invite" text="Invite by email"/>
     </Select>
     {createMode==='invite'&&<><Select id="account-invite-role" labelText="Role" value={inviteRole} onChange={event=>setInviteRole(event.target.value)}>
      {[...presets].reverse().map(([id,label])=><SelectItem key={id} value={id} text={label}/>)}</Select>
      <p>The recipient will set their own password using a single-use link valid for 24 hours. Their selected role becomes active after setup.</p></>}
    </>:dialog.action==='roles'?<>
     <fieldset><legend>Roles for {dialog.row.username}</legend>
      {choices.map(([id,label])=>{
       const rank=presetIds.indexOf(id),selectedRank=presetIds.indexOf(highestPreset(roles));
       const inherited=rank>=0&&selectedRank>=0&&rank>selectedRank;
       return <Checkbox key={id} id={'account-role-'+id} labelText={label} checked={inherited||roles.includes(id)}
        disabled={inherited} onChange={(_, {checked})=>setRoles(current=>checked?
         canonicalRoles([...current,id]):current.filter(item=>item!==id))}/>;
      })}
      <p className="hint">Higher preset roles include the permissions of lower roles. Remove preset roles to limit read access to selected custom areas.</p>
     </fieldset>
     <section aria-label="Effective permissions"><h3>Effective permissions</h3>
      {roles.length>0?<ul>{effective(roles,custom).map(item=><li key={item}>{item}</li>)}</ul>:<p>Select a role.</p>}
     </section>
    </>:dialog.action==='custom'?<>
     <TextInput id="custom-role-name" labelText="Role name" maxLength={80}
      value={username} onChange={event=>setUsername(event.target.value)}/>
     <PermissionMatrix permissions={permissions} setPermissions={setPermissions}/>
    </>:dialog.action==='api'?<>
     <p>Allow this account to create and use programmatic credentials. This does not grant feature permissions. Browser sign-in and the web interface do not depend on this setting.</p>
     <Checkbox id="account-api-access" labelText="API access" checked={apiEnabled} onChange={(_, {checked})=>setApiEnabled(checked)}/>
     {dialog.row.api_access&&!apiEnabled&&<InlineNotification kind="warning" lowContrast hideCloseButton title="Disabling API access permanently revokes this account’s tokens." subtitle="Enabling access again does not restore revoked tokens."/>}
    </>:dialog.action==='remove'?<>
     <p>Remove sign-in access for <strong>{dialog.row.username}</strong>. This cannot be undone. Their notes and activity history stay visible.</p>
     <TextInput id="managed-account-remove-name" labelText="Enter the username to confirm" autoComplete="off"
      maxLength={80} value={username} onChange={event=>setUsername(event.target.value)}/>
    </>:dialog.action==='resend-invitation'?<p>Send a fresh invitation to {dialog.row.recovery_email}. Any previous link will stop working.</p>:dialog.action==='cancel-invitation'?<p>Revoke the invitation for {dialog.row.username}. This account cannot sign in until a new invitation is accepted.</p>:dialog.action==='reset'?<p>{dialog.row.recovery_email_verified?'Send a reset link to the verified recovery email. The link will not be shown here.':'Generate a one-time password for this account and sign out its existing sessions. The user must change it at the next sign-in.'}</p>:dialog.action==='unblock'?
     <p>Allow <strong>{dialog.row.username}</strong> to sign in again. Their previous sessions stay signed out.</p>:
     <p>Block sign-in and end current sessions for <strong>{dialog.row.username}</strong>.</p>}
    {nameForm&&<TextInput id="managed-account-email" type="email" labelText={dialog.action==='create'&&createMode==='invite'?'Recipient email':'Recovery email (optional)'} maxLength={254}
      value={email} readOnly={dialog.row?.recovery_email_verified===true} onChange={event=>{setEmail(event.target.value);setOperation(previous=>({...previous,emailError:undefined}));}}
      invalid={emailInvalid||Boolean(operation.emailError)} invalidText={operation.emailError||'Enter a valid email address.'}
      helperText={dialog.action==='create'&&createMode==='invite'?'This address becomes the verified recovery email after setup.':dialog.row?.recovery_email_verified?'Verified. Only the account owner can change this address.':'The account owner must verify the address before it can be used for recovery.'}/>}
    <Feedback message={operation.error}/>
   </Stack>
  </Modal>)}
 </Page>;
}
