import React,{useEffect,useRef,useState} from 'react';
import {Button,IconButton,Link,InlineLoading,InlineNotification,Modal,Stack,TextInput} from '@carbon/react';
import {Add,ChevronRight,TrashCan} from '@carbon/react/icons';
import {api} from './live-api.mjs';

import './settings-hub.scss';

const settingsGroups=[
 ['access','Access',[
  ['teams','Teams','Create teams and review members and responsibilities.','#/settings/teams',true],
  ['users','Users & roles','Manage accounts, roles and team membership.','#/system/users',true],
  ['security','Security','Set lockout times for failed local sign-ins.','#/settings/security','security'],
  ['sso','Single sign-on','Set up and test Microsoft Entra ID sign-in.','#/settings/sso','sso'],
 ]],
 ['integrations','Integrations',[
  ['sources','Sources','Manage vendor modules, advisory enrichment and firmware catalogs.','#/settings/sources'],
  ['smtp','SMTP','Set up an email relay and send a test message.','#/settings/smtp'],
  ['notifications','Notifications','Manage personal notification preferences and recipients.','#/settings/notifications'],
 ]],
 ['operations','Operations',[
  ['maintenance','Maintenance','Download an encrypted Beacon backup.','#/settings/maintenance',true],
  ['status','System status','Check advisory sync, assessment jobs and notification delivery.','#/system'],
  ['audit','Audit log','Review recorded actions and changes in this workspace.','#/system/audit','audit'],
  ['region','Region settings','Choose a display time zone, date format and clock format.','#/settings/region'],
 ]],
];
const settingsBack=['#/settings','Settings'];

export function SettingsHub({Page,operator,securityOperator=operator,ssoOperator=operator,auditAllowed=true,onNavigate}){
 return <Page title="Settings" description="Manage access and integrations, and check system status.">
  <div className="settings-directory">
   {settingsGroups.map(([group,title,links])=>{
    const visible=links.filter(([, , , ,restricted])=>restricted==='security'?securityOperator:restricted==='sso'?ssoOperator:restricted==='audit'?auditAllowed:!restricted||operator);
    if(!visible.length)return null;
    return <section key={group} aria-labelledby={'settings-group-'+group}>
     <h2 id={'settings-group-'+group}>{title}</h2>
     <ul>{visible.map(([id,label,description,href])=>
      <li key={id}>
       <Link href={href} aria-describedby={'settings-description-'+id} onClick={event=>{
        if(!event.altKey&&!event.ctrlKey&&!event.metaKey&&!event.shiftKey)onNavigate();
       }}>{label}<ChevronRight size={16} aria-hidden="true"/></Link>
       <p id={'settings-description-'+id}>{description}</p>
      </li>)}
     </ul>
    </section>;
   })}
  </div>
 </Page>;
}

function teamName(value){
 const name=value.trim();
 return name&&[...name].length<=120&&!/[\p{C}\p{Z}]/u.test(name.replaceAll(' ',''))?name:'';
}

const countKeys=['customers','devices','retained_customers','retained_devices'];
const teamCounts=(counts,name)=>{
 const values=Object.hasOwn(counts,name)?counts[name]:null;
 return values&&countKeys.every(key=>Number.isSafeInteger(values[key])&&values[key]>=0)?values:null;
};
const unused=count=>Boolean(count&&countKeys.every(key=>count[key]===0));
const quantity=(count,label)=>count.toLocaleString('en')+' '+label+(count===1?'':'s');

function OperatorTeams({Page,onCreated,onDeleted,onRenamed}){
 const [items,setItems]=useState(null),[loadError,setLoadError]=useState(''),[loadAttempt,retry]=useState(0);
 const [creating,setCreating]=useState(false),[value,setValue]=useState(''),[pending,setPending]=useState(false),[error,setError]=useState(''),[success,setSuccess]=useState(false);
 const [counts,setCounts]=useState({});
 const [members,setMembers]=useState(null),[memberError,setMemberError]=useState(false),[viewMembers,setViewMembers]=useState(null);
 const memberLauncher=useRef(null);
 const memberCount=team=>(members??[]).filter(user=>user.team===team).length;
 const canDelete=(team,count)=>unused(count)&&members!==null&&!memberCount(team);
 const [target,setTarget]=useState(null),[confirmation,confirm]=useState(''),[removing,setRemoving]=useState(false);
 const [deleteError,setDeleteError]=useState(''),[deleteBlocked,setDeleteBlocked]=useState(false),[deleted,setDeleted]=useState(false);
 const [renaming,setRenaming]=useState(null),[renameValue,setRenameValue]=useState(''),[renamePending,setRenamePending]=useState(false);
 const [renameError,setRenameError]=useState(''),[renamed,setRenamed]=useState(false);
 const input=useRef(null),createLauncher=useRef(null),launcher=useRef(null),renameLauncher=useRef(null);
 const newName=teamName(renameValue);
 const renameAllowed=Boolean(renaming&&newName&&newName!==renaming&&!renamePending);
 const name=teamName(value);
 useEffect(()=>{
  const controller=new AbortController();
  setLoadError('');
  api('/api/system/team-memberships',{signal:controller.signal}).then(result=>{if(!controller.signal.aborted){setMembers(result.items??[]);setMemberError(false);}},()=>{if(!controller.signal.aborted){setMembers(null);setMemberError(true);}});
  api('/api/settings/teams',{signal:controller.signal}).then(({items,counts})=>{
   if(!controller.signal.aborted){setItems(items);setCounts(counts??{});}
  }).catch(e=>{
   if(!controller.signal.aborted)setLoadError(e.status===403?'Only Operators can manage teams.':'Could not load teams.');
  });
  return()=>controller.abort();
 },[loadAttempt]);
 function openCreate(){setValue('');setError('');setSuccess(false);setCreating(true);}
 function closeCreate(){
  if(pending)return;
  setCreating(false);setValue('');setError('');
  requestAnimationFrame(()=>createLauncher.current?.focus({preventScroll:true}));
 }
 async function create(event){
  event?.preventDefault();
  if(pending||!name||!items)return;
  setPending(true);setError('');setSuccess(false);setDeleted(false);setRenamed(false);
  try{
   const created=await api('/api/settings/teams',{method:'POST',json:{name}});
   setItems(previous=>[...new Set([...previous,created.name])].sort((a,b)=>a.localeCompare(b)));
   setValue('');setCreating(false);setSuccess(true);onCreated();retry(n=>n+1);
   requestAnimationFrame(()=>createLauncher.current?.focus({preventScroll:true}));
  }catch(e){
   setError(e.status===409?'A team with this name already exists.':e.status===403?'Only Operators can create teams.':'Could not create the team. Try again.');
   requestAnimationFrame(()=>input.current?.focus({preventScroll:true}));
  }finally{setPending(false);}
 }
 function openRename(team,event){
  renameLauncher.current=event.currentTarget;
  setRenaming(team);setRenameValue(team);setRenameError('');setRenamed(false);setDeleted(false);setSuccess(false);
 }
 function closeRename(){
  if(renamePending)return;
  setRenaming(null);
  requestAnimationFrame(()=>(renameLauncher.current?.isConnected?renameLauncher.current:createLauncher.current)?.focus({preventScroll:true}));
 }
 async function rename(){
  if(!renameAllowed)return;
  setRenamePending(true);setRenameError('');
  try{
   const result=await api('/api/settings/teams',{method:'PATCH',json:{name:renaming,new_name:newName}});
   setItems(previous=>previous.map(item=>item===renaming?result.name:item).sort((a,b)=>a.localeCompare(b)));
   setCounts(previous=>({...previous,[result.name]:previous[renaming]}));
   setMembers(previous=>previous?.map(user=>user.team===renaming?{...user,team:result.name}:user)??null);
   setRenaming(null);setRenamed(true);onRenamed(renaming,result.name);retry(n=>n+1);
   requestAnimationFrame(()=>createLauncher.current?.focus({preventScroll:true}));
  }catch(e){
   setRenameError(e.status===409?'A team with this name already exists. Choose a different name.':
    e.status===404?'This team is no longer registered. Close this dialog and reload the page.':
    e.status===403?'Only Operators can rename teams.':'Could not rename the team. No changes were confirmed.');
  }finally{setRenamePending(false);}
 }
 function openDelete(team,event){
  if(!canDelete(team,teamCounts(counts,team)))return;
  launcher.current=event.currentTarget;
  setTarget(team);confirm('');setDeleteError('');setDeleteBlocked(false);setDeleted(false);setSuccess(false);setRenamed(false);
 }
 function closeDelete(){
  if(removing)return;
  setTarget(null);
  requestAnimationFrame(()=>(launcher.current?.isConnected&&!launcher.current.disabled?launcher.current:createLauncher.current)?.focus({preventScroll:true}));
 }
 async function remove(){
  if(removing||deleteBlocked||target===null||confirmation!==target||!canDelete(target,teamCounts(counts,target)))return;
  setRemoving(true);setDeleteError('');
  try{
   await api('/api/settings/teams',{method:'DELETE',json:{name:target,confirmation}});
   setItems(previous=>previous.filter(item=>item!==target));
   setTarget(null);setDeleted(true);onDeleted(target);
   requestAnimationFrame(()=>createLauncher.current?.focus({preventScroll:true}));
  }catch(e){
   setDeleteBlocked(e.code==='TEAM_IN_USE'||e.status===403||e.status===404);
   if(e.code==='TEAM_IN_USE'){
    // Assignment may have changed since we rendered the counts.
    setCounts(previous=>({...previous,[target]:null}));
    retry(n=>n+1);
   }
   setDeleteError(e.code==='TEAM_IN_USE'
    ?'This team has user, customer or device assignments. Remove those assignments before deleting it.'
    :e.status===404?'This team is no longer registered. Close this dialog and reload the page.'
    :e.status===403?'Only Operators can delete teams.':'Could not delete the team. Try again.');
  }finally{setRemoving(false);}
 }
 const page=content=><Page className="settings-subpage" title="Teams" returnLink={settingsBack}
  description="Teams track who is responsible for customers and devices. They do not control access. Assign users in Users & roles, and assign customers or devices in Customers or Inventory."
  actions={items&&!loadError&&<Button ref={createLauncher} renderIcon={Add} onClick={openCreate}>Create team</Button>}>
  {content}
 </Page>;
 if(loadError)return page(<Stack gap={4}>
  <InlineNotification kind="error" lowContrast hideCloseButton title={loadError}/>
  <div><Button kind="secondary" onClick={()=>retry(n=>n+1)}>Try again</Button></div>
 </Stack>);
 if(!items)return page(<InlineLoading description="Loading teams…"/>);
 return page(<Stack gap={4}>
  <section className="settings-team-list" aria-labelledby="settings-team-list">
   <Stack gap={4}>
    <h2 id="settings-team-list">Teams</h2>
    {success&&<InlineNotification kind="success" lowContrast hideCloseButton title="Team created."/>}
    {deleted&&<InlineNotification kind="success" lowContrast hideCloseButton title="Team deleted."/>}
    {renamed&&<InlineNotification kind="success" lowContrast hideCloseButton title="Team renamed."/>}
    {items.length?<ul>{items.map((item,index)=>{
     const count=teamCounts(counts,item);
     return <li key={item}>
      <span id={'settings-team-row-'+index}>
       <span>{item}</span>
       {count?<small>{quantity(count.customers,'active customer')} · {quantity(count.devices,'active device')}</small>:
        <small>Assignment counts unavailable</small>}
       {members!==null?<small><Link as="button" size="sm" aria-label={'View members of '+item} onClick={event=>{memberLauncher.current=event.currentTarget;setViewMembers(item);}}>{quantity(memberCount(item),'user')}</Link></small>:<small>User membership unavailable</small>}
       {count&&(count.retained_customers>0||count.retained_devices>0)&&<small>
        Retained assignments: {quantity(count.retained_customers,'customer')} · {quantity(count.retained_devices,'device')}
       </small>}
      </span>
      <Stack orientation="horizontal" gap={2}>
       <Button kind="ghost" size="sm" aria-label="Edit team" aria-describedby={'settings-team-row-'+index} onClick={event=>openRename(item,event)}>Edit</Button>
      <IconButton kind="danger--ghost" size="sm" label="Delete team" align="bottom-end"
       aria-describedby={'settings-team-row-'+index} disabled={!canDelete(item,count)} onClick={event=>openDelete(item,event)}>
       <TrashCan aria-hidden="true"/>
      </IconButton>
      </Stack>
     </li>;
    })}</ul>:<p className="empty">No teams have been created.</p>}
    {items.length>0&&<p className="hint">Device counts include teams inherited from the customer. A team cannot be deleted while assigned to a user, customer or device, including decommissioned records.</p>}
   </Stack>
  </section>
  {creating&&<Modal open size="sm" modalHeading="Create team" primaryButtonText="Create team"
   secondaryButtonText="Cancel" launcherButtonRef={createLauncher} selectorPrimaryFocus="#settings-team-name"
   shouldSubmitOnEnter primaryButtonDisabled={!name||pending} onRequestClose={closeCreate} onRequestSubmit={create}>
   <Stack gap={4}>
    <TextInput id="settings-team-name" ref={input} labelText="Team name" value={value}
     onChange={event=>{setValue(event.target.value);setError('');}}
     helperText="1–120 characters. Spaces within the name are allowed." required disabled={pending}
     invalid={Boolean(value.trim()&&!name)||Boolean(error)} invalidText={error||"Use 1–120 characters without line breaks or control characters."}/>
   </Stack>
  </Modal>}
  {memberError&&<InlineNotification kind="error" lowContrast hideCloseButton title="Could not load team members."/>}
  {viewMembers!==null&&<Modal open passiveModal size="sm" modalHeading={'Members of '+viewMembers} launcherButtonRef={memberLauncher}
   onRequestClose={()=>{setViewMembers(null);requestAnimationFrame(()=>memberLauncher.current?.focus());}}>
   <Stack gap={3}>
    {memberCount(viewMembers)?<ul>{members.filter(user=>user.team===viewMembers).map(user=><li key={user.provider+':'+user.id}>
     {user.name}{user.handle&&user.handle!==user.name?' ('+user.handle+')':''} · {user.provider==='entra'?'Microsoft':'Local'}
    </li>)}</ul>:<p>No users are assigned to this team.</p>}
    <Link href="#/system/users">Manage membership in Users &amp; roles</Link>
   </Stack>
  </Modal>}
  {renaming!==null&&<Modal open size="sm" modalHeading="Edit team"
   primaryButtonText="Save" secondaryButtonText="Cancel" launcherButtonRef={renameLauncher}
   selectorPrimaryFocus="#rename-team-name" primaryButtonDisabled={!renameAllowed}
   onRequestClose={closeRename} onRequestSubmit={rename}>
   <Stack gap={4}>
    <p>Rename <strong className="settings-team-name">{renaming}</strong>. Users, customers and devices keep their team assignments. Only the name changes.</p>
    <TextInput id="rename-team-name" labelText="New team name" value={renameValue}
     disabled={renamePending} onChange={event=>{setRenameValue(event.target.value);setRenameError('');}}
     invalid={Boolean(renameValue.trim()&&!newName)} invalidText="Use 1–120 characters without line breaks or control characters."/>
    {renameError&&<InlineNotification kind="error" lowContrast hideCloseButton title={renameError}/>}
   </Stack>
  </Modal>}
  {target!==null&&<Modal open danger size="sm" modalHeading="Delete team"
   primaryButtonText="Delete team" secondaryButtonText="Cancel" launcherButtonRef={launcher}
   selectorPrimaryFocus="#confirm-team-delete" primaryButtonDisabled={removing||deleteBlocked||confirmation!==target||!canDelete(target,teamCounts(counts,target))}
   onRequestClose={closeDelete} onRequestSubmit={remove}>
   <Stack gap={4}>
    <p>Delete <strong className="settings-team-name">{target}</strong>? You can only delete a team with no user, customer or device assignments.</p>
    <TextInput id="confirm-team-delete" labelText="Type the exact team name to confirm"
     value={confirmation} disabled={removing} onChange={event=>confirm(event.target.value)}/>
    {deleteError&&<InlineNotification kind="error" lowContrast hideCloseButton title={deleteError}/>}
   </Stack>
  </Modal>}
 </Stack>);
}

export function TeamSettings({Page,operator,onCreated,onDeleted,onRenamed}){
 if(operator)return <OperatorTeams Page={Page} onCreated={onCreated} onDeleted={onDeleted} onRenamed={onRenamed}/>;
 return <Page className="settings-subpage" title="Teams" returnLink={settingsBack}>
  <InlineNotification kind="error" lowContrast hideCloseButton title="Only Operators can manage teams."/>
 </Page>;
}
