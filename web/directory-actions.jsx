import {createPortal} from 'react-dom';
import {inheritedTeamChoice} from './device-team.mjs';

import React,{useState} from 'react';
import {Button,ButtonSet,Column,Grid,InlineNotification,Modal,OverflowMenuItem,Select,SelectItem,Stack,TextInput} from '@carbon/react';
import {Add,Archive,Edit,Renew,TrashCan} from '@carbon/react/icons';
import {DeviceFirmwarePicker} from './firmware-picker.jsx';
import {DeviceModelPicker} from './device-model-picker.jsx';
import {DeviceFormSection,DeviceFormField,DeviceSitePicker} from './device-form-layout.jsx';
import {RowOverflowMenu} from './data-table.jsx';
import {deviceCmdbIdOptionalLabel,duplicateDeviceCmdbId} from './device-fields.mjs';
import {displayVendor,releaseProduct} from './parity.jsx';
import {api,endpoint} from './live-api.mjs';

const labels={rename:'Edit site',decommission:'Decommission',restore:'Restore',delete:'Delete permanently'};
const changed='This record changed. Close this dialog and refresh before retrying.';
const messages={DIRECTORY_CHANGED:changed,SITE_CHANGED:changed,OBJECT_CHANGED:changed,OBJECT_RETIRED:changed,
 SITE_EXISTS:'A site with that name already exists for this customer.',
 SITE_ID_EXISTS:'A site with that ID already exists for this customer.',
 ACTIVE_DEPENDENCIES:'This site still has active devices. Move or retire them before decommissioning it.',
 HISTORY_OR_DEPENDENCIES:'This site still has devices or retained records and cannot be deleted.',
 OBJECT_ACTIVE:'Decommission the site before deleting it.',
 INVALID_NAME:'Enter a valid name.',INVALID_SITE:'Enter a valid site name.',
 CUSTOMER_REFERENCE_EXISTS:'That Customer ID is already in use.',
 INVALID_CUSTOMER_CODE:'Use letters, numbers, dots, dashes or underscores for Customer ID.'};
const siteActions={rename:'edit',decommission:'retire',restore:'restore'};

export const validSiteId=value=>/^[A-Z0-9]{1,64}$/.test(value);
export function SiteIdField({id,value,onChange,required=false}){
 const invalid=value!==''&&!validSiteId(value);
 return <TextInput id={id} labelText="Site ID" value={value} required={required}
  onChange={event=>onChange(event.target.value.replace(/[a-z]/g,c=>c.toUpperCase()))}
  helperText="1–64 letters (A–Z) or digits (0–9)." invalid={invalid} invalidText="Use 1–64 letters (A–Z) or digits (0–9)."/>;
}
function CustomerIdField({prefix,code,setCode}){
 return <TextInput id={prefix+'-code'} labelText="Customer ID (optional)" maxLength={80}
  value={code} onChange={e=>setCode(e.target.value)}/>;
}
export function CustomerTeamField({id,teams,value,onChange,disabled=false,unassignedLabel='Unassigned',helperText}){
 const options=[...new Set((teams??[]).filter(Boolean))];
 const selection=value==null?(value===null?'unassigned':''):'existing:'+value;
 return <Select id={id} labelText="Responsible team" value={selection} disabled={disabled} helperText={helperText}
  onChange={event=>onChange(event.target.value==='unassigned'?null:event.target.value.slice('existing:'.length))}>
  <SelectItem value="" text="Select a team" disabled/>
  <SelectItem value="unassigned" text={unassignedLabel}/>
  {options.map(name=><SelectItem key={name} value={'existing:'+name}
   text={['Unassigned','Select a team',unassignedLabel].includes(name)?name+' (named team)':name}/>)}
 </Select>;
}

function DirectoryActionDialog({customer,site,action,onClose,onSaved,teams=[],embedded=false}){
 const actual=site?.site??customer.customer;
 const edit=action==='rename',permanent=action==='delete';
 const label=edit?(site?'Edit site':'Edit customer'):labels[action];
 const [value,setValue]=useState(edit?actual:''),[pending,setPending]=useState(false),[error,setError]=useState('');
 const [code,setCode]=useState(customer.code??'');
 const [siteCode,setSiteCode]=useState(site?.site_code??'');
 const changesSiteCode=Boolean(site)&&siteCode!==(site?.site_code??'');
 const changesRefs=!site&&code.trim()!==(customer.code??'');
 const [team,setTeam]=useState(customer.team??null);
 const canEditTeam=edit&&!site; // This form keeps its existing directory edit permission.
 const changesTeam=canEditTeam&&team!==(customer.team??null);
 const kind=site?'site':'customer';
 const customerLifecycle=!site&&!edit;
 const retiredAt=site?.retired_at??(!site?customer.retiredAt:null);

 const blocked=Boolean(site&&action==='decommission'&&site.assets>0);
 const canSave=!pending&&!blocked&&(edit?value.trim()&&(!siteCode||validSiteId(siteCode))&&
  (value.trim()!==actual||changesRefs||changesTeam||changesSiteCode):!permanent||value===actual);
 const route=endpoint(site?'sites':'customers',site?.site_id??customer.id,...(customerLifecycle?['lifecycle']:permanent?['permanent-removal']:[]))+
  '?'+new URLSearchParams({workspace_id:customer.id});
 async function save(){
  if(!canSave)return;
  setPending(true);setError('');
  try{
   const json=customerLifecycle?{action:permanent?'delete':siteActions[action],expected_name:permanent?value:actual,expected_retired_at:retiredAt}:permanent?{confirmed_name:value,expected_retired_at:retiredAt}:{
    expected_name:actual,...(site?{action:siteActions[action],expected_retired:!!site.retired_at}:{}),
    ...(edit?{name:value.trim()}:{}),
    // The existing API updates both references together. Keep the legacy value untouched.
    ...(changesRefs?{customer_code:code.trim()||null,cmdb_id:customer.cmdbId??null}:{}),
    ...(changesTeam?{responsible_team:team}:{}),
    ...(changesSiteCode?{site_code:siteCode||null,expected_site_code:site.site_code??null}:{}),
   };
   await api(route,{method:permanent&&!customerLifecycle?'POST':'PATCH',json});
   onSaved(edit?(site?(changesSiteCode?'Site saved.':'Site renamed.'):(changesTeam&&!changesRefs&&value.trim()===actual?'Customer team changed.':'Customer renamed.')):{
    decommission:(site?'Site':'Customer')+' decommissioned.',restore:(site?'Site':'Customer')+' restored.',delete:(site?'Site':'Customer')+' deleted.',
   }[action]);
  }catch(e){setError((!site&&({ACTIVE_DEPENDENCIES:'Decommission the active sites first.',HISTORY_OR_DEPENDENCIES:'Remove every site before deleting the customer.',OBJECT_ACTIVE:'Decommission the customer before deleting it.',DEFAULT_CUSTOMER:'This is the default workspace for local sign-in and cannot be deleted.'})[e.code])||messages[e.code]||(e.status===403?'You do not have permission to change this record.':'Could not save this change. Refresh and retry.'));}
  finally{setPending(false);}
 }
 const fields=blocked?<p>{actual} has active devices. Move or decommission them first.</p>:<>
  {site&&embedded&&<TextInput id="directory-site-customer" labelText="Customer" value={customer.customer} readOnly/>}
  {!embedded&&!edit&&<Stack gap={2}><p><strong>{actual}</strong></p>
   {site&&<p>Customer: {customer.customer}</p>}
  </Stack>}
  {permanent&&<p>This permanently removes the {kind}. Child objects and audit history are not deleted.</p>}
  {action==='decommission'&&<p>The {kind} will not be available for new {site?'devices':'sites'} or imports until restored.</p>}
  {(edit||permanent)&&<TextInput id="directory-action-name" labelText={permanent?'Type the exact '+kind+' name to confirm':site?'Site name':'Customer name'}
   value={value} onChange={event=>setValue(event.target.value)} maxLength={120}/>}
  {edit&&site&&<SiteIdField id="directory-action-site-id" value={siteCode} onChange={setSiteCode}/>}
  {edit&&!site&&<Stack gap={4}>
   <CustomerIdField prefix="edit-customer" code={code} setCode={setCode}/>
   {canEditTeam&&<CustomerTeamField id="edit-customer-team" teams={[...teams,customer.team]} value={team}
    onChange={setTeam} disabled={pending}/>}
  </Stack>}
  {error&&<InlineNotification kind="error" lowContrast hideCloseButton title={error}/>}
 </>;
 if(embedded)return <Grid fullWidth><Column sm={4} md={4} lg={6}>
 <form className="inventory-form" onSubmit={event=>{event.preventDefault();save();}}>
  <Stack gap={5}>
   <Stack gap={4}>{fields}</Stack>
   <ButtonSet fluid>
    <Button type="submit" disabled={!canSave}>Save changes</Button>
    <Button type="button" kind="secondary" disabled={pending} onClick={onClose}>Cancel</Button>
   </ButtonSet>
  </Stack>
 </form></Column></Grid>;
 return <Modal open size="sm" danger={permanent||action==='decommission'} modalHeading={blocked?'Decommission site':label}
  primaryButtonText={edit?'Save':label} primaryButtonDisabled={!canSave} secondaryButtonText="Cancel"
  selectorPrimaryFocus={edit||permanent?'#directory-action-name':undefined}
  onRequestClose={()=>{if(!pending)onClose();}} onRequestSubmit={save}>
  {fields}
 </Modal>;
}
export function DirectoryEditForm(props){
 return <DirectoryActionDialog {...props} action="rename" embedded/>;
}
export function CustomerEdit({customer,onSaved,teams}){
 const [open,setOpen]=useState(false);
 return <>
  <Button kind="secondary" renderIcon={Edit} onClick={()=>setOpen(true)}>Edit customer</Button>
  {open&&<DirectoryActionDialog customer={customer} teams={teams} action="rename" onClose={()=>setOpen(false)}
   onSaved={message=>{setOpen(false);onSaved(message);}}/>}
 </>;
}
export function SiteActions({customer,site,onSaved}){
 const [action,setAction]=useState(null);
 const trigger=React.useRef(null);
 const close=()=>{setAction(null);requestAnimationFrame(()=>trigger.current?.focus());};
 const choices=site.retired_at?(customer.canManage?['restore','delete']:['restore']):['rename','decommission'];
 return <>
  <RowOverflowMenu ref={trigger} aria-label={'Actions for '+site.site} iconDescription={'Actions for '+site.site} size="sm">
   {choices.map(key=><OverflowMenuItem key={key} itemText={labels[key]} isDelete={key==='delete'||key==='decommission'}
    onClick={()=>setAction(key)}/>)}
  </RowOverflowMenu>
  {action&&<DirectoryActionDialog customer={customer} site={site} action={action} onClose={close}
   onSaved={message=>{close();onSaved(message);}}/>}
 </>;
}

export function DirectoryLifecycle({customer,site,onSaved,edit=false,siteHeader=false,compact=false}){
 const [action,setAction]=useState(null);
 const trigger=React.useRef(null);
 const retired=Boolean(site?site.retired_at:customer.retiredAt);
 function close(){
  setAction(null);
  if(siteHeader)requestAnimationFrame(()=>trigger.current?.focus());
 }
 return <>
  {edit?<Button kind="secondary" renderIcon={Edit} onClick={()=>setAction('rename')}>Edit site</Button>:retired?
   <Stack orientation="horizontal" gap={3}>
    <Button kind="secondary" onClick={()=>setAction('restore')}>Restore</Button>
    {customer.canManage&&<Button kind="danger--ghost" onClick={()=>setAction('delete')}>Delete permanently</Button>}
   </Stack>:
   <Button kind="danger--ghost" size={compact?"md":undefined}
    ref={siteHeader?trigger:undefined} onClick={()=>setAction('decommission')}>{siteHeader?'Decommission site':'Decommission'}</Button>}
  {action&&<DirectoryActionDialog customer={customer} site={site} action={action} onClose={close}
   onSaved={message=>{setAction(null);onSaved(message,action);}}/>}
 </>;
}

export function CustomerCreate({onCreated}){
 const trigger=React.useRef(null);
 const [open,setOpen]=useState(false),[name,setName]=useState(''),[pending,setPending]=useState(false),[error,setError]=useState('');
 const [code,setCode]=useState('');
 const close=()=>{if(!pending){setOpen(false);requestAnimationFrame(()=>trigger.current?.focus());}};
 async function save(){
  if(!open||!name.trim()||pending)return;
  setPending(true);setError('');
  try{
   const created=await api('/api/customers',{method:'POST',json:{name:name.trim(),...(code.trim()?{customer_code:code.trim()}:{})}});
   setOpen(false);onCreated(created.id);
  }catch(e){setError(messages[e.code]||(e.status===403?'You do not have permission to create customers.':'Could not create the customer. Refresh and retry.'));}
  finally{setPending(false);}
 }
 return <>
  <Button ref={trigger} size="lg" renderIcon={Add} onClick={()=>{setName('');setCode('');setError('');setOpen(true);}}>New customer</Button>
  {open&&createPortal(<Modal open size="sm" modalHeading="New customer" primaryButtonText="Create customer"
   secondaryButtonText="Cancel" primaryButtonDisabled={pending||!name.trim()} onRequestClose={close}
   onRequestSubmit={save} selectorPrimaryFocus="#directory-new-customer" launcherButtonRef={trigger}>
   <TextInput id="directory-new-customer" labelText="Customer name" value={name}
    onChange={event=>setName(event.target.value)} maxLength={120} required/>
   <CustomerIdField prefix="new-customer" code={code} setCode={setCode}/>
   {error&&<InlineNotification kind="error" lowContrast hideCloseButton title={error}/>}
  </Modal>,trigger.current?.closest('[data-floating-menu-container]')??document.body)}
 </>;
}

export function DeviceLifecycle({asset,customer,onSaved,editHref,canRemove=true,canEdit=true,canDecommission=true,disabled=false,showRetire=true,retireText=false,extraAction}){
 const [action,setAction]=useState(null),[name,setName]=useState(''),[pending,setPending]=useState(false),[error,setError]=useState('');
 const retired=Boolean(asset.retired_at);
 const permanent=action==='delete';
 const label=permanent?'Delete permanently':action==='restore'?'Restore':'Decommission';
 function start(next){setName('');setError('');setAction(next);}
 async function save(){
  if(!action||pending||(permanent&&name!==asset.hostname))return;
  setPending(true);setError('');
  try{
   const url=endpoint('assets',asset.id,permanent?'permanent-removal':'retirement')+'?'+new URLSearchParams({workspace_id:customer.id});
   await api(url,{method:permanent?'POST':'PATCH',json:permanent?{confirmed_name:name,expected_retired_at:asset.retired_at}:{action}});
   setAction(null);onSaved(permanent?'Device deleted.':action==='restore'?'Device restored.':'Device decommissioned.');
  }catch(e){setError(e.code==='HISTORY_OR_DEPENDENCIES'?'This device has retained records or assessment history and cannot be deleted.':e.code==='ACTIVE_DEPENDENCIES'?'Restore the site first.':'The device could not be changed. Refresh and retry.');}
  finally{setPending(false);}
 }
 return <>
  <Stack orientation="horizontal" gap={2}>
   {retired?<>{canDecommission&&<Button kind="ghost" size="sm" hasIconOnly autoAlign disabled={disabled} renderIcon={Renew}
    iconDescription={'Restore '+asset.hostname} onClick={()=>start('restore')}/>}
    {canRemove&&<Button kind="danger--ghost" size="sm" hasIconOnly autoAlign disabled={disabled} renderIcon={TrashCan}
     iconDescription={'Delete permanently '+asset.hostname} onClick={()=>start('delete')}/>}</>:
    <>{canEdit&&editHref&&<Button kind="ghost" size="sm" hasIconOnly autoAlign disabled={disabled} renderIcon={Edit}
     iconDescription={'Edit '+asset.hostname} href={editHref}/>}
     {canDecommission&&showRetire&&(retireText?
      <Button kind="danger--ghost" renderIcon={Archive} onClick={()=>start('retire')}>Decommission</Button>:
      <Button kind="ghost" size="sm" hasIconOnly autoAlign disabled={disabled} renderIcon={Archive}
       iconDescription={'Decommission '+asset.hostname} onClick={()=>start('retire')}/>)}{extraAction?.(disabled)}</>}
  </Stack>
  {action&&<Modal open size="sm" danger={action!=='restore'} modalHeading={action==='retire'?'Decommission device':label}
   primaryButtonText={label} secondaryButtonText="Cancel" primaryButtonDisabled={pending||(permanent&&name!==asset.hostname)}
   onRequestClose={()=>{if(!pending)setAction(null);}} onRequestSubmit={save}>
   <p><strong>{asset.hostname}</strong></p>
   {action==='retire'&&<p>This device will leave active inventory and vulnerability tracking. Its history stays available, and you can restore it later.</p>}
   {permanent&&<TextInput id={'confirm-device-'+asset.id} labelText="Type the exact hostname to confirm" value={name} onChange={event=>setName(event.target.value)}/>}
   {error&&<InlineNotification kind="error" hideCloseButton title={error}/>}
  </Modal>}
 </>;
}


export function DeviceEditForm({asset,customer,teams,onClose,onSaved}){
 const [hostname,setHostname]=useState(asset.hostname),[external,setExternal]=useState(asset.external_id??'');
 const [site,setSite]=useState(asset.site_id),[version,setVersion]=useState(asset.version);
 const initialTeam=asset.responsible_team??null;
 const [team,setTeam]=useState(initialTeam);
 const teamChange=team!==initialTeam?{expected:initialTeam,name:team}:null;
 const initialModel=asset.model_display??asset.model??'';
 const [model,setModel]=useState(initialModel);
 const [pending,setPending]=useState(false),[error,setError]=useState(''),[duplicateId,setDuplicateId]=useState(false);
 const vendor=displayVendor(asset.vendor),product=releaseProduct(asset.product);
 const modelChange=model!==initialModel?{expected:asset.model??null,name:model.trim()||null}:null;
 const changedVersion=value=>value?.trim()&&value.trim()!==asset.version?{expected:asset.version,name:value.trim()}:null;
 const versionChange=changedVersion(version);
 const activeSites=customer.locations.filter(item=>!item.retired_at);
 const editable=hostname.trim()&&activeSites.some(item=>item.site_id===site)&&(version?.trim()||version===asset.version)&&!duplicateId&&
  (hostname.trim()!==asset.hostname||site!==asset.site_id||external.trim()!==(asset.external_id??'')||
   modelChange||versionChange||teamChange);
 async function save(event){
  event.preventDefault();
  if(pending||!editable)return;
  setPending(true);setError('');setDuplicateId(false);
  try{
   const url=endpoint('assets',asset.id,'identity')+'?'+new URLSearchParams({workspace_id:customer.id});
   await api(url,{method:'PATCH',json:{
    expected_hostname:asset.hostname,expected_site_id:asset.site_id,hostname:hostname.trim(),site_id:site,
    ...(external.trim()!==(asset.external_id??'')?{external_id:{expected:asset.external_id??null,name:external.trim()||null}}:{}),
    ...(modelChange?{model:modelChange}:{}),
    ...(teamChange?{team:teamChange}:{}),
    ...(versionChange?{software_version:versionChange}:{}),
   }});
   onSaved('Device saved.');
  }catch(e){
   if(e.code==='DUPLICATE_EXTERNAL_ID')setDuplicateId(true);
   else setError(e.status===409?'The device changed, or the destination site is unavailable. Reload and retry.':
    'The device could not be saved. Check the hostname, ID and permissions.');
  }
  finally{setPending(false);}
 }
 return <form className="device-form" onSubmit={save}>
  <DeviceFormSection title="Location">
   <DeviceFormField><TextInput id="edit-site-device-customer" labelText="Customer" value={customer.customer} readOnly/></DeviceFormField>
   <DeviceFormField><DeviceSitePicker id="edit-site-device-site" sites={activeSites} value={site} onChange={setSite}
    disabled={pending||!activeSites.length}/></DeviceFormField>
  </DeviceFormSection>
  <DeviceFormSection title="Device">
   <DeviceFormField><TextInput id="edit-site-device-hostname" labelText="Hostname" required value={hostname} onChange={event=>setHostname(event.target.value)} maxLength={253} disabled={pending}/></DeviceFormField>
   <DeviceFormField><TextInput id="edit-site-device-id" labelText={deviceCmdbIdOptionalLabel}
    invalid={duplicateId} invalidText={duplicateDeviceCmdbId} value={external} onChange={event=>{setExternal(event.target.value);setDuplicateId(false);}}
    maxLength={120} disabled={pending}/></DeviceFormField>
   <DeviceFormField><CustomerTeamField id="edit-device-team"
    teams={[...(teams??[]),initialTeam]} value={team} onChange={setTeam} disabled={pending||!Array.isArray(teams)}
    unassignedLabel={inheritedTeamChoice(asset)}/></DeviceFormField>
  </DeviceFormSection>
  <DeviceFormSection title="Hardware and software">
   <DeviceFormField><TextInput id="edit-site-device-vendor" labelText="Vendor" value={vendor} readOnly/></DeviceFormField>
   <DeviceFormField><TextInput id="edit-site-device-product" labelText="Software family" value={product} readOnly/></DeviceFormField>
   <DeviceFormField><DeviceModelPicker id="edit-site-device-model"
    workspace={customer.id} vendor={asset.vendor} family={asset.product} value={model} onChange={setModel} disabled={pending} label="Model (optional)"/></DeviceFormField>
   <DeviceFormField><DeviceFirmwarePicker id="edit-site-device-firmware"
    vendor={vendor} product={product} model={modelChange?model:asset.model} recorded={asset.version}
    value={version} onChange={setVersion} disabled={pending}/></DeviceFormField>
  </DeviceFormSection>
  <Grid fullWidth><Column sm={4} md={8} lg={12}><Stack gap={4} className="device-form-actions">
   {error&&<InlineNotification kind="error" hideCloseButton title={error}/>}
   <Stack orientation="horizontal" gap={3} className="device-form-buttons">
    <Button type="submit" disabled={!editable||pending}>Save changes</Button>
    <Button kind="secondary" type="button" disabled={pending} onClick={onClose}>Cancel</Button>
   </Stack>
  </Stack></Column></Grid>
 </form>;
}
