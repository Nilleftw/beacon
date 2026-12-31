import React,{createContext,useContext,useEffect,useRef,useState} from 'react';
import {Accordion,AccordionItem,Button,Checkbox,Column,Form,Grid,InlineLoading,InlineNotification,Modal,PasswordInput,Select,SelectItem,Stack,Tag,TextInput,Tile,Toggle} from '@carbon/react';
import {ExternalLink} from './external-link.jsx';
import {api,readPages,workspacePath} from './live-api.mjs';
import {TableView,useCompactLayout} from './data-table.jsx';
import {canWriteDevice} from './live-devices.jsx';

const path='/api/settings/netbox';
const guide='https://github.com/Nilleftw/beacon/blob/main/docs/NETBOX.md';
const fieldPattern=/^[A-Za-z0-9_]{1,50}$/;
const networkVendors=new Set(['fortinet','cisco','palo_alto','juniper','ubiquiti','hpe','mikrotik','netgate']);
const display=value=>value===null||value===undefined||value===''?'Not recorded':String(value);
const vendorLabels={fortinet:'Fortinet',cisco:'Cisco',palo_alto:'Palo Alto Networks',juniper:'Juniper',ubiquiti:'Ubiquiti',hpe:'HPE Aruba',mikrotik:'MikroTik',netgate:'Netgate'};
const emptySelection={};
const validApproval=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const conditionalWriteVersion=value=>{const match=/^4\.7\.([0-9]{1,3})$/.exec(value??'');return Boolean(match&&Number(match[1])>=8);};
const titleFor={create:'Create',update:'Update',unchanged:'Unchanged',conflict:'Conflict'};
const errorNotice=(error,fallback)=>({kind:'error',title:error?.status===403?'You do not have permission for this action.':error?.status===409?'The reviewed state changed. Reload and preview again.':fallback});
const success=(title,subtitle)=>({kind:'success',title,subtitle});
const countLabel=count=>count+' '+(count===1?'device':'devices');
const choiceValue=(vendor,product)=>JSON.stringify([vendor,product]);
function productChoices(data){
 return (data?.items??[]).filter(row=>networkVendors.has(row.vendor)).flatMap(row=>
  (row.products??[]).filter(product=>typeof product.id==='string'&&typeof product.name==='string')
   .map(product=>({vendor:row.vendor,product:product.id,label:vendorLabels[row.vendor]+' / '+product.name})));
}
function Facts({items}){
 return <dl className="record-facts">{items.map(([label,value])=><div key={label}><dt>{label}</dt><dd>{display(value)}</dd></div>)}</dl>;
}
function Notice({value}){return value&&<InlineNotification lowContrast hideCloseButton {...value}/>;}
function operationPath(operation,workspace){return workspacePath(path+'/'+operation,workspace);}
const ConnectionDisclosureLock=createContext(false);
function ConnectionDisclosureToggle(props){
 const locked=useContext(ConnectionDisclosureLock);
 // Carbon's item-level disabled prop hides the panel. Keep an already-open
 // panel visible and disable only its existing native expando button.
 return <button type="button" {...props} disabled={props.disabled||locked}/>;
}
function Connection({state,apply,onChange,onDraft,busy,setBusy,notice,setNotice,disclosureOpen,setDisclosureOpen}){
 const [field,setField]=useState(state.firmware_field??''),[readToken,setReadToken]=useState(''),[writeToken,setWriteToken]=useState(''),[removeWrite,setRemoveWrite]=useState(false);
 const dirty=field!==(state.firmware_field??'')||Boolean(readToken||writeToken||removeWrite);
 const valid=fieldPattern.test(field)&&Boolean(state.read_token_set||readToken.trim());
 const updating=state.enabled===true;
 const forceOpen=!state.configured||!state.tested||!updating||dirty||notice?.kind==='error'||notice?.kind==='warning';
 const open=forceOpen||disclosureOpen;
 // Once opened for a required setup or recovery state, remain open until
 // the Operator explicitly closes the clean, verified connection panel.
 useEffect(()=>{if(forceOpen)setDisclosureOpen(true);},[forceOpen,setDisclosureOpen]);
 const writeSupported=conditionalWriteVersion(state.netbox_version);
 useEffect(()=>onDraft(dirty),[dirty,onDraft]);
 function clear(){setReadToken('');setWriteToken('');setRemoveWrite(false);}
 async function reconcile(){try{apply(await api(path));}catch{apply(null);}}
 async function save(event){
  event.preventDefault();if(!valid||!dirty||busy)return;
  setBusy(true);setNotice(null);onChange();
  try{
   const next=await api(path,{method:'PUT',json:{firmware_field:field,...(readToken?{read_token:readToken}:{}),...(removeWrite?{write_token:''}:writeToken?{write_token:writeToken}:{})}});
   apply(next);setNotice(next.tested?success('No connection changes were necessary.'):success('Draft saved.','Test the connection before enabling it. Both operations are disabled until re-enabled.'));
  }catch(error){await reconcile();setNotice(errorNotice(error,'Could not save the NetBox draft. Check the field and supplied credentials. Use distinct read and write tokens.'));}
  finally{clear();setBusy(false);}
 }
 async function test(){
  if(!state.configured||dirty||busy)return;
  setBusy(true);setNotice(null);onChange();
  try{
   const next=await api(path+'/test',{method:'POST',json:{}});
   apply(next);setNotice(next.tested?success('Read connection verified.','A write token is not proven writable by this test.'): {kind:'warning',title:'NetBox read connection was not verified.'});
  }catch(error){await reconcile();setNotice(errorNotice(error,'Could not verify the NetBox read connection. Check the allowed HTTPS origin, trust and read token.'));}
  finally{setBusy(false);}
 }
 async function enable(enabled,writeback_enabled){
  if(busy||dirty||enabled&&!state.tested||writeback_enabled&&(!enabled||!state.write_token_set||!writeSupported))return;
  setBusy(true);setNotice(null);onChange();
  try{const next=await api(path+'/enabled',{method:'PUT',json:{enabled,writeback_enabled}});apply(next);setNotice(success('NetBox operation settings saved.'));}
  catch(error){await reconcile();setNotice(errorNotice(error,'Could not change the NetBox operation settings. Reload before trying again.'));}
  finally{setBusy(false);}
 }
 return <Tile><Stack gap={4}>
  <h2>Connection</h2>
  <div className="settings-record-tags"><Tag type={state.tested?'green':'gray'} size="sm">{state.tested?'Read connection verified':state.configured?'Draft saved':'Not configured'}</Tag>
   <Tag size="sm" type={updating?'blue':'gray'}>{updating?'Enabled':'Disabled'}</Tag></div>
  <p>Host-managed HTTPS origin. Beacon contacts only this deployment during explicit operations.</p>
  <Facts items={[['Allowed origin',state.allowed_origin],['NetBox version',state.netbox_version],['Saved firmware custom field',state.firmware_field],['Read token',state.read_token_set?'Saved':'Not saved'],['Write token',state.write_token_set?'Saved':'Not saved']]}/>
  <ConnectionDisclosureLock.Provider value={forceOpen||busy}>
   <Accordion size="sm"><AccordionItem title="Connection settings" open={open}
    renderToggle={ConnectionDisclosureToggle} onHeadingClick={({isOpen})=>setDisclosureOpen(isOpen)}>
   <Form aria-label="NetBox connection settings" onSubmit={save}><Grid fullWidth withRowGap>
   <Column sm={4} md={4} lg={8}><TextInput id="netbox-field" labelText="Firmware custom field" helperText="Exact NetBox custom field name, not a display label. Letters, digits and underscore." value={field} maxLength={50} required disabled={busy} onChange={event=>setField(event.target.value)} invalid={field!==''&&!fieldPattern.test(field)} invalidText="Use 1–50 letters, digits or underscores."/></Column>
   <Column sm={4} md={4} lg={8}><PasswordInput id="netbox-read-token" labelText="Read API token" helperText={state.read_token_set?'Leave blank to keep the saved read token.':'Enter a read-only token for NetBox devices and metadata.'} value={readToken} maxLength={4096} autoComplete="new-password" disabled={busy} onChange={event=>setReadToken(event.target.value)}/></Column>
   <Column sm={4} md={4} lg={8}><Stack gap={3}>
    <PasswordInput id="netbox-write-token" labelText="Write API token (optional)" helperText={state.write_token_set?'Leave blank to keep the saved write token.':'Use a separate, least-privilege token for firmware writeback.'} value={writeToken} maxLength={4096} autoComplete="new-password" disabled={busy||removeWrite} onChange={event=>setWriteToken(event.target.value)}/>
    {state.write_token_set&&<Checkbox id="netbox-remove-write-token" labelText="Clear saved write token" checked={removeWrite} disabled={busy} onChange={(_,data)=>{setRemoveWrite(data.checked);setWriteToken('');}}/>}
   </Stack></Column>
   <Column sm={4} md={8} lg={16}><p className="settings-section-description">Saving a draft disables operations until a new connection test and re-enablement. Stored tokens are never displayed.</p></Column>
   <Column sm={4} md={8} lg={16}><div className="field-actions">
    <Button type="submit" disabled={!valid||!dirty||busy}>Save draft</Button>
    <Button kind="secondary" disabled={!state.configured||dirty||busy} onClick={test}>Test connection</Button>
   </div></Column>
   </Grid></Form>
   </AccordionItem></Accordion>
  </ConnectionDisclosureLock.Provider>
  <Toggle id="netbox-enabled" labelText="Enable manual NetBox operations" labelA="Off" labelB="On" toggled={updating} disabled={busy||dirty||(!state.tested&&!updating)} onToggle={value=>enable(value,value&&state.writeback_enabled)}/>
  <Toggle id="netbox-writeback-enabled" labelText="Allow reviewed firmware writeback" labelA="Off" labelB="On" toggled={state.writeback_enabled===true} disabled={busy||dirty||!updating||!state.tested||!state.write_token_set||!writeSupported} onToggle={value=>enable(true,value)}/>
  {state.tested&&!writeSupported&&<InlineNotification kind="info" lowContrast hideCloseButton title="Firmware writeback is unavailable for this NetBox version." subtitle="Conditional writeback requires NetBox 4.7.8 or a later validated 4.7 release. Manual import remains available."/>}
  <p className="settings-section-description">A read test does not verify write permission. Writeback requires a separate token and review. No automatic import or writeback.</p>
  {busy&&<InlineLoading description="Processing request…"/>}
  <Notice value={notice}/>
 </Stack></Tile>;
}
function DeviceRows({items,selection,setSelection,choices,busy,onEdit}){
 const compact=useCompactLayout('(width < 66rem)');
 const selectedCount=Object.keys(selection).length;
 function toggle(device,checked){
  if(busy||checked&&selectedCount>=25)return;
  onEdit();setSelection(current=>{const next={...current};if(checked)next[device.id]='';else delete next[device.id];return next;});
 }
 const rows=items.map(device=>{
  const selected=Object.hasOwn(selection,device.id);
  const label=display(device.name);
  const choose=<Checkbox id={'netbox-device-'+device.id} labelText={'Select '+label+' (ID '+device.id+')'} checked={selected} disabled={busy||(!selected&&selectedCount>=25)} onChange={(_,data)=>toggle(device,data.checked)}/>;
  const mapping=selected?<Select id={'netbox-product-'+device.id} labelText={'Software family for '+label+' (ID '+device.id+')'} value={selection[device.id]} disabled={busy} onChange={event=>{onEdit();setSelection(current=>({...current,[device.id]:event.target.value}));}}>
   <SelectItem value="" text="Select a software family"/>{choices.map(choice=><SelectItem key={choiceValue(choice.vendor,choice.product)} value={choiceValue(choice.vendor,choice.product)} text={choice.label}/>)}
  </Select>:'Not selected';
  return {id:String(device.id),name:compact?<Stack gap={3}>{choose}<Facts items={[['NetBox device ID',device.id],['Tenant',device.tenant_name],['Site',device.site_name],['Manufacturer',device.manufacturer],['Model',device.model],['Platform',device.platform],['Firmware',device.firmware],['Status',device.status]]}/>{mapping}</Stack>:choose,
   location:<Facts items={[['Tenant',device.tenant_name],['Site',device.site_name]]}/>,identity:<Facts items={[['Manufacturer',device.manufacturer],['Model',device.model],['Platform',device.platform]]}/>,firmware:<Facts items={[['Firmware',device.firmware],['Status',device.status]]}/>,mapping,
   searchValues:[device.id,device.name,device.tenant_name,device.site_name,device.manufacturer,device.model,device.platform,device.firmware,device.status],sortValues:{name:label}};
 });
 return <TableView id="netbox-device-selection" title="NetBox devices" headers={[[ 'name','Device',false],['location','Remote location',false],['identity','Hardware / platform',false],['firmware','Firmware / status',false],['mapping','Beacon software family',false]]}
  rows={rows} compactColumns={['name']} compactQuery="(width < 66rem)" compactSearch={compact} compactControls={false} countLabels={['device','devices']} pageSizes={[10,25,50]} stickyColumns={false} density="multiline" emptyMessage="No NetBox devices match this view."/>;
}
function ImportPreview({preview,busy,commit,cancel,launcher}){
 const compact=useCompactLayout('(width < 66rem)');
 const counts=Object.fromEntries(['create','update','unchanged','conflict'].map(key=>[key,preview.result.rows.filter(row=>row.action===key).length]));
 const rows=preview.result.rows.map(row=>{
  const action=<Tag size="sm" type={row.action==='conflict'?'red':row.action==='unchanged'?'gray':'blue'}>{titleFor[row.action]??'Review'}</Tag>;
  const details=[['NetBox device ID',row.device_id],['Manufacturer',row.manufacturer],['Model',row.model],['Platform',row.platform],['Beacon software family',vendorLabels[row.vendor]+' / '+row.product],['Existing firmware',row.current_version],['NetBox firmware',row.source_version],['Reason',row.reason]];
  return {id:String(row.device_id),device:compact?<Stack gap={2}><strong>{display(row.name)}</strong>{action}<Facts items={details}/></Stack>:display(row.name),action,existing:display(row.current_version),incoming:display(row.source_version),product:vendorLabels[row.vendor]+' / '+row.product,reason:display(row.reason),searchValues:[row.name,row.device_id,row.vendor,row.product]};
 });
 return <Stack gap={4}>
  <h3>Import preview</h3>
  <Facts items={ [['Beacon customer',preview.customerName],['Beacon site',preview.siteName],['Create',counts.create],['Update',counts.update],['Unchanged',counts.unchanged],['Conflicts',counts.conflict]]}/>
  <TableView id="netbox-import-preview" title="Import preview" rows={rows} headers={ [['device','Device',false],['action','Action',false],['product','Software family',false],['existing','Existing firmware',false],['incoming','NetBox firmware',false],['reason','Reason',false]]} compactColumns={['device']} compactQuery="(width < 66rem)" compactControls={false} countLabels={['device','devices']} showToolbar={false} pager={false}/>
  {!preview.result.can_commit&&<InlineNotification kind="warning" hideCloseButton title="This preview cannot be committed." subtitle="Resolve conflicts or revise the selection and preview again."/>}
  <div className="field-actions"><Button ref={launcher} disabled={busy||!preview.result.can_commit||!validApproval(preview.result.approval_hash)} onClick={commit}>Review and import</Button> <Button kind="ghost" disabled={busy} onClick={cancel}>Discard preview</Button></div>
 </Stack>;
}
function Operations({state,onImported,busy,setBusy}){
 const [notice,setNotice]=useState(null);
 const [remote,setRemote]=useState(null),[choices,setChoices]=useState([]),[selection,setSelection]=useState(emptySelection);
 const [customers,setCustomers]=useState([]),[workspace,setWorkspace]=useState(''),[sites,setSites]=useState([]),[site,setSite]=useState('');
 const [preview,setPreview]=useState(null),[links,setLinks]=useState(null),[asset,setAsset]=useState(''),[writePreview,setWritePreview]=useState(null),[confirm,setConfirm]=useState('');
 const importLauncher=useRef(null),writeLauncher=useRef(null);
 const customer=customers.find(row=>String(row.id)===workspace);
 const targetSite=sites.find(row=>String(row.id)===site);
 const linked=links?.find(row=>String(row.asset_id)===asset);
 const selectedCount=Object.keys(selection).length;
 const validSelection=Object.values(selection).every(value=>choices.some(choice=>choiceValue(choice.vendor,choice.product)===value));
 function resetImport(){setPreview(null);setNotice(null);}
 function resetWrite(){setWritePreview(null);setNotice(null);}
 function closeConfirm(){if(!busy){setConfirm('');requestAnimationFrame(()=>((confirm==='import'?importLauncher:writeLauncher).current)?.focus({preventScroll:true}));}}
 useEffect(()=>{
  if(!state.enabled)return;
  const controller=new AbortController();
  readPages('/api/msp/workspaces',100,controller.signal).then(items=>{if(!controller.signal.aborted)setCustomers(items.filter(canWriteDevice));}).catch(()=>{if(!controller.signal.aborted)setNotice({kind:'error',title:'Could not load authorized Beacon customers.'});});
  return()=>controller.abort();
 },[state.enabled]);
 useEffect(()=>{
  if(!workspace)return;
  const controller=new AbortController();setSites([]);
  api(workspacePath('/api/sites',workspace),{signal:controller.signal}).then(result=>{if(!controller.signal.aborted)setSites((result.items??[]).filter(row=>!row.retired_at));}).catch(()=>{if(!controller.signal.aborted)setNotice({kind:'error',title:'Could not load sites for the selected customer.'});});
  return()=>controller.abort();
 },[workspace]);
 async function loadDevices(){
  if(busy||!state.enabled)return;
  setBusy(true);setRemote(null);setSelection(emptySelection);resetImport();
  try{
   const available=productChoices(await api('/api/vendor-modules'));
   if(!available.length){setNotice({kind:'error',title:'No verified Beacon network software families are available.'});return;}
   const response=await api(path+'/devices',{method:'POST',json:{}});
   if(!Array.isArray(response.items)||response.items.length>1000||response.items.some(row=>!Number.isSafeInteger(row.id)||row.id<1)||new Set(response.items.map(row=>row.id)).size!==response.items.length)throw Error('Invalid response');
   setChoices(available);setRemote(response.items);setNotice(success(countLabel(response.items.length)+' loaded.','Select up to 25 devices and assign their Beacon software families.'));
  }catch(error){setNotice(error?.code==='NETBOX_PAGINATION_LIMIT'?{kind:'warning',title:'NetBox returned more devices than the supported limit of 1,000.',subtitle:'Limit the read token to the relevant devices and try again.'}:errorNotice(error,'Could not load NetBox devices. Check the connection and permissions.'));}
  finally{setBusy(false);}
 }
 async function previewImport(){
  if(busy||!customer||!targetSite||!selectedCount||selectedCount>25||!validSelection)return;
  setBusy(true);resetImport();
  const body={site_id:site,devices:Object.entries(selection).map(([id,value])=>{const [vendor,product]=JSON.parse(value);return {device_id:Number(id),vendor,product};})};
  try{
   const result=await api(operationPath('import/preview',workspace),{method:'POST',json:body});
   if(!Array.isArray(result.rows)||result.rows.length!==body.devices.length||!validApproval(result.approval_hash)||new Set(result.rows.map(row=>row.device_id)).size!==body.devices.length||result.rows.some(row=>!body.devices.some(device=>device.device_id===row.device_id&&device.vendor===row.vendor&&device.product===row.product)||!Object.hasOwn(titleFor,row.action)))throw Error('Invalid response');
   setPreview({body,result,workspace,customerName:customer.name,siteName:targetSite.name});
  }catch(error){setNotice(errorNotice(error,'Could not preview the selected devices. Reload and check the mapping.'));}
  finally{setBusy(false);}
 }
 async function commitImport(){
  if(busy||confirm!=='import'||!preview?.result.can_commit||!validApproval(preview.result.approval_hash))return;
  setBusy(true);setNotice(null);
  try{
   const result=await api(operationPath('import/commit',preview.workspace),{method:'POST',json:{...preview.body,approval_hash:preview.result.approval_hash}});
   const counts=result.counts??Object.fromEntries(['create','update','unchanged'].map(action=>[action,(result.rows??[]).filter(row=>row.action===action).length]));
   setNotice(success('Import completed.',(counts.created??counts.create??0)+' created, '+(counts.updated??counts.update??0)+' updated, '+(counts.unchanged??0)+' unchanged.'));
   setPreview(null);setSelection(emptySelection);setLinks(null);setAsset('');setWritePreview(null);onImported?.();
  }catch(error){setNotice(errorNotice(error,'Could not verify the import outcome. Reload inventory and preview again before retrying.'));setPreview(null);}
  finally{setConfirm('');setBusy(false);}
 }
 async function loadLinks(){
  if(busy||!customer||!state.enabled)return;
  setBusy(true);setLinks(null);setAsset('');resetWrite();
  try{const response=await api(operationPath('links',workspace));if(!Array.isArray(response.items))throw Error('Invalid response');setLinks(response.items);}
  catch(error){setNotice(errorNotice(error,'Could not load linked Beacon devices.'));}
  finally{setBusy(false);}
 }
 async function previewWrite(){
  if(busy||!customer||!linked||!state.writeback_enabled)return;
  setBusy(true);resetWrite();
  try{
   const result=await api(operationPath('writeback/preview',workspace),{method:'POST',json:{asset_id:asset}});
   if(!validApproval(result.approval_hash)||result.device_id!==linked.device_id||result.firmware_field!==state.firmware_field)throw Error('Invalid response');
   setWritePreview({result,workspace,asset,hostname:linked.hostname,customerName:customer.name});
  }catch(error){setNotice(errorNotice(error,'Could not verify the current NetBox firmware. Reload the linked devices and try again.'));}
  finally{setBusy(false);}
 }
 async function commitWrite(){
  if(busy||confirm!=='write'||!writePreview?.result.can_write||!validApproval(writePreview.result.approval_hash))return;
  setBusy(true);setNotice(null);
  try{
   const result=await api(operationPath('writeback/commit',writePreview.workspace),{method:'POST',json:{asset_id:writePreview.asset,approval_hash:writePreview.result.approval_hash}});
   if(result?.status!=='verified')throw Error('Unverified outcome');
   setNotice(success('Firmware writeback verified.','NetBox returned the reviewed value.'));
  }catch(error){setNotice(errorNotice(error,'The writeback outcome could not be verified. Reload and preview again before retrying.'));}
  finally{setWritePreview(null);setLinks(null);setAsset('');setRemote(null);setSelection(emptySelection);setPreview(null);setConfirm('');setBusy(false);}
 }
 const write=writePreview?.result;
 return <Tile><Stack gap={5}>
  <h2>Manual inventory operations</h2>
  {!state.enabled?<p>Test and enable the NetBox connection before importing devices or reviewing firmware writeback.</p>:<>
   <p>Choose an existing Beacon customer. NetBox tenant and site are shown for review; they never create or change Beacon customers or sites automatically.</p>
   <Grid fullWidth withRowGap>
    <Column sm={4} md={4} lg={8}><Select id="netbox-customer" labelText="Beacon customer" value={workspace} disabled={busy} onChange={event=>{setWorkspace(event.target.value);setSite('');setSites([]);setLinks(null);setAsset('');resetImport();resetWrite();}}>
     <SelectItem value="" text="Select an authorized customer"/>{customers.map(row=><SelectItem key={row.id} value={String(row.id)} text={row.name}/>)}
    </Select></Column>
    <Column sm={4} md={4} lg={8}><Select id="netbox-site" labelText="Beacon site (for import)" value={site} disabled={busy||!customer} onChange={event=>{setSite(event.target.value);resetImport();}}>
     <SelectItem value="" text="Select an existing site"/>{sites.map(row=><SelectItem key={row.id} value={String(row.id)} text={row.name}/>)}
    </Select></Column>
   </Grid>
   <Stack as="section" gap={4} aria-label="Import devices">
    <h3>Import devices from NetBox</h3>
    <p>Import creates or updates only the explicitly selected devices after review. Beacon does not infer a software family from a manufacturer or platform.</p>
    <div><Button kind="secondary" disabled={busy} onClick={loadDevices}>Load NetBox devices</Button></div>
    {remote&&<>
     <p role="status">{selectedCount} of 25 maximum selected</p>
     <DeviceRows items={remote} choices={choices} selection={selection} setSelection={setSelection} busy={busy} onEdit={resetImport}/>
     <div><Button disabled={busy||!customer||!targetSite||selectedCount===0||!validSelection} onClick={previewImport}>Preview import</Button></div>
    </>}
    {preview&&<ImportPreview preview={preview} busy={busy} launcher={importLauncher} cancel={resetImport} commit={()=>setConfirm('import')}/>}
   </Stack>
   <Stack as="section" gap={4} aria-label="Firmware writeback">
    <h3>Firmware writeback to NetBox</h3>
    <p>Writeback updates only the configured firmware custom field of an explicitly linked NetBox device. No other fields are changed.</p>
    {!state.writeback_enabled?<p>Enable reviewed firmware writeback in Connection before starting a write operation.</p>:<>
     <div><Button kind="secondary" disabled={busy||!customer} onClick={loadLinks}>Load linked Beacon devices</Button></div>
     {links&&links.length===0&&<p>No linked Beacon devices in this customer.</p>}
     {links?.length>0&&<Grid fullWidth><Column sm={4} md={6} lg={8}><Select id="netbox-linked-device" labelText="Linked Beacon device" value={asset} disabled={busy} onChange={event=>{setAsset(event.target.value);resetWrite();}}>
      <SelectItem value="" text="Select a linked device"/>{links.map(row=><SelectItem key={row.asset_id} value={String(row.asset_id)} text={display(row.hostname)+' / NetBox ID '+row.device_id}/>)}
     </Select></Column></Grid>}
     {linked&&<><Facts items={ [['Beacon hostname',linked.hostname],['Beacon firmware',linked.version],['NetBox device ID',linked.device_id]]}/><div><Button kind="secondary" disabled={busy} onClick={previewWrite}>Preview firmware writeback</Button></div></>}
     {write&&<Stack gap={3}>
      <h4>Firmware writeback preview</h4>
      <Facts items={ [['Destination',state.allowed_origin],['NetBox device ID',write.device_id],['Firmware field',write.firmware_field],['Current NetBox firmware',write.old_firmware],['New firmware from Beacon',write.new_firmware],['Last updated',write.last_updated],['Review status',write.reason]]}/>
      {!write.can_write&&<InlineNotification kind="warning" hideCloseButton title="This firmware change cannot be committed." subtitle="Reload and resolve the reported conflict before reviewing again."/>}
      <div><Button ref={writeLauncher} disabled={busy||!write.can_write||!validApproval(write.approval_hash)} onClick={()=>setConfirm('write')}>Review firmware writeback</Button></div>
     </Stack>}
    </>}
   </Stack>
  </>}
  {busy&&<InlineLoading description="Processing request…"/>}
  <Notice value={notice}/>
  {confirm==='import'&&preview&&<Modal open modalHeading="Confirm NetBox import" primaryButtonText="Import devices" secondaryButtonText="Cancel" primaryButtonDisabled={busy||!preview.result.can_commit} launcherButtonRef={importLauncher} onRequestClose={closeConfirm} onRequestSubmit={commitImport}>
   <Stack gap={3}><p>Import {countLabel(preview.result.rows.length)} into the reviewed Beacon customer and site. No NetBox data is written.</p><Facts items={ [['Customer',preview.customerName],['Site',preview.siteName],['Create',preview.result.rows.filter(row=>row.action==='create').length],['Update',preview.result.rows.filter(row=>row.action==='update').length],['Unchanged',preview.result.rows.filter(row=>row.action==='unchanged').length],['NetBox source',state.allowed_origin]]}/></Stack>
  </Modal>}
  {confirm==='write'&&writePreview&&<Modal open danger modalHeading="Confirm firmware writeback" primaryButtonText="Write firmware" secondaryButtonText="Cancel" primaryButtonDisabled={busy||!write.can_write} launcherButtonRef={writeLauncher} onRequestClose={closeConfirm} onRequestSubmit={commitWrite}>
   <Stack gap={3}><p>Update only the reviewed firmware custom field in NetBox. The change is made to the linked remote device record, not the physical device.</p><Facts items={ [['NetBox destination',state.allowed_origin],['NetBox device ID',write.device_id],['Beacon hostname',writePreview.hostname],['Firmware field',write.firmware_field],['Current firmware',write.old_firmware],['New firmware',write.new_firmware]]}/></Stack>
  </Modal>}
 </Stack></Tile>;
}
export function NetBoxSettings({Page,operator,onImported}){
 const [state,setState]=useState(null),[error,setError]=useState(false),[busy,setBusy]=useState(false),[notice,setNotice]=useState(null),[revision,reload]=useState(0),[operationsRevision,invalidate]=useState(0),[draftDirty,setDraftDirty]=useState(false),[disclosureOpen,setDisclosureOpen]=useState(false);
 useEffect(()=>{
  if(!operator)return;
  const controller=new AbortController();setState(null);setError(false);setDisclosureOpen(false);
  api(path,{signal:controller.signal}).then(data=>{if(!controller.signal.aborted){if(typeof data.available!=='boolean')setError(true);else setState(data);}}).catch(()=>{if(!controller.signal.aborted)setError(true);});
  return()=>controller.abort();
 },[operator,revision]);
 return <Page className="settings-subpage settings-record-page" title="NetBox" returnLink={['#/settings','Settings']}>
  {!operator?<InlineNotification kind="error" hideCloseButton title="Only Operators can manage NetBox."/>:!state&&!error?<InlineLoading description="Loading NetBox settings…"/>:error?<Stack gap={3}><InlineNotification kind="error" hideCloseButton title="Could not load NetBox settings."/><div><Button kind="secondary" onClick={()=>reload(value=>value+1)}>Retry</Button></div></Stack>:
   <Stack gap={5}>
    {!state.available?<Tile><Stack gap={3}><h2>NetBox unavailable</h2><p>NetBox is not available in this deployment. A host administrator must allow a specific HTTPS origin; the integration stays unavailable in offline mode or the interactive demo.</p></Stack></Tile>:<>
     <Connection key={state.generation} state={state} apply={value=>{if(typeof value?.available==='boolean')setState(value);else {setState(null);setError(true);}}} onChange={()=>invalidate(value=>value+1)} onDraft={setDraftDirty} busy={busy} setBusy={setBusy} notice={notice} setNotice={setNotice} disclosureOpen={disclosureOpen} setDisclosureOpen={setDisclosureOpen}/>
     <Operations key={operationsRevision+':'+state.generation+':'+draftDirty} state={{...state,enabled:!draftDirty&&state.enabled,writeback_enabled:!draftDirty&&state.writeback_enabled&&conditionalWriteVersion(state.netbox_version)}} busy={busy} setBusy={setBusy} onImported={onImported}/>
    </>}
    <div><ExternalLink href={guide}>NetBox integration guide</ExternalLink></div>
   </Stack>}
 </Page>;
}
