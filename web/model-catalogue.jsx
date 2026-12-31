import React,{useEffect,useRef,useState} from 'react';
import {InlineNotification,Link,Modal,OverflowMenuItem,Select,SelectItem,Stack,TextInput} from '@carbon/react';
import './inventory-catalog.scss';
import {ModelNameDialog} from './device-model-picker.jsx';
import {ModelCompatibilitySummary,ModelEvidence,ModelLifecycleSummary} from './model-evidence.jsx';
import {RowOverflowMenu,TableLoading,TableView,useCompactLayout} from './data-table.jsx';
import {api,endpoint} from './live-api.mjs';
import {inventoryLifecycleFilter,lifecycleFilterValue,modelEndOfSupport} from './inventory-lifecycle-filter.mjs';

const quantity=count=>count===1?'1 device':count+' devices';

function ModelActions({row,compact,launcher,onEvidence,onEdit,onRemove,canManage}){
 const trigger=useRef(null);
 const name='Actions for '+row.name;
 const launch=handler=>{launcher.current=trigger.current;handler();};
 return <RowOverflowMenu ref={trigger} size={compact?'md':'sm'} aria-label={name} iconDescription={name}>
  <OverflowMenuItem itemText="View evidence" onClick={()=>launch(onEvidence)}/>
  {canManage&&<OverflowMenuItem itemText="Edit model" onClick={()=>launch(onEdit)}/>}
  {canManage&&<OverflowMenuItem itemText={row.devices?'Replace model':'Delete model'} hasDivider isDelete onClick={()=>launch(onRemove)}/>}
 </RowOverflowMenu>;
}

export function ModelCatalogue({onCount,onChanged,canManage=true}){
 const [items,setItems]=useState(null), [revision,load]=useState(0);
 const [renaming,setRenaming]=useState(null),[evidence,setEvidence]=useState(null);
 const [dialog,setDialog]=useState(null),[replacement,setReplacement]=useState(''),[confirmation,confirm]=useState('');
 const [pending,setPending]=useState(false), [error,setError]=useState(null),[feedback,setFeedback]=useState('');
 const [loadError,setLoadError]=useState(null),launcher=useRef(null),catalogue=useRef(null);
 const compact=useCompactLayout();
 useEffect(()=>{
  const controller=new AbortController();
  setLoadError(null);
  api('/api/model-catalogue',{signal:controller.signal}).then(data=>{
   if(!controller.signal.aborted)setItems(data.items);
  }).catch(error=>{
   if(!controller.signal.aborted)setLoadError(error.status===403?'Only Operators can manage models.':'The model catalog could not be loaded.');
  });
  return ()=>controller.abort();
 },[revision]);
 useEffect(()=>{onCount(items?.length);},[items,onCount]);
 useEffect(()=>{
  const refresh=()=>load(n=>n+1);
  window.addEventListener('vendor-catalog-changed',refresh);
  return ()=>window.removeEventListener('vendor-catalog-changed',refresh);
 },[]);
 function setConfirmationFor(row){
  setError(null);setReplacement('');confirm('');setDialog(row);
 }
 function close(){
  if(pending)return;
  setDialog(null);
  requestAnimationFrame(()=>{
   (launcher.current?.isConnected?launcher.current:catalogue.current)?.focus();
  });
 }
 function closeRename(){
  setRenaming(null);
  requestAnimationFrame(()=>(launcher.current?.isConnected?launcher.current:catalogue.current)?.focus());
 }
 function finishRename(saved){
  setItems(current=>current.map(item=>item.id===saved.id?{...item,name:saved.name}:item));
  setFeedback(saved.updated_devices>0?'Model corrected on '+quantity(saved.updated_devices)+'.':
   saved.updated_devices===0?'The linked devices already use this model.':'Model name saved.');
  onChanged();load(n=>n+1);closeRename();
 }
 const replacing=Boolean(dialog?.devices);
 const replacements=items?.filter(item=>dialog&&item.id!==dialog.id&&item.vendor===dialog.vendor&&item.family===dialog.family)??[];
 async function submit(){
  if(!dialog||pending||(replacing?!replacement:confirmation!==dialog.name))return;
  setPending(true);setError(null);
  try{
   const result=await api(endpoint('model-catalogue',dialog.id),{method:'DELETE',json:{
    expected_name:dialog.name,expected_devices:dialog.devices,replacement_id:replacing?replacement:null,
   }});
   onChanged();setDialog(null);setFeedback(replacing?'Model replaced on '+quantity(result.updated_devices)+'.':'Model deleted.');
   setItems(current=>current.filter(item=>item.id!==dialog.id).map(item=>item.id===replacement
    ?{...item,devices:item.devices+result.updated_devices,active_devices:item.active_devices+dialog.active_devices}:item));
   load(n=>n+1);requestAnimationFrame(()=>catalogue.current?.focus());
  }catch(error){
   setError(error.status===409?'The model or its device count changed. Cancel and reopen this action.':
    'The model could not be changed. No devices were updated.');
   if(error.status===409)load(n=>n+1);
  }finally{setPending(false);}
 }
 const display=(items??[]).map(row=>{
   const action=<ModelActions row={row} compact={compact} canManage={canManage} launcher={launcher} onEvidence={()=>setEvidence(row)}
    onEdit={()=>{setFeedback('');setRenaming(row);}}
    onRemove={()=>setConfirmationFor(row)}/>;
   const devices=row.devices?<Link href={'#/assets/by-model/'+encodeURIComponent(row.id)}
    aria-label={quantity(row.devices)+' using '+row.name}>{row.devices}</Link>:0;
   const vendor=row.vendor==='palo_alto'?'Palo Alto Networks':row.vendor==='fortinet'?'Fortinet':row.vendor==='cisco'?'Cisco':row.vendor==='ubiquiti'?'Ubiquiti':row.vendor==='juniper'?'Juniper':row.vendor==='mikrotik'?'MikroTik':row.vendor==='netgate'?'Netgate':row.vendor==='hpe'?'HPE Aruba':row.vendor;
   const lifecycle=<ModelLifecycleSummary details={row.lifecycle} vendor={row.vendor}/>;
   const firmware=<ModelCompatibilitySummary details={row.lifecycle} vendor={row.vendor}/>;
   return {...row,lifecycle,firmware,supportLifecycle:lifecycleFilterValue(modelEndOfSupport(row.lifecycle)),name:compact?<Stack gap={2}><strong>{row.name}</strong>
    <dl className="record-facts">
     <div><dt>Vendor</dt><dd>{vendor}</dd></div><div><dt>Product family</dt><dd>{row.family}</dd></div>
     <div><dt>Devices</dt><dd>{devices}</dd></div>
     <div className="model-lifecycle-fact"><dt>Lifecycle</dt><dd>{lifecycle}</dd></div>
     <div className="model-firmware-fact"><dt>Firmware compatibility</dt><dd>{firmware}</dd></div>
    </dl></Stack>:row.name,vendor,devices,action,searchValues:[row.name,vendor,row.family],sortValues:{name:row.name,devices:row.devices}};
  });
 return <section aria-label="Model catalog" className="inventory-catalog" tabIndex={-1} ref={catalogue}
  aria-describedby={!loadError&&items?.length?'model-catalog-count-scope':undefined}>
   {feedback&&<InlineNotification lowContrast kind="success" title={feedback} hideCloseButton/>}
   {loadError?<InlineNotification lowContrast kind="error" title={loadError} hideCloseButton/>:
    items?<TableView catalog filterPanel
     id="model-catalogue" density="multiline" title="Models" countNote={items.length>0&&<small id="model-catalog-count-scope">Device counts include all customers and decommissioned devices. In use counts active devices only.</small>} countLabels={['model','models']} rows={display}
     headers={[[ 'name','Model'],['vendor','Vendor'],['family','Product family'],['devices','Devices'],['lifecycle','Lifecycle',false],['firmware','Firmware compatibility',false],['action','Actions',false]]}
     rowHeader="name" compactColumns={['name','action']} compactControls={false}
     filterDefinitions={[{key:'installed',label:'Installed devices',single:true,options:['In use'],value:row=>row.active_devices>0?'In use':[]},
      inventoryLifecycleFilter,{key:"vendor",label:"Vendor"},{key:"family",label:"Product family"}]} totalCount={items.length}
     emptyMessage={items.length?'No matching models.':'No models in the catalog.'}/>:
    <TableLoading columns={compact?2:7} label="Loading model catalog"/>}

  {evidence&&<ModelEvidence model={evidence} launcher={launcher} onClose={()=>{
   setEvidence(null);
   requestAnimationFrame(()=>(launcher.current?.isConnected?launcher.current:catalogue.current)?.focus());
  }}/>}
  {renaming&&<ModelNameDialog id="catalogue-edit-name" model={renaming} name={renaming.name}
   vendor={renaming.vendor} family={renaming.family} launcher={launcher}
   linkedDevices={renaming.devices} correctionRevision={renaming.correction_revision}
   onClose={closeRename} onSaved={finishRename}/>}
  {dialog&&<Modal open danger size="sm" modalHeading={replacing?'Replace model':'Delete model'}
   primaryButtonText={replacing?'Replace model':'Delete model'} secondaryButtonText="Cancel"
   launcherButtonRef={launcher} selectorPrimaryFocus={replacing&&replacements.length?'#catalogue-replacement':
    !replacing?'#catalogue-confirm-name':undefined}
   primaryButtonDisabled={pending||(replacing?!replacement:confirmation!==dialog.name)}
   onRequestClose={close} onRequestSubmit={submit}>
   <Stack gap={4}>
    {replacing?<>
     <p><strong>{dialog.name}</strong> is used by {quantity(dialog.devices)}. The replacement is applied to those devices, then the old model is removed. Installed firmware does not change.</p>
     {replacements.length?<Select id="catalogue-replacement" labelText="Replacement model" value={replacement}
      disabled={pending} onChange={event=>setReplacement(event.target.value)}>
      <SelectItem value="" text="Select a model" disabled/>
      {replacements.map(item=><SelectItem key={item.id} value={item.id} text={item.name}/>)}
     </Select>:<p>Add a replacement in the same product family before you can remove this model.</p>}
    </>:<>
     <p>No devices use <strong>{dialog.name}</strong>. To permanently delete it from the catalog, enter its exact name.</p>
     <TextInput id="catalogue-confirm-name" labelText="Model name" value={confirmation}
      disabled={pending} onChange={event=>confirm(event.target.value)}/>
    </>}
    {error&&<InlineNotification lowContrast kind="error" title={error} hideCloseButton/>}
   </Stack>
  </Modal>}
 </section>;
}
