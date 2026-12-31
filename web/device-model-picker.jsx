import React,{useEffect,useLayoutEffect,useRef,useState} from 'react';
import {Checkbox,ComboBox,IconButton,InlineNotification,Modal,Stack,TextInput} from '@carbon/react';
import {Add,Edit} from '@carbon/react/icons';
import {api,endpoint} from './live-api.mjs';
import {catalogModelsForProduct} from './firmware-releases.mjs';

const compare=name=>name.trim().replace(/\s+/g,' ').toLowerCase();

export function ModelNameDialog({id,model,workspace,vendor,family,name:initialName,launcher,onClose,onSaved,linkedDevices=0,correctionRevision}){
 const [name,setName]=useState(initialName),[pending,setPending]=useState(false),[error,setError]=useState('');
 const [confirmed,setConfirmed]=useState(false);
 const query=workspace?'?'+new URLSearchParams({workspace_id:workspace}):'';
 async function save(){
  if(!name.trim()||pending)return;
  setPending(true);setError('');
  try{
   const path=model?endpoint('device-models',model.id):endpoint('device-models');
   const saved=await api(path+query,{method:model?'PATCH':'POST',
    json:{vendor,family,name,...(model?{expected:model.name}:{}),
     ...(confirmed?{confirm_device_count:linkedDevices,expected_membership:correctionRevision}:{})}});
   onSaved(saved);
  }catch(e){
   setError(e.code==='MODEL_NAME_EXISTS'?'This model name is already in the catalog.':
    ['MODEL_CHANGED','MODEL_CATALOGUE_CHANGED'].includes(e.code)?'The model or its linked devices changed. Cancel and reopen this action.':
    'The model could not be saved.');
  }finally{setPending(false);}
 }
 return <Modal open size="sm" modalHeading={model?'Edit catalog model':'Add model to catalog'} shouldSubmitOnEnter
  launcherButtonRef={launcher} selectorPrimaryFocus={'#'+id}
  primaryButtonText={confirmed?'Correct and reassess':model?'Save model':'Add model'} secondaryButtonText="Cancel"
  primaryButtonDisabled={pending||!name.trim()} onRequestClose={()=>{if(!pending)onClose();}}
  onRequestSubmit={event=>{event?.preventDefault();event?.stopPropagation();save();}}>
  <Stack gap={5}>
   <TextInput id={id} labelText="Model name" maxLength={80} disabled={pending}
    value={name} onChange={event=>{setName(event.target.value);setConfirmed(false);}} />
   {linkedDevices>0&&correctionRevision&&<Checkbox id={id+'-confirm'} checked={confirmed} disabled={pending}
    labelText={linkedDevices===1?'I verified this hardware model for the linked device.':
     'I verified this hardware model for all '+linkedDevices+' linked devices.'}
    onChange={(_event,{checked})=>setConfirmed(checked)}/>}
   {error&&<InlineNotification kind="error" hideCloseButton title={error}/>}
  </Stack>
 </Modal>;
}

export function DeviceModelPicker({id,workspace,vendor,family,value,onChange,disabled=false,onManageModel,allowCatalogManagement=true,label='Model',placeholder='Search or enter a model'}){
 const [selected,setSelected]=useState(value||null);
 const [catalog,setCatalog]=useState({items:[],can_edit:false});
 const [dialog,setDialog]=useState(null);
 const [refresh,setRefresh]=useState(0);
 const launcher=useRef(null),downshiftActions=useRef(null);
 const search=value===selected?'':value;
 useEffect(()=>{
  if(!family||!workspace)return;
  const controller=new AbortController();
  const params=new URLSearchParams({workspace_id:workspace,vendor,family,search});
  const timer=setTimeout(async()=>{
   try{
    const response=await api('/api/device-models?'+params,{signal:controller.signal});
    if(!controller.signal.aborted)setCatalog({...response,search});
   }catch{
    if(!controller.signal.aborted)setCatalog({items:[],can_edit:false});
   }
  },search?150:0);
  return ()=>{clearTimeout(timer);controller.abort();};
 },[workspace,vendor,family,search,refresh]);
 const entry=catalog.items.find(item=>item.id&&compare(item.name)===compare(value));
 const registered=catalog.search===search?catalog.items.map(item=>item.name):[];
 const publicModels=catalogModelsForProduct(vendor,family).filter(name=>!search||compare(name).includes(compare(search)));
 const matches=[...new Map([...publicModels,...registered].map(name=>[compare(name),name])).values()];
 const options=!search&&selected&&!matches.some(name=>compare(name)===compare(selected))?[selected,...matches]:matches;
 // A search response can shrink/reorder Carbon's externally supplied options
 // after Downshift computed its active index. Reset only on actual option changes;
 // leave Carbon in charge of selection, typing, focus and subsequent navigation.
 const optionKey=JSON.stringify(options);
 const previousOptions=useRef(optionKey);
 useLayoutEffect(()=>{
  if(previousOptions.current===optionKey)return;
  previousOptions.current=optionKey;
  downshiftActions.current?.setHighlightedIndex(-1);
 },[optionKey]);
 const title=entry?'Edit catalog model':'Add model to catalog';
 function open(){
  const target={model:entry,name:entry?.name??value.trim(),vendor,family,workspace};
  if(onManageModel)onManageModel(target);
  else setDialog(target);
 }
 function close(){
  setDialog(null);
  setRefresh(previous=>previous+1);
  requestAnimationFrame(()=>launcher.current?.focus());
 }
 function apply(saved){
  setCatalog(current=>({...current,items:[...current.items.filter(item=>item.id!==saved.id&&compare(item.name)!==compare(saved.name)),saved]}));
  setSelected(saved.name);onChange(saved.name);close();
 }
 return <>
  <div className="device-model-picker" onKeyDownCapture={event=>{
   if(event.key==='Enter'&&event.target.id===id&&!event.nativeEvent.isComposing)event.preventDefault();
  }}>
   <ComboBox id={id} titleText={label} placeholder={placeholder}
    disabled={disabled||!family} allowCustomValue inputProps={{maxLength:80}}
    items={options} selectedItem={selected} downshiftActions={downshiftActions}
    shouldFilterItem={()=>true} onInputChange={onChange}
    onChange={({selectedItem,inputValue})=>{
     const next=selectedItem??inputValue??'';
     setSelected(selectedItem||null);onChange(next);
    }}/>
   {allowCatalogManagement&&catalog.can_edit&&<IconButton ref={launcher} type="button" kind="ghost" size="md"
    label={title} align="top" disabled={disabled} onClick={open}>{entry?<Edit/>:<Add/>}</IconButton>}
  </div>
  {dialog&&<ModelNameDialog id={id+'-catalog-name'} {...dialog} launcher={launcher} onClose={close} onSaved={apply}/>}
 </>;
}
