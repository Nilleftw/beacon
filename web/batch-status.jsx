import React,{useEffect,useRef,useState} from 'react';
import {FeatureFlags,InlineLoading,InlineNotification,Modal,Select,SelectItem,TextArea,TextInput} from '@carbon/react';
import {api,endpoint,workspacePath} from './live-api.mjs';
import {BatchOutcome} from './batch-outcome.jsx';
import {customerGroups,saveCustomerBatches} from './advisory-batch.mjs';

export function BatchStatus({rows,advisory,labels,onClose,onSaved,onIncomplete}){
 const groups=customerGroups(rows),[results,setResults]=useState(null),saving=useRef(false);
 const finished=results!==null;
 const options=rows[0].nextStates.filter(state=>rows.every(row=>row.nextStates.includes(state)));
 const [state,setState]=useState(''),[reason,setReason]=useState(''),[ticket,setTicket]=useState('');
 const [evidence,setEvidence]=useState(null),[pending,setPending]=useState(false),[error,setError]=useState('');
 useEffect(()=>{
  const controller=new AbortController();
  Promise.all(rows.map(async ({f})=>{
   const history=await api(workspacePath(endpoint('findings',f.asset_id,f.vendor,f.vendor_advisory_id,'workflow'),f.tenant_id),{signal:controller.signal});
   return {asset_id:f.asset_id,expected_event_id:history.items[0]?.id??null,
    expected_revision_sha256:f.latest_revision_sha256,expected_asset_fingerprint:f.latest_asset_fingerprint};
  })).then(data=>{if(!controller.signal.aborted)setEvidence(data);},
   ()=>{if(!controller.signal.aborted)setError('Could not read the latest status. Close and reload the device list.');});
  return()=>controller.abort();
 },[rows]);
 const canSave=options.includes(state)&&Boolean(reason.trim())&&Boolean(evidence)&&!pending&&!finished;
 async function save(){
  if(!canSave||saving.current)return;
  saving.current=true;setPending(true);setError('');
  try{
   const results=await saveCustomerBatches('/api/findings/workflow/batch',rows,{
    vendor:advisory.vendorKey,advisory_id:advisory.key,state,reason:reason.trim(),ticket_reference:ticket.trim()||null,
   },(_,index)=>evidence[index]);
   if(results.every(group=>group.outcome==='saved'))onSaved(rows.length);
   else{
    setResults(results);
   }
  }finally{setPending(false);saving.current=false;}
 }
 const plural=rows.length!==1;
 const close=()=>{if(!pending)(finished?onIncomplete:onClose)();};
 return <FeatureFlags flags={{'enable-focus-wrap-without-sentinels':true}}>
 <Modal open size="md" modalHeading={plural?'Change status':'Change status for '+rows[0].host}
  primaryButtonText={finished?'Close and reload':plural?'Save statuses':'Save status'} secondaryButtonText={finished?undefined:'Cancel'} primaryButtonDisabled={!finished&&!canSave}
  selectorPrimaryFocus={finished?'[data-batch-results]':options.length?'#batch-device-state':'.cds--modal-close'}
  onKeyDownCapture={event=>{if(event.key==='Escape'){event.preventDefault();event.stopPropagation();close();}}}
  onRequestClose={close} onRequestSubmit={finished?close:save} hasScrollingContent={rows.length>5||finished}>
  {finished?<BatchOutcome results={results} action="Status update"/>:<><p><strong>{groups.length===1?rows[0].customer:groups.length+' customers'}</strong>, {rows.length} {plural?'devices':'device'}</p>
  <ul>{rows.map(row=><li key={row.id}>{row.host}{groups.length>1?', '+row.customer:''}</li>)}</ul>
  {options.length>0?<Select id="batch-device-state" labelText="New status" value={state} onChange={e=>setState(e.target.value)}>
   <SelectItem value="" text="Choose status" disabled/>
   {options.map(option=><SelectItem key={option} value={option} text={labels[option]}/>)}
  </Select>:<p>The selected devices have no status change in common. Select fewer devices.</p>}
  {options.length>0&&<>
   <TextArea id="batch-device-reason" labelText="Reason (required)" maxLength={2000} value={reason} onChange={e=>setReason(e.target.value)}/>
   <TextInput id="batch-device-ticket" labelText="Change or ticket reference (optional)" maxLength={200} value={ticket} onChange={e=>setTicket(e.target.value)}/>
  </>}
  {!error&&!evidence&&<InlineLoading description="Checking latest device status…"/>}
  {error&&<InlineNotification kind="error" lowContrast hideCloseButton title={error}/>}</>}
 </Modal>
 </FeatureFlags>;
}
