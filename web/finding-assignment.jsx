import React,{useEffect,useId,useRef,useState} from 'react';
import {Button,ComboBox,FeatureFlags,InlineLoading,InlineNotification,Modal,Stack} from '@carbon/react';
import {formatRegionalDateTime,regionalTimeZone} from './display-datetime.mjs';
import {api,endpoint,workspacePath} from './live-api.mjs';
import {BatchOutcome} from './batch-outcome.jsx';
import {customerGroups,saveCustomerBatches} from './advisory-batch.mjs';
import './finding-assignment.scss';

function assignmentPath(finding){
 return workspacePath(endpoint('findings',finding.asset_id,finding.vendor,finding.vendor_advisory_id,'assignment'),finding.tenant_id);
}
const assigneeLabel=assignee=>assignee?.label??'Unassigned';
const personLabel=person=>person?.secondary?person.label+' ('+person.secondary+')':person?.label??'';
function useFindingAssignment(finding){
 const path=assignmentPath(finding);
 const [data,setData]=useState(null),[error,setError]=useState(null);
 async function load(signal){
  try{
   const next=await api(path,{signal});
   if(!signal?.aborted){setData(next);setError(null);}
  }catch(e){if(!signal?.aborted)setError(e);}
 }
 useEffect(()=>{
  const controller=new AbortController();
  load(controller.signal);
  return ()=>controller.abort();
 },[path,finding.assignee?.id]);
 return {data,error,load,setData,setError,path};
}
export function FindingAssignmentDialog({finding,launcher,onClose,onSaved,onStale}){
 const id=useId(),launchRef=useRef(launcher),saving=useRef(false);
 const {data,error,load,setData,setError,path}=useFindingAssignment(finding);
 const [choice,setChoice]=useState(null),[pending,setPending]=useState(false),[message,setMessage]=useState('');
 const current=data?.assignee??null;
 const options=data?.eligible??[];
 const self=options.find(option=>option.id===data.viewer_id);
 const canEdit=data?.can_assign===true&&Number.isInteger(data.revision);
 const canSubmit=canEdit&&!pending&&choice&&choice.id!==current?.id;
 async function save(next){
  if(!canEdit||saving.current||(next?.id??null)===(current?.id??null))return;
  saving.current=true;
  setPending(true);setMessage('');
  try{
   const result=await api(path,{method:'PUT',json:{assignee_id:next?.id??null,
    expected_assignee_id:current?.id??null,expected_revision:data.revision}});
   onSaved(result.assignee?'Assigned to '+result.assignee.label+'.':'Finding unassigned.');
  }catch(e){
   if(e.status===409){
    setChoice(null);
    setData(null);
    await load();
    setMessage('The assignment changed. Check the current assignee before trying again.');
    onStale();
   }else if(e.status===403){
    setChoice(null);
    setData(null);
    await load();
    setMessage('You no longer have permission to change this assignment.');
   }else setMessage('The assignment could not be saved. Try again.');
  }finally{setPending(false);saving.current=false;}
 }
 return <Modal open size="sm" launcherButtonRef={launchRef}
  modalHeading={current?'Reassign finding':'Assign finding'} primaryButtonText={current?'Reassign':'Assign'}
  secondaryButtonText="Cancel" primaryButtonDisabled={!canSubmit} onRequestSubmit={()=>canSubmit&&save(choice)}
  onRequestClose={()=>{if(!pending)onClose();}}>
  <Stack gap={4}>
   <p>{finding.hostname}</p>
   {!data&&!error&&<InlineLoading description="Loading assignment…"/>}
   {error&&<InlineNotification lowContrast kind="error" hideCloseButton title="Assignment could not be loaded."/>}
   {message&&<InlineNotification lowContrast kind="warning" hideCloseButton title={message}/>}
   {data&&<p>Current assignee: <strong>{assigneeLabel(current)}</strong></p>}
   {data&&!canEdit&&<p>You do not have permission to assign this finding.</p>}
   {canEdit&&<>
    <ComboBox id={id} titleText="Assignee" placeholder="Search for a colleague" items={options}
     itemToString={personLabel} selectedItem={choice} disabled={pending||!options.length}
     shouldFilterItem={({item,inputValue})=>personLabel(item).toLowerCase().includes((inputValue??'').trim().toLowerCase())}
     helperText={!options.length?'No eligible colleagues were found.':undefined}
     onChange={({selectedItem})=>setChoice(selectedItem??null)}/>
    <div className="finding-assignee-actions">
     {self&&self.id!==current?.id&&<Button kind="tertiary" size="sm" disabled={pending}
      onClick={()=>current?setChoice(self):save(self)}>Assign to me</Button>}
     {current&&<Button kind="ghost" size="sm" disabled={pending} onClick={()=>save(null)}>Unassign</Button>}
    </div>
   </>}
  </Stack>
 </Modal>;
}
export function FindingAssignmentBatch({rows,launcher,onClose,onSaved,onIncomplete}){
 const id=useId(),launchRef=useRef(launcher),saving=useRef(false);
 const [data,setData]=useState(null),[choice,setChoice]=useState(null),[pending,setPending]=useState(false),[message,setMessage]=useState('');
 const groups=customerGroups(rows),[results,setResults]=useState(null);
 const finished=results!==null;
 useEffect(()=>{
  const controller=new AbortController();
  Promise.all(rows.map(({f})=>api(assignmentPath(f),{signal:controller.signal}))).then(details=>{
   if(controller.signal.aborted)return;
   if(details.some(detail=>!detail.can_assign||!Number.isInteger(detail.revision))){
    setMessage('One or more selected devices cannot be assigned. No changes were made.');return;
   }
   const eligible=details[0].eligible.filter(person=>details.every(detail=>detail.eligible.some(other=>other.id===person.id)));
   setData({details,eligible,viewer:details[0].viewer_id});
  },()=>{if(!controller.signal.aborted)setMessage('Could not read the latest assignments. Close and reload the device list.');});
  return()=>controller.abort();
 },[rows]);
 const self=data?.eligible.find(person=>person.id===data.viewer);
 const differs=person=>data?.details.some(detail=>detail.assignee?.id!==person?.id);
 const canSubmit=!!choice&&differs(choice)&&!pending&&!finished;
 async function save(){
  if(!canSubmit||saving.current)return;
  saving.current=true;setPending(true);setMessage('');
  try{
   const first=rows[0].f;
   const results=await saveCustomerBatches('/api/findings/assignment/batch',rows,{
    vendor:first.vendor,advisory_id:first.vendor_advisory_id,assignee_id:choice.id,
   },({f},index)=>({asset_id:f.asset_id,expected_assignee_id:data.details[index].assignee?.id??null,
      expected_revision:data.details[index].revision}));
   if(results.every(group=>group.outcome==='saved')){
    onSaved('Assigned '+rows.length+(rows.length===1?' device':' devices')+' to '+choice.label+'.');
   }else{
    setData(null);
    setResults(results);
   }
  }finally{setPending(false);saving.current=false;}
 }
 const close=()=>{if(!pending)(finished?onIncomplete:onClose)();};
 return <FeatureFlags flags={{'enable-focus-wrap-without-sentinels':true}}><Modal open size="md" launcherButtonRef={launchRef}
  modalHeading="Change assignee" primaryButtonText={finished?"Close and reload":"Assign"} secondaryButtonText={finished?undefined:"Cancel"} primaryButtonDisabled={!finished&&!canSubmit}
  selectorPrimaryFocus={finished?'[data-batch-results]':data?'#'+CSS.escape(id):'.cds--modal-close'}
  onRequestSubmit={finished?close:save} onRequestClose={close} hasScrollingContent={rows.length>5||finished}>
  {finished?<BatchOutcome results={results} action="Assignment" kind="warning"/>:<Stack gap={4}>
   <p><strong>{groups.length===1?rows[0].customer:groups.length+' customers'}</strong>, {rows.length} {rows.length===1?'device':'devices'}</p>
   <ul>{rows.map((row,index)=><li key={row.id}>{row.host}{groups.length>1?', '+row.customer:''}{data?', '+assigneeLabel(data.details[index].assignee):''}</li>)}</ul>
   {!data&&!message&&<InlineLoading description="Checking latest assignments…"/>}
   {message&&<InlineNotification lowContrast kind="warning" hideCloseButton title={message}/>}
   {data&&<>
    <ComboBox id={id} titleText="Assignee" placeholder="Search for a colleague" items={data.eligible}
     itemToString={personLabel} selectedItem={choice} disabled={pending||!data.eligible.length}
     shouldFilterItem={({item,inputValue})=>personLabel(item).toLowerCase().includes((inputValue??'').trim().toLowerCase())}
     helperText={!data.eligible.length?'No eligible colleagues were found.':undefined}
     onChange={({selectedItem})=>setChoice(selectedItem??null)}/>
    {self&&differs(self)&&<Button kind="tertiary" size="sm" disabled={pending} onClick={()=>setChoice(self)}>Assign to me</Button>}
   </>}
  </Stack>}
 </Modal></FeatureFlags>;
}
export function FindingAssignmentHistory({finding}){
 const {data,error}=useFindingAssignment(finding);
 if(error)return <InlineNotification lowContrast hideCloseButton kind="error" title="Assignment history could not be loaded."/>;
 if(!data)return <InlineLoading description="Loading assignment history…"/>;
 return data.history?.length?<Stack as="ul" gap={4}>
  {data.history.map(event=>{
   const time=formatRegionalDateTime(event.created_at,{fallback:null});
   return <li key={event.id}>
    <strong>{event.next_label?'Assigned to '+event.next_label:'Unassigned'}</strong>
    <small>{event.actor_label??'Operator'}, {time?<time dateTime={event.created_at}>{time} {regionalTimeZone()}</time>:'Not recorded'}</small>
    {event.previous_label&&<p>Previous assignee: {event.previous_label}</p>}
   </li>;
  })}
 </Stack>:<p>No assignment changes recorded.</p>;
}
