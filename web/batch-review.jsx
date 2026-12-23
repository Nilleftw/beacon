import {FirmwarePicker} from './firmware-picker.jsx';
import React,{useEffect,useState} from 'react';
import {Button,ComboBox,InlineNotification,ListItem,Modal,TextInput,UnorderedList} from '@carbon/react';

export const demoOperator='Alex Morgan';
export const technicians=[demoOperator,'Maja Lind','Samira Berg'];

export function BatchReview({request,launcher,onClose}){
 const [choice,setChoice]=useState(null);
 const [ticket,setTicket]=useState('');
 const [windowStart,setWindowStart]=useState('');
 const [fields,setFields]=useState({});
 useEffect(()=>{setChoice(null);setTicket('');setWindowStart('');setFields({});},[request]);
 const draft={choice,ticket:ticket.trim(),windowStart,fields:Object.fromEntries(Object.entries(fields).map(([key,value])=>[key,value.trim()]))};
 const blocker=request?.validate?.(draft)||'';
 const ready=request&&(!request.choiceLabel||request.choiceOptional||choice||request.plan&&(draft.ticket||windowStart))&&(!request.fields||request.choiceOptional&&choice||Object.values(draft.fields).some(Boolean))&&!blocker;
 const close=()=>onClose();
 function submit(){
  if(!ready)return;
  request.apply(draft);
  request.clearSelection();
  close();
 }
 return <Modal open={!!request} launcherButtonRef={launcher} modalHeading={request?.title||''}
  primaryButtonText={request?.confirm||'Apply changes'} secondaryButtonText="Cancel" danger={request?.danger}
  primaryButtonDisabled={!ready} hasScrollingContent={(request?.items.length||0)>5}
  onRequestClose={close} onRequestSubmit={submit}>
  {request&&<div className="evidence-form">
   <p>{request.items.length} selected / {request.scope}</p>
   <UnorderedList>{request.items.map(item=><ListItem key={item.id}><strong>{item.label}</strong>{item.detail&&<> / {item.detail}</>}</ListItem>)}</UnorderedList>
   {request.choiceLabel&&<div className="owner-picker">
    {request.firmwarePicker?<FirmwarePicker id="batch-choice" items={request.options.map(option=>option.id)} value={choice?.id}
     onChange={value=>setChoice(request.options.find(option=>option.id===value)??null)} disabled={!request.options.length}
     helperText={request.choiceHelp||'Leave blank to keep the current firmware versions.'}/>:
     <ComboBox id="batch-choice" titleText={request.choiceLabel} items={request.options} itemToString={option=>option?.label||''}
      selectedItem={choice} onChange={({selectedItem})=>setChoice(selectedItem||null)}
      disabled={!request.options?.length} helperText={request.choiceHelp}
      placeholder={request.plan||request.choiceOptional?'Leave unchanged':'Choose an option'}/>}
    {request.assignMe&&<Button kind="tertiary" size="md" onClick={()=>setChoice(request.options.find(option=>option.id===demoOperator))}>Assign to me</Button>}
   </div>}
   {request.description&&<p>{request.description}</p>}
   {request.fields?.map(([id,label])=><TextInput key={id} id={'batch-field-'+id} labelText={label} maxLength={100}
    value={fields[id]||''} onChange={event=>setFields({...fields,[id]:event.target.value})}/>)}
   {request.plan&&<>
    <TextInput id="batch-ticket" labelText="Change ticket (optional)" value={ticket} onChange={event=>setTicket(event.target.value)} />
    <TextInput id="batch-window" labelText="Maintenance window start (Stockholm, optional)" type="datetime-local" value={windowStart} onChange={event=>setWindowStart(event.target.value)}/>
   </>}
   {blocker&&<InlineNotification lowContrast kind="warning" title={blocker} hideCloseButton/>}
  </div>}
 </Modal>;
}

function csvCell(value){
 const text=String(value??'');
 const safe=/^[\s]*[=+\-@]|^[\t\r\n]/u.test(text)?"'"+text:text;
 return '"'+safe.replaceAll('"','""')+'"';
}

export function exportCmdbFollowUp(rows){
 const columns=['Customer','Site','Device','External CMDB ID','Observed version','CMDB version'];
 const csv=[columns,...rows].map(row=>row.map(csvCell).join(',')).join('\r\n');
 const url=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'}));
 const link=document.createElement('a');
 link.href=url;
 link.download='beacon-cmdb-follow-up.csv';
 document.body.append(link);
 link.click();
 link.remove();
 setTimeout(()=>URL.revokeObjectURL(url),1000);
}
