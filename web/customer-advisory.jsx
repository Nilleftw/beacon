import React,{useEffect,useId,useLayoutEffect,useMemo,useRef,useState} from 'react';
import {Button,InlineLoading,InlineNotification,Modal,RadioButton,RadioButtonGroup,Search,Select,SelectItem,Stack} from '@carbon/react';
import {api} from './live-api.mjs';
import {formatCustomerEmail,copyAdvisoryEmail} from './advisory-email.mjs';
import {ReportEmailPreview} from './report-email-preview.jsx';
import {ReportMailSend} from './report-mail-send.jsx';

export function CustomerInformation({advisory,customers,launcher,onClose}){
 const id=useId(), search=useRef(null), previewHeading=useRef(null), mail=useRef(null);
 const [mailMode,setMailMode]=useState(false),[mailAction,setMailAction]=useState({label:"Preview email",disabled:true});
 const options=useMemo(()=>customers.filter(c=>(c.can_report??c.can_record)===true)
  .map(c=>({...c,label:c.customer_code?c.name+' ('+c.customer_code+')':c.name})),[customers]);
 const [query,setQuery]=useState(''),[choice,setChoice]=useState(''),[selected,setSelected]=useState(null);
 const [preview,setPreview]=useState(null),[feedback,setFeedback]=useState(''),[attempt,setAttempt]=useState(0);
 const [selectRequest,setSelectRequest]=useState(0),[language,setLanguage]=useState('en');
 const email=useMemo(()=>preview?.summary?formatCustomerEmail(preview,language):null,[preview,language]);
 const filtered=options.filter(c=>c.label.toLocaleLowerCase().includes(query.trim().toLocaleLowerCase()));
 const selectedOption=filtered.find(c=>c.id===choice);
 useLayoutEffect(()=>{
  const focus=selected?previewHeading.current:search.current;
  const scroll=focus?.closest('.cds--modal-content');
  if(scroll)scroll.scrollTop=0;
  focus?.focus({preventScroll:true});
 },[selected]);
 useEffect(()=>{
  if(!selected)return;
  const controller=new AbortController();
  const query=new URLSearchParams({vendor:advisory.vendorKey,advisory_id:advisory.key,
   ...(advisory.vendorKey==='microsoft'?{area:'servers'}:{})});
  api('/api/customers/'+encodeURIComponent(selected.id)+'/advisory-response?'+query,{signal:controller.signal})
   .then(result=>{
    if(controller.signal.aborted)return;
    const valid=typeof result?.summary==='string'&&result.summary.length>0;
    setPreview(valid?result:{error:'Could not prepare the information. Try again.'});
   },error=>{
    if(controller.signal.aborted)return;
    setPreview({error:error?.status===403?'You do not have permission to export information for this customer.':
     error?.status===413?'This scope is too large. No partial information was created.':
     'Could not prepare the information. Try again.'});
   });
  return()=>controller.abort();
 },[selected,advisory.vendorKey,advisory.key,attempt]);
 function chooseCustomer(){
  if(!selectedOption)return;
  setPreview(null);setFeedback('');setSelectRequest(0);setSelected(selectedOption);
 }
 function changeCustomer(){
  setSelected(null);setPreview(null);setFeedback('');setSelectRequest(0);
 }
 async function copy(){
  if(!email)return;
  try{
   const kind=await copyAdvisoryEmail(email);
   setFeedback(kind==='html'?'Formatted customer information copied.':'Customer information copied as plain text.');
  }catch{
   setSelectRequest(i=>i+1);
   setFeedback('Copy the selected information manually.');
  }
 }
 const languageSelector=<Select id={id+'-language'} labelText="Report language" value={language} size="sm"
  onChange={event=>{setLanguage(event.target.value);setFeedback('');setSelectRequest(0);}}>
  <SelectItem value="en" text="English" lang="en"/><SelectItem value="sv" text="Svenska" lang="sv"/>
 </Select>;
 return <Modal open size="md" hasScrollingContent modalHeading="Customer information"
  modalLabel={advisory.key} modalAriaLabel="Customer information" selectorPrimaryFocus={'[id="'+id+'-search"]'}
  primaryButtonText={mailMode?mailAction.label:selected?'Copy information':'Show information'}
  primaryButtonDisabled={mailMode?mailAction.disabled:selected?!preview?.summary:!selectedOption}
  secondaryButtonText="Close" onRequestClose={onClose} onRequestSubmit={mailMode?()=>mail.current?.submit():selected?copy:chooseCustomer}
  launcherButtonRef={launcher}>
  {mailMode?<ReportMailSend ref={mail} kind="customer" advisory={advisory} customerId={selected.id} locale={language} onBack={()=>setMailMode(false)} onDone={onClose} onPrimary={setMailAction}/>:!selected?<Stack gap={5}>
   <p>Choose a customer for a vulnerability report. It shows totals, not device names or internal notes. Check the recipient before sharing.</p>
   {languageSelector}
   <Search id={id+'-search'} ref={search} labelText="Search customers" placeholder="Search customers"
    value={query} onChange={event=>setQuery(event.currentTarget.value)}
    onKeyDownCapture={event=>{
     if(event.key!=='Escape'||query||event.nativeEvent.isComposing)return;
     // Carbon Search consumes Escape. Let it clear a query first.
     event.preventDefault();event.stopPropagation();onClose();
    }}/>
   {filtered.length>0?<RadioButtonGroup name={id+'-customer'} legendText="Customer" orientation="vertical"
    valueSelected={choice} onChange={value=>setChoice(value)} className="customer-information-choices">
    {filtered.map(customer=><RadioButton key={customer.id} id={id+'-'+customer.id}
     value={customer.id} labelText={customer.label}/>)}
   </RadioButtonGroup>:<p role="status">No customers match your search.</p>}
  </Stack>:<Stack gap={5}>
   <div className="customer-information-preview-heading"><h3 className="customer-information-heading" ref={previewHeading} tabIndex={-1}>{selected.label}</h3><Button size="sm" kind="ghost" onClick={changeCustomer}>Change customer</Button></div>
   {languageSelector}
   {!preview&&<InlineLoading description="Preparing the information…"/>}
   {preview?.error&&<Stack gap={3}>
    <InlineNotification kind="error" lowContrast hideCloseButton title={preview.error}/>
    {preview.error.endsWith('Try again.')&&
     <div><Button size="sm" kind="ghost" onClick={()=>{setPreview(null);setAttempt(i=>i+1);}}>Try again</Button></div>}
   </Stack>}
   {feedback&&<InlineNotification kind="info" lowContrast hideCloseButton title={feedback}/>}
   {email&&<><div><Button size="sm" kind="ghost" onClick={()=>setMailMode(true)}>Send by email</Button></div><ReportEmailPreview key={selected.id} email={email} plainLabel="Customer information" selectRequest={selectRequest}/></>}
  </Stack>}
 </Modal>;
}
