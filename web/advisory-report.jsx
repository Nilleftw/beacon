import React,{useEffect,useMemo,useRef,useState} from 'react';
import {Button,InlineLoading,InlineNotification,MenuButton,MenuItem,Modal,Stack} from '@carbon/react';
import {Download} from '@carbon/react/icons';
import {buildAdvisoryWorkbook} from './advisory-workbook.mjs';
import {CustomerInformation} from './customer-advisory.jsx';
import {api} from './live-api.mjs';
import {TableExport} from './table-export.jsx';
import {ReportEmailPreview} from './report-email-preview.jsx';
import {formatAdvisoryEmail,copyAdvisoryEmail} from './advisory-email.mjs';

const workbookMime='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
const reportPath=advisory=>'/api/internal-advisory-report?'+new URLSearchParams({
 vendor:advisory.vendorKey,advisory_id:advisory.key,
 ...(advisory.vendorKey==='microsoft'?{area:'servers'}:{}),
});

function ReportPreview({advisory,onClose,launcher}){
 const [selectRequest,setSelectRequest]=useState(0);
 const [report,setReport]=useState(null), [error,setError]=useState('');
 const [feedback,setFeedback]=useState(null), [attempt,setAttempt]=useState(0);
 const path=reportPath(advisory);
 const email=useMemo(()=>report&&formatAdvisoryEmail(report),[report]);
 useEffect(()=>{
  const controller=new AbortController();
  const {signal}=controller;
  api(path,{signal}).then(result=>{
   if(signal.aborted)return;
   if(typeof result?.summary!=='string'||!Array.isArray(result.rows)){
    setError('The report could not be loaded. Try again.');
    return;
   }
   setReport(result);
  },err=>{
   if(!signal.aborted)setError(err?.status===403?'You do not have permission to export this report.':
    err?.status===413?'This report is too large to export. No partial report was created.':
    'The report could not be loaded. Try again.');
  });
  return()=>controller.abort();
 },[path,attempt]);
 function retry(){
  setError('');setReport(null);setFeedback(null);setSelectRequest(0);setAttempt(value=>value+1);
 }
 async function copy(){
  if(!report)return;
  try{
   const type=await copyAdvisoryEmail(email);
   setFeedback({kind:'success',message:type==='html'?'Formatted email summary copied.':'Email summary copied as plain text.'});
  }catch{
   setSelectRequest(value=>value+1);
   setFeedback({kind:'info',message:'Copy the selected summary manually.'});
  }
 }
 async function download(){
  if(!report)return;
  try{
   const data=await buildAdvisoryWorkbook(report);
   const url=URL.createObjectURL(data instanceof Blob?data:new Blob([data],{type:workbookMime}));
   const link=document.createElement('a');
   link.href=url;
   link.download='beacon-'+advisory.key.replace(/[^A-Za-z0-9._-]/g,'-')+'.xlsx';
   document.body.append(link);link.click();link.remove();
   setTimeout(()=>URL.revokeObjectURL(url),30_000);
  }catch{
   setFeedback({kind:'error',message:'Excel could not be downloaded. Try again.'});
  }
 }
 return <Modal open size="md" hasScrollingContent modalHeading="Internal advisory report"
  modalLabel={advisory.key} modalAriaLabel="Internal advisory report"
  primaryButtonText="Copy email summary" primaryButtonDisabled={!report}
  secondaryButtonText="Close" onRequestClose={onClose} onRequestSubmit={copy}
  launcherButtonRef={launcher}>
  <Stack gap={5}>
   <p>Includes all customers you are authorized to report on within the {advisory.vendorKey==='microsoft'?'Servers':'Network & Security'} area. Team selection and table filters do not apply. The report and Excel file are for internal use only. Check recipients before sharing. Nothing is sent automatically.</p>
   {!report&&!error&&<InlineLoading description="Preparing the report…"/>}
   {error&&<Stack gap={3}>
    <InlineNotification kind="error" lowContrast hideCloseButton title={error}/>
    {!error.startsWith('You do not')&&!error.includes('too large')&&<div><Button size="sm" kind="ghost" onClick={retry}>Try again</Button></div>}
   </Stack>}
   {feedback&&<InlineNotification kind={feedback.kind} lowContrast hideCloseButton title={feedback.message}/>}
   {report&&<>
    <div><Button size="sm" kind="ghost" renderIcon={Download} onClick={download}>Download Excel</Button></div>
    <ReportEmailPreview email={email} selectRequest={selectRequest}/>
   </>}
  </Stack>
 </Modal>;
}
export function AdvisoryReporting({advisory,customers,compact,canReport,exportProps}){
 const [active,setActive]=useState(null);
 const menu=useRef(null),launcher=useRef(null);
 function open(kind){
  launcher.current=menu.current?.querySelector('button')??null;
  setActive(kind);
 }
 function close(){
  setActive(null);
  requestAnimationFrame(()=>launcher.current?.focus());
 }
 const renderMenu=({ref,disabled,open:openExport}={})=><MenuButton ref={node=>{menu.current=node;if(ref)ref.current=node;}} kind="ghost" size={compact?'lg':'md'} menuAlignment={compact?'bottom-start':'bottom-end'} label={canReport?"Reports & export":"Export"}>
   {canReport&&<MenuItem label="Create internal report" onClick={()=>open('internal')}/>}
   {canReport&&<MenuItem label="Customer information" onClick={()=>open('customer')}/>}
   <MenuItem label="Export devices" disabled={!openExport||disabled} onClick={openExport}/>
  </MenuButton>;
 return <>
  <TableExport {...(exportProps??{rows:[],columns:[],subject:'this advisory',filename:advisory.key})} renderLauncher={renderMenu}/>
  {active==='internal'&&<ReportPreview advisory={advisory} launcher={launcher} onClose={close}/>}
  {active==='customer'&&<CustomerInformation advisory={advisory} customers={customers} launcher={launcher} onClose={close}/>}
 </>;
}
