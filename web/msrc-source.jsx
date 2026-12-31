import React,{useEffect,useState} from 'react';
import {Button,InlineNotification,Stack} from '@carbon/react';
import {api} from './live-api.mjs';
import {SourceControlRow,SourceRunTimes} from './source-control-row.jsx';
import {formatRegionalDateTime} from './display-datetime.mjs';

export const microsoftMonthLabel=value=>{
 const m=String(value??'').match(/^(\d{4})-([A-Za-z]{3})$/);
 const n=m&&['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'].indexOf(m[2])+1;
 return n?m[1]+'-'+String(n).padStart(2,'0'):value;
};

// One status snapshot serves the row and its expanded MSRC facts. Explicit
// retry marks the status pending; an older in-flight response cannot
// overwrite a newer request because cleanup aborts its controller.
export function useMsrcStatus({active=true,monitorKey=''}={}){
 const [status,setStatus]=useState({value:null,pending:true,error:false});
 const [revision,setRevision]=useState(0);
 function refresh(){
  setStatus(previous=>({...previous,pending:true,error:false}));
  setRevision(value=>value+1);
 }
 useEffect(()=>{
  if(!active)return;
  const controller=new AbortController();
  let timer;
  setStatus(previous=>({...previous,pending:true,error:false}));
  async function check(){
   try{
    const value=await api('/api/sources/msrc',{signal:controller.signal});
    if(controller.signal.aborted)return;
    if(typeof value?.available!=='boolean')throw Error('Invalid Microsoft source status');
    setStatus({value,pending:false,error:false});
    if(value.queued||value.available&&!value.module_paused)timer=setTimeout(check,value.queued?5000:15000);
   }catch{
    if(!controller.signal.aborted){
     setStatus(previous=>({...previous,pending:false,error:true}));
     timer=setTimeout(check,15000);
    }
   }
  }
  check();
  return()=>{controller.abort();clearTimeout(timer);};
 },[active,monitorKey,revision]);
 return {...status,refresh};
}
const validDate=value=>typeof value==='string'&&Number.isFinite(Date.parse(value));
const time=value=>formatRegionalDateTime(value,{fallback:'Not recorded'});
const latestResult=status=>({COMPLETE:'Synced',FAILED:'Sync failed',INCOMPLETE:'Incomplete'})[status]??'Not recorded';
function legacyLabel(status){
 const state=status.value;
 if(status.error)return 'Status unavailable';
 if(status.pending)return 'Checking…';
 if(state?.available===false)return 'Unavailable in offline mode';
 if(state?.module_paused)return 'Vendor module paused';
 if(state?.queued)return (state.running?'Syncing: ':'Queued: ')+microsoftMonthLabel(state.queued);
 if(state?.index_status==='FAILED')return 'Microsoft index unavailable';
 if(state?.status)return (state.month?microsoftMonthLabel(state.month)+': ':'')+latestResult(state.status);
 return state?.available?'Waiting for first sync':'Checking…';
}

export function MicrosoftReleaseDetails({status,heading=true,showTimes=true}){
 const state=status.value;
 const facts=[];
 const add=(label,value)=>facts.push([label,value]);
 if(state){
  const legacyCurrent=!heading&&!status.error&&!status.pending&&state.available!==false&&!state.module_paused;
  if(state.queued&&!(legacyCurrent))add('Release sync',(state.running?'Syncing: ':'Queued: ')+microsoftMonthLabel(state.queued));
  if((state.month||state.status)&&!(legacyCurrent&&!state.queued&&state.index_status!=='FAILED'&&state.status))add('Latest release',[microsoftMonthLabel(state.month),latestResult(state.status)].filter(Boolean).join(': '));
  if(state.index_status==='FAILED')add('Release index','Unavailable');
  if(state.index_checked)add('Last index check',time(state.index_checked));
  if(Number.isInteger(state.known_months)&&state.known_months>0&&Number.isInteger(state.confirmed_months)){
   add('Verified releases',state.confirmed_months+' of '+state.known_months);
  }
  if(showTimes){
   if(validDate(state.finished)&&(!validDate(state.success)||Date.parse(state.finished)!==Date.parse(state.success)||state.status!=='COMPLETE'))add('Last run',time(state.finished));
   add('Last successful sync',time(state.success));
  }
 }
 return <Stack gap={3} className={heading?'source-history-details msrc-release-facts':undefined}>
  {heading&&<h3>MSRC releases</h3>}
  {status.error?<Stack gap={2}><InlineNotification lowContrast kind="error" title="Could not load Microsoft release status." subtitle={state?'Showing last loaded release details.':undefined} hideCloseButton/>
   <div><Button kind="secondary" size="sm" onClick={status.refresh}>Retry</Button></div></Stack>:status.pending&&<p role="status">Checking release status…</p>}
  {facts.length>0&&<dl className="record-facts">{facts.map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>}
  {state?.known_months>0&&state.confirmed_months<state.known_months&&<p>Missing or changed releases leave coverage incomplete.</p>}
 </Stack>;
}
export function LegacyMicrosoftSource(){
 const status=useMsrcStatus(),state=status.value;
 const result=({COMPLETE:'success',FAILED:'failed',INCOMPLETE:'incomplete'})[state?.status];
 return <SourceControlRow compact title="Microsoft Security Response Center" status={<p role="status">{legacyLabel(status)}</p>}
  times={<SourceRunTimes finished={state?.finished} success={state?.success} result={result} unavailable={status.error||state?.available===false}/>} >
  <MicrosoftReleaseDetails status={status} heading={false} showTimes={false}/>
 </SourceControlRow>;
}
