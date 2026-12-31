import React,{useEffect,useState} from 'react';
import {Button,InlineLoading,InlineNotification,Link,Pagination,Stack} from '@carbon/react';
import {Task} from '@carbon/react/icons';
import {TableView,useCompactLayout} from './data-table.jsx';
import {api} from './live-api.mjs';
import {advisoryTitle} from './advisory-titles.mjs';
import {OverviewCount} from './overview-count.jsx';
import {SummaryMetric} from './summary-metric.jsx';
import {recordedStatusLabels} from './recorded-status-labels.mjs';
import {AssessmentTag,findingAssessment} from './finding-assessment.jsx';
import {formatRegionalDateTime,regionalTimeZone} from './display-datetime.mjs';

export const myWorkHref='#/my-work';
export function MyWorkEntry({metric=false}){
 const [count,setCount]=useState(null);
 useEffect(()=>{
  const controller=new AbortController();
  api('/api/my-work?limit=1&offset=0',{signal:controller.signal}).then(result=>{
   if(!controller.signal.aborted&&Number.isInteger(result.total))setCount(result);
  }).catch(()=>{}); // The personal queue still works if its Overview count is unavailable.
  return ()=>controller.abort();
 },[]);
 const accessible=count?'My work: '+counts.format(count.total)+(count.total===1?' open finding':' open findings')+
  (Number.isInteger(count.needs_review)?', '+counts.format(count.needs_review)+(count.needs_review===1?' needs review':' need review'):''):undefined;
 if(metric)return <SummaryMetric label="My work" value={count?<OverviewCount value={count.total}/>:'—'}
  href={myWorkHref} actionLabel={accessible??'My work'}>Assigned to you across teams</SummaryMetric>;
 return <Button kind="ghost" size="sm" href={myWorkHref} renderIcon={Task} aria-label={accessible}>
  My work{count?' ('+counts.format(count.total)+')':''}
 </Button>;
}
function findingHref(finding){
 return '#/advisories/'+encodeURIComponent(finding.vendor+':'+finding.vendor_advisory_id)+'/my-work/'+encodeURIComponent(finding.asset_id);
}
function statusFor(finding){
 if(finding.evaluation_stale||finding.workflow_state==='RECHECK_PENDING')return 'Reassessment pending';
 if(finding.workflow_state==='NEEDS_REVIEW')return 'Decision needs review';
 return recordedStatusLabels[finding.workflow_state]??'Unresolved';
}
const headers=[['finding','Advisory',false],['hostname','Device',false],['customer','Customer',false],['assessment','Assessment',false],['status','Status',false],['lastChange','Last change',false]];
const counts=new Intl.NumberFormat();
export function MyWork({Page,workspaces=[]}){
 const compact=useCompactLayout('(width < 66rem)');
 const [position,setPosition]=useState({page:1,pageSize:25});
 const [result,setResult]=useState(null),[retry,setRetry]=useState(0);
 useEffect(()=>{
  const controller=new AbortController();
  const {page,pageSize}=position;
  api('/api/my-work?'+new URLSearchParams({limit:pageSize,offset:(page-1)*pageSize}),{signal:controller.signal})
   .then(data=>{
    if(controller.signal.aborted)return;
    const last=Math.max(1,Math.ceil(data.total/pageSize));
    if(page>last){setPosition({page:last,pageSize});return;}
    setResult({position,retry,data});
   },error=>{if(!controller.signal.aborted)setResult({position,retry,error});});
  return ()=>controller.abort();
 },[position,retry]);
 const current=result?.position===position&&result.retry===retry?result:null;
 const summary=current?.data??result?.data;
 const customers=new Map(workspaces.map(workspace=>[workspace.id,workspace.name]));
 const rows=current?.data?.items.map(finding=>{
  const original=finding.advisory_title||finding.vendor_advisory_id;
  const link=<Link href={findingHref(finding)} className="my-work-finding-label" title={original}>{advisoryTitle({vendor:finding.vendor,title:original})}</Link>;
  const status=statusFor(finding);
  const assessment=<AssessmentTag assessment={findingAssessment(finding)}/>;
  const customer=customers.get(finding.tenant_id);
  const changedAt=formatRegionalDateTime(finding.last_change_at,{fallback:null});
  const lastChange=changedAt?<time dateTime={finding.last_change_at} title={changedAt+' '+regionalTimeZone()}>{changedAt}</time>:'—';
  return {id:JSON.stringify([finding.tenant_id,finding.asset_id,finding.vendor,finding.vendor_advisory_id]),href:findingHref(finding),
   hostname:finding.hostname,customer:customer??'—',lastChange,
   assessment,status,
   finding:compact?<Stack gap={3}>{link}<span>{finding.hostname}</span>{customer&&<small>{customer}</small>}
    <dl className="record-facts advisory-device-compact-facts">
     <div><dt>Assessment</dt><dd>{assessment}</dd></div>
     <div><dt>Status</dt><dd>{status}</dd></div>
     <div><dt>Last change</dt><dd>{lastChange}</dd></div>
    </dl></Stack>:link};
 })??[];
 return <Page title="My work" returnLink={['#/','Overview']} className="my-work-page">
  <Stack gap={6}>
   {current?.error?<div>
    <InlineNotification lowContrast hideCloseButton kind="error" title="My work could not be loaded."/>
    <Button kind="ghost" size="sm" onClick={()=>setRetry(value=>value+1)}>Retry</Button>
   </div>:current?.data?<>
    <div role="status" aria-label="My work summary" className="directory-summary my-work-summary">
     <dl className="record-facts">
      <div><dt>Work remaining</dt><dd>{counts.format(current.data.total)}</dd></div>
      <div><dt>Needs review</dt><dd>{counts.format(current.data.needs_review)}</dd></div>
      <div><dt>Scope</dt><dd>All teams</dd></div>
     </dl>
    </div>
    <TableView id="my-work-findings" title="My work findings" rowHeader="finding" showToolbar={false}
     pager={false} headers={headers} compactQuery="(width < 66rem)" compactControls={false} compactColumns={['finding']} rows={rows}
     stickyColumns={false} density="multiline"
     emptyMessage="No open findings are assigned to you."/>
   </>:<InlineLoading description="Loading your work…"/>}
   {summary?.total>25&&<Pagination id="my-work-pagination" page={position.page}
    pageSize={position.pageSize} pageSizes={[25,50,100]} totalItems={summary.total}
    onChange={({page,pageSize})=>setPosition({page,pageSize})}/>}
  </Stack>
 </Page>;
}
