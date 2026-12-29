import React from 'react';
import {Button,Stack,Tile,preview__IconIndicator as IconIndicator} from '@carbon/react';
import {ColumnAlignedDetails,RowDetailHeading,RowDetailPanel,TableView,useCompactLayout} from './data-table.jsx';
import {recordedStatusLabels} from './recorded-status-labels.mjs';
import {formatRegionalDateTime} from './display-datetime.mjs';
import {CatalogOverview} from './vendor-status.jsx';

const syncFreshnessMs=90*60*1000;
const timestamp=value=>typeof value==='string'&&Number.isFinite(Date.parse(value))?value:null;
const displayTime=value=>formatRegionalDateTime(value,{fallback:'Not recorded'});
const human=value=>value?String(value).replace(/[_.-]+/g,' ').toLowerCase().replace(/^./,s=>s.toUpperCase()):'—';
const state={
 ok:{kind:'succeeded',label:'OK'},
 indexed:{kind:'succeeded',label:'Indexed'},
 partial:{kind:'caution-minor',label:'Partial'},
 failed:{kind:'failed',label:'Failed'},
 pending:{kind:'in-progress',label:'Syncing'},
 unknown:{kind:'unknown',label:'Not verified'},
 unavailable:{kind:'unknown',label:'Unavailable'},
 paused:{kind:'not-started',label:'Paused'},
 overdue:{kind:'caution-minor',label:'Overdue'},
 limited:{kind:'caution-minor',label:'Limited'},
};

function runState(run){
 if(run?.status==='FAILED')return state.failed;
 if(run?.status==='PARTIAL'||run?.failure_count>0)return state.partial;
 if(run?.status==='PENDING'||run?.pending_count>0)return state.pending;
 return run?.status==='COMPLETE'?state.ok:state.unknown;
}

export function advisorySources(context,definitions,now=Date.now()){
 return definitions.map(({key,name,source})=>{
  const base=context.source_health_by_vendor?.[key]??(key==='fortinet'?{
   latest_run:context.source_health,last_complete_sync:context.last_complete_sync,
  }:null);
  const extra=context.source_details_by_vendor?.[key];
  const info=extra?{...base,...extra}:base;
  const run=info?.shared_download?null:info?.latest_run;
  const lastRun=timestamp(info?.shared_download?info.download?.checked_at:run?.completed_at);
  const lastSuccess=timestamp(info?.shared_download?info.download?.last_success_at:info?.last_complete_sync);
  const recorded=info?.shared_download?({success:info.download?.parse_failures>0?state.partial:state.ok,stale:state.overdue,failed:state.failed,syncing:state.pending,pending:state.pending,paused:state.paused,disabled:state.unavailable})[info.download?.state]??state.unknown:
   info?.history?.mode==='archive'&&run?.shared_parse_failures>0&&!run?.missing_records&&run?.status==='PARTIAL'?state.indexed:runState(run);
  const incomplete=key==='fortinet'&&(run?.discovered===0||run?.attempted<run?.discovered||(run?.imported??0)+(run?.product_excluded??0)<run?.attempted);
  const age=lastSuccess?now-Date.parse(lastSuccess):null;
  const archive=info?.history?.mode==='archive';
  const ms=info?.history?.mode==='msrc';
  const health=info?.module_enabled===false||key==='cvelist'&&info?.enabled_modules===0?state.paused:
   extra&&info?.deployment_available===false?state.unavailable:
   info?.deployment_available===false?state.paused:
   info?.shared_download?recorded:
   archive?!info.ready?recorded===state.failed?state.failed:state.pending:
    info.archive_missing_count>0||info.archive_parse_failures>0?state.partial:recorded===state.failed?state.failed:state.indexed:
   ms?info.index_failed?state.failed:recorded===state.failed?state.failed:!run||info.history.confirmed_months<info.history.known_months?state.pending:
    age!=null&&age>7*86400000?state.overdue:recorded:
   key==='cvelist'&&info?.download?.state==='disabled'?state.paused:
   key==='cvelist'&&info?.download?.state==='failed'?state.failed:
   key==='cvelist'&&info?.download?.state==='stale'?state.overdue:
   key==='cvelist'&&(info?.pending_modules>0||['pending','syncing'].includes(info?.download?.state))?state.pending:
   key==='cvelist'&&recorded===state.ok?state.ok:
   recorded===state.pending&&lastRun&&now-Date.parse(lastRun)>syncFreshnessMs?state.overdue:recorded!==state.ok?recorded:
   !lastRun||Date.parse(lastRun)>now||age===null||age<0?state.unknown:age>syncFreshnessMs?state.overdue:incomplete?state.limited:state.ok;
  const history=info?.history??(key==='fortinet'&&(context.fortinet_history_enabled!=null||context.fortinet_history?.latest)?{
   mode:'separate',enabled:context.fortinet_history_enabled,years:context.fortinet_history_years,
   latest:context.fortinet_history?.latest,
  }:null);
  const historyHealth=health===state.paused||history?.enabled===false?null:history?.mode==='combined'?history?.latest?.status==='PENDING'?state.pending:health:
   history?.latest?runState(history.latest):history?state.unknown:null;
  return {id:key,name,source,run,lastRun,lastSuccess,download:info?.download,details:extra,recorded:recorded===state.ok&&incomplete?state.limited:recorded,health,history,historyHealth};

 });
}

const indicator=status=><IconIndicator kind={status.kind} label={status.label}/>;

const issueHealth=new Set([state.failed,state.partial,state.overdue,state.limited]);
const sharedParseWarning=source=>source.details?.shared_download&&source.download?.parse_failures>0&&source.health!==state.paused&&source.health!==state.unavailable;
const relevantHealth=sources=>sources.flatMap(source=>[source.health,...(sharedParseWarning(source)?[state.partial]:[]),...(source.history?.mode==='separate'&&source.historyHealth?[source.historyHealth]:[])]);
export function advisorySyncSummary(sources){
 const all=relevantHealth(sources).filter(status=>status!==state.paused);
 if(sources.length&&!all.length)return state.paused;
 if(all.length&&all.every(status=>status===state.ok||status===state.indexed))return state.ok;
 if(all.length&&all.every(status=>status===state.failed))return state.failed;
 if(all.some(status=>issueHealth.has(status)))return {kind:'caution-minor',label:'Degraded'};
 if(all.some(status=>status===state.pending))return state.pending;
 return state.unknown;
}
export function sourceHistoryLabel(source){
 const history=source.history;
 if(source.health===state.paused)return 'Paused';
 if(source.details?.shared_download)return source.download?.parse_failures>0?'Shared archive, '+source.download.parse_failures.toLocaleString('en')+' parse failures':'Shared archive';
 if(!history)return 'Not recorded';
 if(history.mode==='archive')return history.ready?history.missing_records>0?'Indexed with unresolved records':history.parse_failures>0?'Partial index':(history.available??0).toLocaleString('en')+' indexed':'Index pending';
 if(history.mode==='msrc')return history.known_months?history.confirmed_months+' of '+history.known_months+' releases verified':'Waiting for release index';
 if(history.enabled===false)return 'Disabled';
 const pending=history.mode==='combined'?history.latest?.pending_count:history.latest?.pending;
 if(history.mode==='combined')return pending==null?history?.latest?.status==='PENDING'?'History pending':'Combined with source sync':pending===0?'Combined queue clear':pending.toLocaleString('en')+' pending (combined)';
 return [source.historyHealth?.label??'Not verified',...(pending!=null&&pending>0?[pending.toLocaleString('en')+' pending']:[])].join(' · ');
}
export function sourceRunDescription(source){
 const time=source.lastRun?' at '+displayTime(source.lastRun):'';
 if(source.health===state.paused)return 'Source paused; historical evidence is retained.';
 if(source.download?.state==='failed')return 'Archive refresh failed. Previously verified evidence is retained.';
 if(source.download?.state==='stale')return 'The last verified archive is stale.';
 if(source.download?.state==='syncing')return 'Checking or downloading the CVE archive.';
 if(source.download?.state==='pending')return 'Waiting for the first archive refresh.';
 if(source.health===state.failed)return 'The latest sync failed'+time+'.';
 if(source.health===state.partial)return 'Some advisories couldn’t be updated'+time+'.';
 if(source.health===state.overdue)return 'The latest sync is overdue.';
 if(source.health===state.pending)return source.run?.pending_count!=null?source.run.pending_count.toLocaleString('en')+' documents queued for sync.':'Documents are queued for sync.';
 if(source.health===state.unavailable)return 'This deployment does not run the source.';
 if(source.health===state.unknown)return 'No complete sync has been recorded.';
 return null;
}
export function SystemIssues({sources,sourceError,deliveries,onSyncHistory,onDeliveryHistory}){
 const sourceIssues=(sources??[]).flatMap(source=>[
  ...(issueHealth.has(source.health)?[source]:sharedParseWarning(source)?[{...source,health:state.partial}]:[]),
  ...(source.history?.mode==='separate'&&issueHealth.has(source.historyHealth)?[{...source,id:source.id+'-history',name:source.name+' history',health:source.historyHealth,lastRun:source.history.latest?.recorded_at}]:[]),
 ]);
 const failed=deliveries.value?.items?.[0];
 const syncUnknown=Boolean(sourceError)||sources?.some(source=>source.health===state.unknown||source.health===state.unavailable);
 const deliveryDenied=[401,403].includes(deliveries.error?.status);
 const checking=(!sources&&!sourceError)||(!deliveries.value&&!deliveries.error);
 const incomplete=syncUnknown||deliveries.error;
 const issues=sourceIssues.length+Number(Boolean(failed));
 return <Tile role="region" className="system-issues" aria-labelledby="system-issues-heading">
  <h2 id="system-issues-heading">Issues</h2>
  {!issues&&<p>{checking?'Checking for issues…':incomplete?'No issues found in the checks that could run.':'No issues found in advisory sync or notification delivery.'}</p>}
  {issues>0&&<ul className="system-issue-list">
   {sourceIssues.map(source=><li key={source.id}>
    <div>{indicator({kind:source.health.kind,label:source.details?.shared_download&&source.health===state.partial&&source.download?.parse_failures>0?source.name+': '+source.download.parse_failures.toLocaleString('en')+' records could not be parsed':source.name+': sync '+source.health.label.toLowerCase()})}
     <p>{source.health===state.overdue?'Last successful sync: '+displayTime(source.lastSuccess):
      'Latest attempt: '+displayTime(source.lastRun)}</p>
    </div>
    <Button size="sm" kind="ghost" onClick={onSyncHistory}>View sync history<span className="cds--assistive-text"> for {source.name}</span></Button>
   </li>)}
   {failed&&<li>
    <div>{indicator({kind:state.failed.kind,label:deliveries.value.has_more?'Multiple notification deliveries failed':'Notification delivery failed'})}
     <p>Latest failed notification was queued: {displayTime(failed.created_at)}</p>
    </div>
    <Button size="sm" kind="ghost" onClick={onDeliveryHistory}>View delivery history</Button>
   </li>}
  </ul>}
  {syncUnknown&&<p>Beacon could not verify the status of one or more advisory sources.</p>}
  {deliveries.error&&<p>{deliveryDenied?'Notification delivery is not visible to your account.':'Notification delivery could not be checked.'}</p>}
 </Tile>;
}

export function AssessmentJobs({snapshot,history}){
 const compact=useCompactLayout();
 const statusFor=history?{DONE:{kind:state.ok.kind,label:'Completed'},FAILED:state.failed}:{
  PENDING:{kind:'not-started',label:'Queued'},
  RUNNING:{kind:'in-progress',label:'Running'},
 };
 if(!snapshot.items.length)return <p className="system-panel-note" role="status">
  {history?'No completed or failed assessment jobs recorded.':'No active jobs.'}
 </p>;
 const rows=snapshot.items.map(job=>{
  const status=indicator(statusFor[job.status]??state.unknown);
  const queued=displayTime(job.created_at);
  const next=job.status==='PENDING'&&job.next_attempt_at?displayTime(job.next_attempt_at):'—';
  return {id:job.workspace_id+':'+job.id,device:compact?<CompactRecord name={job.hostname} fields={[
   ['Customer',job.customer],['Advisory',job.vendor_advisory_id],['Status',status],['Queued at',queued],
   ...(!history?[['Next attempt',next]]:[]),['Attempts',job.attempts],
  ]}/>:job.hostname,customer:job.customer,advisory:job.vendor_advisory_id,status,queued,next,attempts:job.attempts};
 });
 const total=Object.values(snapshot.totals).reduce((sum,value)=>sum+value,0);
 return <>
  <dl className="source-overview record-facts" aria-label="Assessment job counts">
   {Object.entries(statusFor).map(([key,status])=><div key={key}><dt>{status.label}</dt><dd>{snapshot.totals[key]}</dd></div>)}
   <div><dt>Last checked</dt><dd>{displayTime(snapshot.checked_at)}</dd></div>
  </dl>
  {total>rows.length&&<p className="system-panel-note">Showing up to 25 jobs per status. Counts include all matching jobs.</p>}
  <TableView id="assessment-jobs" title={history?'Assessment history':'Assessment jobs'} rows={rows}
   headers={[[ 'device','Device',false],['customer','Customer',false],['advisory','Advisory',false],['status','Status',false],
    ['queued','Queued at',false],...(!history?[['next','Next attempt',false]]:[]),['attempts','Attempts',false]]}
   compactColumns={['device']} rowHeader="device" showToolbar={false} compactControls={false} pager={false}
   emptyMessage="No active assessment jobs."/>
 </>;
}

export function SyncOverview({sources}){
 const summary=advisorySyncSummary(sources);
 return <dl className="source-overview record-facts" aria-label="Advisory sync summary">
  <div><dt>Advisory sync</dt><dd>{indicator(summary)}</dd></div>
  <div><dt>Sources without a successful sync</dt><dd>{sources.filter(source=>source.health!==state.paused&&!source.lastSuccess).length}</dd></div>
 </dl>;
}

function RecordFields({fields}){
 return <dl className="record-facts">{fields.map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>;
}

function CompactRecord({name,fields}){
 return <div className="system-record"><strong>{name}</strong><RecordFields fields={fields}/></div>;
}

function HistoryDetails({source}){
 const history=source.history,latest=history?.latest;
 if(source.details?.shared_download)return <RowDetailPanel><Stack gap={3}><p>One verified Git archive serves all selected archive vendors. Per-vendor indexing and retained counts are listed separately.</p><RecordFields fields={[['Verified Git commit',source.download?.git_commit??'Not recorded'],['Shared parse failures',source.download?.parse_failures??0]]}/>{source.download?.recovery_pending&&<p>Full re-sync requested.</p>}</Stack></RowDetailPanel>;
 if(!history)return <p>No history coverage information has been recorded.</p>;
 const window=history.years===1?'Current calendar year':
  history.years===2?'Current year and previous year':history.years===3?'Current year and previous two years':null;
 const cutoff=/^\d{4}-01-01$/.test(latest?.history_cutoff??'')?latest.history_cutoff:null;
 return <RowDetailPanel className="source-history-details"><Stack gap={3}>
  <h3>Advisory history: {source.name}</h3>
  {history.enabled===false?<p>Importing older advisories is off.</p>:<>
   <p className="settings-section-description">{history.mode==='archive'?'Indexing uses the verified shared archive and selected products.':history.mode==='msrc'?'Microsoft release documents are verified for selected products.':history.mode==='combined'?'New and historical documents share one sync queue. The pending count covers both.':'History runs independently of the current advisory feed.'}</p>
   <RecordFields fields={[
    ['Coverage window',cutoff?'From '+displayTime(cutoff):window??'Not recorded'],
    ...(history.mode==='archive'?[['Indexed CVEs',history.available??'Pending'],...(history.parse_failures>0?[['Parse failures',history.parse_failures]]:[]),...(history.missing_records>0?[['Unresolved source records',history.missing_records]]:[])]:history.mode==='msrc'?[['Verified releases',history.confirmed_months],['Known releases',history.known_months]]:history.mode==='separate'?[['Discovered',latest?.discovered_ids??'Not recorded'],['Confirmed',latest?.confirmed??'Not recorded']]:[
     ['Scanned in latest run',latest?.attempted??'Not recorded'],['Imported in latest run',latest?.imported??'Not recorded'],
    ]),
    ...(['archive','msrc'].includes(history.mode)?[]:[['Pending',history.mode==='combined'?latest?.pending_count??'Not recorded':latest?.pending??'Not recorded'],
    ['Failures',history.mode==='combined'?latest?.failure_count??'Not recorded':latest?.failed??'Not recorded']]),
    ...(latest?.product_excluded?[['Excluded by product selection',latest.product_excluded]]:[]),
    ['Last progress',displayTime(latest?.recorded_at??latest?.completed_at)],
    ...(latest?.outside_history_window?[['Outside window',latest.outside_history_window]]:[]),
   ]}/>
  </>}
 </Stack></RowDetailPanel>;
}

export function SourceHealthTable({sources}){
 const compact=useCompactLayout();
 const detailed=sources.some(entry=>entry.details);
 const rows=sources.map(entry=>{
  const {id,source,lastRun,lastSuccess,health}=entry;
  const latest=lastRun?displayTime(lastRun):detailed?'Not yet attempted':displayTime(lastRun);
  const success=lastSuccess?displayTime(lastSuccess):detailed?'No complete sync':'No successful sync';
  const status=indicator(health);
  const history=sourceHistoryLabel(entry);
  return {...entry,id,entry,source:compact?<CompactRecord name={source} fields={[
   ['Status',status],['Latest attempt',latest],[detailed?'Last complete sync':'Last successful sync',success],['History',history],
   ...(detailed?[['Retained records',entry.details?.retained?.toLocaleString('en')??'—'],['Catalog',entry.details?.shared_download?'Shared download':<CatalogOverview row={{...entry.details,vendor:id}} msrcStatus={health}/>]]:[]),
  ]}/>:source,status,latest,success,history,retained:entry.details?.retained?.toLocaleString('en')??'—',
  catalog:entry.details?.shared_download?'Shared download':<CatalogOverview row={{...entry.details,vendor:id}} msrcStatus={health}/>};
 });
 return <TableView id="sync-sources" title="Advisory sources" rows={rows}
  toolbarHeader={<p className="advisories-table-heading page-description">Advisory sync and history coverage for each vendor.</p>}
  headers={[[ 'source','Source',false],['status','Status',false],['latest','Latest attempt',false],['success',detailed?'Last complete sync':'Last successful sync',false],['history','History',false],...(detailed?[['retained','Retained records',false],['catalog','Catalog',false]]:[])]}
  expandedLabel={row=>'History details for '+row.name} expand={row=><HistoryDetails source={row.entry}/>}
  compactColumns={['source']} rowHeader="source" compactControls={false} showToolbar={false} pager={false}/>;
}

export function SyncHistory({sources}){
 const compact=useCompactLayout();
 const rows=sources.flatMap(({id,source,lastRun,lastSuccess,run,recorded,details,download})=>{
  const entries=[];
  const sameRun=(recorded===state.ok||recorded===state.indexed)&&lastRun===lastSuccess;
  if(lastRun)entries.push({key:'latest',recorded:lastRun,runLabel:sameRun?'Latest successful attempt':'Latest attempt',outcome:recorded,run});
  if(lastSuccess&&!sameRun)entries.push({key:'success',recorded:lastSuccess,runLabel:'Last successful sync',outcome:state.ok});
  return entries.map(({key,recorded,runLabel,outcome,run})=>{
   const time=displayTime(recorded);
   const archive=['cvelist','palo_alto','ubiquiti','juniper'].includes(id);
   const detail=details?.shared_download?(key==='latest'&&download?.parse_failures>0?download.parse_failures.toLocaleString('en')+' shared parse failures':outcome===state.failed?'Archive refresh failed':'Verified shared cache'):
    [...['attempted','imported','failure_count','pending_count'].flatMap((key,i)=>Number.isInteger(run?.[key])&&!(key==='failure_count'&&archive&&run?.shared_parse_failures!=null)?
    [run[key].toLocaleString('en')+' '+[archive?'scanned':'attempted','imported',archive?'parse failures':'failed','pending'][i]]:[]),
    ...(run?.missing_records>0?[run.missing_records.toLocaleString('en')+' unresolved source records']:[])].join(', ')||'—';
   const status=indicator(outcome);
   return {id:id+'-'+key,
    source:compact?<CompactRecord name={source} fields={[
     ['Run',runLabel],['Outcome',status],['Recorded',time],['Results',detail],
    ]}/>:source,
    runLabel,outcome:status,time,detail,sortValues:{source,outcome:outcome.label,time:recorded}};
  });
 }).sort((a,b)=>Date.parse(b.sortValues.time)-Date.parse(a.sortValues.time));
 return <TableView id="sync-history" title="Sync history" rows={rows}
   toolbarHeader={<p className="advisories-table-heading page-description">Shows up to two entries per source: its latest attempt and last successful sync.</p>} showToolbar={false} pager={false} compactControls={false}
   headers={[[ 'source','Source',false],['runLabel','Run',false],['outcome','Outcome',false],['time','Recorded',false],['detail','Results',false]]}
   compactColumns={['source']} rowHeader="source" emptyMessage="No source runs have been recorded."/>;
}

const auditActions={
 NOTIFICATION_CONTACT_CREATED:'External contact added',NOTIFICATION_CONTACT_CHANGED:'External contact changed',
 NOTIFICATION_CONTACT_REMOVED:'External contact removed',NOTIFICATION_CONTACT_VERIFY_REQUESTED:'Contact verification requested',
 NOTIFICATION_CONTACT_VERIFIED:'External contact confirmed',NOTIFICATION_CONTACT_UNSUBSCRIBED:'External contact unsubscribed',
 ENTRA_GRAPH_DRAFT_SAVED:'Microsoft notification authorization draft saved',ENTRA_GRAPH_TEST_REQUESTED:'Microsoft notification authorization test requested',
 ENTRA_GRAPH_ENABLED:'Microsoft notification authorization enabled',ENTRA_GRAPH_DISABLED:'Microsoft notification authorization disabled',
 ENTRA_MAIL_APPROVED:'Microsoft advisory mail approved',ENTRA_MAIL_REVOKED:'Microsoft advisory mail revoked',
 NOTIFICATION_SETTINGS_CHANGED:'Notification settings changed',BACKUP_REQUESTED:'Backup requested',ACCOUNT_API_ACCESS_CHANGED:'API access changed',
 ASSET_VERSION_CHANGED:'Firmware version updated',ASSET_SOFTWARE_CORRECTED:'Software record corrected',
 DEVICE_MODEL_ADDED:'Catalog model added',DEVICE_MODEL_RENAMED:'Catalog model renamed',
 DEVICE_MODEL_CORRECTED:'Catalog hardware model corrected',
 ASSET_IDENTITY_CHANGED:'Device details updated',ASSET_CREATED:'Device added',ASSET_REMOVED:'Device removed',
 ASSET_RETIRED:'Device decommissioned',ASSET_RESTORED:'Device restored',ASSET_TEAM_CHANGED:'Device team changed',
 ASSET_CUSTOMER_CHANGED:'Device moved to another customer',SITE_CREATED:'Site added',SITE_RETIRED:'Site decommissioned',
 SITE_DECOMMISSIONED:'Site decommissioned',SITE_REMOVED:'Site removed',SITE_DELETED:'Site removed',
 ACCOUNT_CREATED:'Account created',ACCOUNT_EDITED:'Account edited',ACCOUNT_BLOCKED:'Account blocked',
 ACCOUNT_UNBLOCKED:'Account unblocked',ACCOUNT_REMOVED:'Account removed',
 ACCOUNT_ROLES_CHANGED:'Account roles changed',ACCOUNT_TEAM_CHANGED:'Account team changed',ACCOUNT_ROLE_CREATED:'Custom role created',
 ACCOUNT_INVITATION_REQUESTED:'Account invitation requested',ACCOUNT_INVITATION_CANCELLED:'Account invitation revoked',ACCOUNT_INVITATION_REDEEMED:'Account invitation accepted',
 ACCOUNT_PASSWORD_RESET:'One-time password issued',ACCOUNT_PASSWORD_CHANGED:'Account password set',
 ACCOUNT_RECOVERY_REQUESTED:'Password recovery requested by Operator',ACCOUNT_RECOVERY_EMAIL_VERIFIED:'Recovery email verified',ACCOUNT_PASSWORD_RECOVERED:'Password recovered',
 ENTRA_SETUP_DRAFT_SUBMITTED:'Microsoft sign-in draft saved',ENTRA_SETUP_TEST_VERIFIED:'Microsoft sign-in test verified',
 ENTRA_SETUP_ACTIVATION_REQUESTED:'Microsoft sign-in enable requested',ENTRA_SETUP_DEACTIVATION_REQUESTED:'Microsoft sign-in disable requested',
 LOGIN_SUCCEEDED:'Signed in',LOGOUT_SUCCEEDED:'Signed out',LOGIN_FAILED:'Sign-in failed',
 LOGIN_FAILURES_SUPPRESSED:'Additional sign-in failures',SMTP_SETTINGS_CHANGE_REQUESTED:'SMTP settings change requested',
 LOGIN_POLICY_CHANGED:'Local sign-in settings changed',
 VENDOR_MODULE_ENABLED:'Vendor module enabled',VENDOR_MODULE_DISABLED:'Vendor module paused',ADVISORY_HISTORY_CHANGED:'Advisory history changed',VENDOR_PRODUCTS_CHANGED:'Vendor product selection changed',CVE_ARCHIVE_RESYNC_REQUESTED:'Full CVE archive re-sync requested',
 SMTP_SETTINGS_CHANGED:'SMTP settings changed',SMTP_SETTINGS_CHANGE_FAILED:'SMTP settings change failed',
 WORKFLOW_CHANGED:'Device finding status updated',
};

function AuditEventDetails({row}){
 const authentication=row.action==='LOGIN_SUCCEEDED'||row.action==='LOGOUT_SUCCEEDED';
 const anonymousFailure=row.action==='LOGIN_FAILED'||row.action==='LOGIN_FAILURES_SUPPRESSED';
 const detailFields=[
  ...(row.reason?[['Reason',row.reason]]:[]),
  ...(row.ticket_reference?[['Ticket reference',row.ticket_reference]]:[]),
 ];
 const technicalFields=[
  ...(!anonymousFailure?(row.actor_id&&row.actor_id===row.object_id
   ?[[authentication||row.record_type==='Account'?'User ID':'Actor and affected record ID',row.actor_id]]
   :[...(row.actor_id?[['Actor ID',row.actor_id]]:[]),...(row.object_id?[['Affected record ID',row.object_id]]:[])]):[]),
  ...(row.id?[['Audit event ID',row.id]]:[]),
 ];
 return <RowDetailPanel className="audit-event-details"><Stack gap={4}>
  {(row.state||detailFields.length>0)?<section aria-label="Event details"><Stack gap={3}>
   {row.state?<RowDetailHeading label="New status" value={recordedStatusLabels[row.state]??human(row.state)}/>:<h3>Event details</h3>}
   {detailFields.length>0&&<RecordFields fields={detailFields}/>}
  </Stack></section>:<p className="hint">No additional event details recorded.</p>}
  {technicalFields.length>0&&<section aria-label="Technical details"><Stack gap={3}>
   <h3>Technical details</h3>
   <RecordFields fields={technicalFields}/>
  </Stack></section>}
 </Stack></RowDetailPanel>;
}

export function AuditHistory({records,hasDates,query,setQuery,filters,setFilters}){
 const compact=useCompactLayout();
 const search=query.trim().toLowerCase();
 const allRows=records.map(record=>{
  const event=auditActions[record.action]??human(record.action);
  const time=displayTime(record.created_at);
  const actor=record.actor_label||'Unknown actor';
  const authentication=record.action==='LOGIN_SUCCEEDED'||record.action==='LOGOUT_SUCCEEDED';
  const affected=[record.record_label||(authentication?'Account':record.record_type),record.advisory_id].filter(Boolean).join(' · ')||'—';
  return {...record,event,actor,affected,time,sortValues:{time:record.created_at},
   ...(compact?{entry:<CompactRecord name={event} fields={[[ 'Time',time],['Actor',actor],['Affected record',affected]]}/>}:{})};
 });
 const rows=allRows.filter(row=>[row.event,row.time,row.actor,row.affected,row.actor_id,row.object_id,row.id]
  .some(value=>String(value??'').toLowerCase().includes(search)));
 return <TableView id="audit-history" title="Audit events" catalog filterPanel stickyColumns
  toolbarHeader={<div className="advisories-table-heading"><h2>Audit events</h2></div>} rows={rows} countLabels={['event','events']} countContext="in this time range" totalCount={allRows.length} rowHeader={compact?'entry':'event'} compactColumns={['entry']}
  headers={compact?[[ 'entry','Event',false],['event','Event'],['time','Time']]:
   [[ 'time','Time'],['actor','Actor'],['event','Event'],['affected','Affected record']]}
  search={query} onSearch={setQuery}
  filterDefinitions={[{key:'event',label:'Event',immediate:true,searchable:false}]} filterOptionRows={allRows}
  filterSelection={filters} onFilterSelection={setFilters}
  emptyMessage={!records.length&&!hasDates&&!search?'No audit events recorded in this workspace.':'No audit events match this view.'}
  expandedLabel={row=>'Details for '+row.event+' at '+row.time}
  expand={row=><AuditEventDetails row={row}/>}/>;
}

export function DeliveryHistory({records}){
 const compact=useCompactLayout();
 const rows=records.map(record=>{
  const device=record.asset_hostname??'—';
  const event=human(record.event_type);
  const advisory=record.vendor_advisory_id??'—';
  const delivery=human(record.status);
  const time=displayTime(record.created_at);
  return {...record,device:compact?<CompactRecord name={device} fields={[
   ['Event',event],['Advisory',advisory],['Delivery',delivery],['Queued at',time],
  ]}/>:device,deviceName:device,event,advisory,delivery,time,sortValues:{device,time:record.created_at}};
 });
 return <TableView id="delivery-history" title="Notification delivery" catalog
  toolbarHeader={<div className="advisories-table-heading"><h2>Notification delivery</h2>
   <p className="page-description">Show notification status for all teams in the current workspace. The timestamp is when Beacon queued the notification.</p>
  </div>} rows={rows} countLabels={['delivery','deliveries']}
  headers={[[ 'device','Device'],['event','Event'],['advisory','Advisory'],['delivery','Delivery'],['time','Queued at']]}
  compactColumns={['device']} rowHeader="device" filterDefinitions={[{key:'delivery',label:'Delivery',immediate:true,searchable:false}]}
  expandedLabel={row=>'Diagnostics for '+row.deviceName}
  emptyMessage={!records.length?'No notification deliveries recorded.':undefined}
  expand={row=><RowDetailPanel><ColumnAlignedDetails firstColumn="delivery" secondColumn="device" fallbackColumn="device"
   first={<><RowDetailHeading label="Delivery status" value={row.delivery}/>
    <RecordFields fields={[[ 'Attempts',row.attempts??0],['Last error',row.last_error_type||'None recorded']]}/></>}
   second={<RecordFields fields={[[ 'Delivery ID',row.id]]}/>}/>
  </RowDetailPanel>}/>;
}
