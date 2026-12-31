import React,{useEffect,useRef,useState} from 'react';
import {Accordion,AccordionItem,Button,Column,Dropdown,Grid,InlineNotification,Link,Modal,Pagination,Stack,preview__IconIndicator as IconIndicator} from '@carbon/react';
import {RowDetailHeading,RowDetailPanel,TableView,useCompactLayout} from './data-table.jsx';
import {api} from './live-api.mjs';
import {SupportCopy} from './support-copy.jsx';
import {recordedStatusLabels} from './recorded-status-labels.mjs';
import {formatRegionalDateTime} from './display-datetime.mjs';
import {CatalogOverview,CatalogDetails,STORED_ADVISORIES,CatalogCountDefinitions} from './vendor-status.jsx';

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

export function directSyncHealth(info,now=Date.now()){
 if((info.module_enabled??info.enabled)===false)return state.paused;
 if(info.deployment_available===false)return state.unavailable;
 const run=info.latest_run, outcome=runState(run);
 if(outcome===state.failed||outcome===state.partial)return outcome;
 if(!info.ready||outcome===state.pending)return state.pending;
 const last=timestamp(info.last_complete_sync);
 return outcome!==state.ok||!last||Date.parse(last)>now?state.unknown:
  now-Date.parse(last)>=2*3600000?state.overdue:state.ok;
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
  // A verified shared download is not a complete sync when some records could not be parsed.
  const lastSuccess=timestamp(info?.shared_download?(info.download?.parse_failures>0?null:info.download?.last_success_at):info?.last_complete_sync);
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
   info?.history?.mode==='direct'?directSyncHealth(info,now):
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
  const historyHealth=health===state.paused||history?.enabled===false?null:history?.mode==='direct'?health:history?.mode==='combined'?history?.latest?.status==='PENDING'?state.pending:health:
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
 if(history.mode==='direct')return source.health===state.ok?'Current history verified':source.health===state.pending?'History sync pending':source.health.label;
 if(history.mode==='msrc')return history.known_months?history.confirmed_months+' of '+history.known_months+' releases verified':'Waiting for release index';
 if(history.enabled===false)return 'Disabled';
 const pending=history.mode==='combined'?history.latest?.pending_count:history.latest?.pending;
 if(history.mode==='combined')return pending==null?history?.latest?.status==='PENDING'?'History pending':'Combined with source sync':pending===0?'Combined queue clear':pending.toLocaleString('en')+' pending (combined)';
 return [source.historyHealth?.label??'Not verified',...(pending!=null&&pending>0?[pending.toLocaleString('en')+' pending']:[])].join('; ');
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
const diagnosticLabels={
 CHECKSUM_MISMATCH:'Checksum mismatch',
 SOURCE_LIMIT:'Source document exceeds size limit',
 NETWORK_REQUEST:'Network request failed',
 HTTP_RESPONSE:'Source returned an HTTP error',
 INVALID_DOCUMENT:'Invalid source document',
 UNKNOWN:'Cause not classified',
};
const archiveErrorLabels={
 transport:'Could not reach the CVE List',
 integrity:'Archive integrity verification failed',
 continuity:'Verified archive continuity could not be established',
 capacity:'Insufficient space or archive capacity',
};
const safeDiagnostics=run=>Array.isArray(run?.failure_details)?run.failure_details.filter(item=>item&&Object.hasOwn(diagnosticLabels,item.category)).slice(0,10):[];
function diagnosticMessage(source,run=source.run){
 const archive=source.details?.shared_download;
 if(archive){
  if(source.download?.state==='failed')return {title:archiveErrorLabels[source.download.error_code]??'Archive refresh failed',action:'Last verified evidence retained.'};
  if(source.download?.parse_failures>0)return {title:source.download.parse_failures.toLocaleString('en')+' records could not be parsed',action:'Vendor coverage is unknown for these records.'};
 }
 const diagnostics=safeDiagnostics(run);
 if(!diagnostics.length)return null;
 const categories=[...new Set(diagnostics.map(item=>item.category))];
 const title=categories.map(category=>diagnosticLabels[category]).join('; ');
 const interval=run.retry_interval_seconds;
 const retry=Number.isInteger(interval)&&interval>=30&&interval<=86400?
  'Automatic retry interval: '+(interval%60===0?interval/60+' min':interval+' sec')+'.':run.automatic_retry===true?'Retries automatically.':null;
 const integrity=categories.includes('CHECKSUM_MISMATCH');
 return {title,action:[
  ...(integrity?['Unverified advisory rejected.']:[]),
  ...(retry?[retry]:[]),
 ].join(' ')};
}
// Keep failures on their source row; a separate history failure does not imply
// the current advisory feed failed as well.
function sourceObservation(source){
 const separate=source.history?.mode==='separate'&&issueHealth.has(source.historyHealth);
 const historyIssue=separate&&![state.failed,state.partial,state.overdue,state.limited,state.paused,state.unavailable].includes(source.health);
 const run=historyIssue?source.history.latest:source.run;
 const diagnostic=diagnosticMessage(source,run);
 const health=historyIssue?state.partial:source.health;
 const relevant=![state.paused,state.unavailable].includes(health);
 const reason=relevant?(diagnostic?.title??(source.download?.state==='failed'?'Archive refresh failed':source.download?.state==='stale'?'Archive is stale':null)??
  (health===state.overdue?'Sync overdue':health===state.failed?'Failure reason not recorded':health===state.partial?'Incomplete sync':
   health===state.limited?'Incomplete feed coverage':health===state.pending?(run?.pending_count>0?count(run.pending_count)+' pending':run?.pending>0?count(run.pending)+' pending':'Sync pending'):
   health===state.unknown?'No complete sync recorded':null)):null;
 const next=relevant&&reason?(run?.retry_interval_seconds||run?.automatic_retry===true?'Automatic retry':
  health===state.pending?'Wait for sync':health===state.overdue?'Review details':'Review details'):null;
 return {health,run,reason:reason&&historyIssue?'History: '+reason:reason,next,historyIssue};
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
   emptyMessage={history?"No assessment jobs recorded.":"No active assessment jobs."}/>
 </>;
}

function RecordFields({fields}){
 return <dl className="record-facts">{fields.map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>;
}

function CompactRecord({name,fields}){
 return <div className="system-record"><strong>{name}</strong><RecordFields fields={fields}/></div>;
}

function HistoryDetails({source}){
 const history=source.history,latest=history?.latest;
 if(source.details?.shared_download)return <RowDetailPanel><Stack gap={3}><p>One verified Git archive serves all selected archive vendors. Per-vendor indexing and retained counts are listed separately.</p><RecordFields fields={[['Last verified download',displayTime(source.download?.last_success_at)],['Shared parse failures',source.download?.parse_failures??0]]}/>{source.download?.recovery_pending&&<p>Full re-sync requested.</p>}</Stack></RowDetailPanel>;
 if(!history)return <p>No history coverage information has been recorded.</p>;
 const window=history.years===1?'Current calendar year':
  history.years===2?'Current year and previous year':history.years===3?'Current year and previous two years':null;
 const cutoff=/^\d{4}-01-01$/.test(latest?.history_cutoff??'')?latest.history_cutoff:null;
 return <RowDetailPanel className="source-history-details"><Stack gap={3}>
  <h3>Advisory history: {source.name}</h3>
  {history.enabled===false?<p>Importing older advisories is off.</p>:<>
   <p className="settings-section-description">{history.mode==='archive'?'Indexing uses the verified shared archive and selected products.':history.mode==='msrc'?'Microsoft release documents are verified for selected products.':history.mode==='direct'?'The official vendor source is checked for current and historical advisories.':history.mode==='combined'?'New and historical documents share one sync queue. The pending count covers both.':'History runs independently of the current advisory feed.'}</p>
   <RecordFields fields={[
    ['Coverage window',cutoff?'From '+displayTime(cutoff):window??'Not recorded'],
    ...(history.mode==='archive'?[['Indexed CVEs',history.available??'Pending'],...(history.parse_failures>0?[['Parse failures',history.parse_failures]]:[]),...(history.missing_records>0?[['Unresolved source records',history.missing_records]]:[])]:history.mode==='msrc'?[['Verified releases',history.confirmed_months],['Known releases',history.known_months]]:history.mode==='separate'?[['Discovered',latest?.discovered_ids??'Not recorded'],['Confirmed',latest?.confirmed??'Not recorded']]:[
     ['Scanned in latest run',latest?.attempted??'Not recorded'],['Imported in latest run',latest?.imported??'Not recorded'],
    ]),
    ...(['archive','msrc'].includes(history.mode)?[]:[['Pending',['combined','direct'].includes(history.mode)?latest?.pending_count??'Not recorded':latest?.pending??'Not recorded'],
    ['Failures',['combined','direct'].includes(history.mode)?latest?.failure_count??'Not recorded':latest?.failed??'Not recorded']]),
    ...(latest?.product_excluded?[['Excluded by product selection',latest.product_excluded]]:[]),
    ['Last progress',displayTime(latest?.recorded_at??latest?.completed_at)],
    ...(latest?.outside_history_window?[['Outside window',latest.outside_history_window]]:[]),
   ]}/>
  </>}
 </Stack></RowDetailPanel>;
}

const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString('en'):'—';
const countLabel=(value,singular,plural=singular+'s')=>count(value)+' '+(value===1?singular:plural);
const displayRecorded=value=>value?displayTime(value):'—';
const sourceNames={fortinet:'Fortinet',cisco:'Cisco',cvelist:'CVE List V5',hpe:'HPE / Aruba',juniper:'Juniper',
 microsoft:'Microsoft',mikrotik:'MikroTik',netgate:'Netgate',palo_alto:'Palo Alto Networks',ubiquiti:'Ubiquiti'};
export const syncSourceName=id=>sourceNames[id]??id;
export const syncHistorySources=Object.keys(sourceNames).sort((a,b)=>syncSourceName(a).localeCompare(syncSourceName(b)));
export function SyncHistoryFilter({scope,onScope}){
 return <div className="scenario-filters">
  <Dropdown id="sync-history-source" titleText="Source" label="All sources" size="md"
   items={['all',...syncHistorySources]} selectedItem={scope??'all'}
   itemToString={id=>id==='all'?'All sources':syncSourceName(id)}
   onChange={({selectedItem})=>onScope(selectedItem==='all'||!selectedItem?null:selectedItem)}/>
 </div>;
}
const historyWindow=source=>{
 const year=source.history?.latest?.history_cutoff_year;
 if(Number.isInteger(year)&&year>1900&&year<=new Date().getFullYear())return String(year);
 const cutoff=source.history?.latest?.history_cutoff;
 if(/^\d{4}-01-01$/.test(cutoff??''))return cutoff.slice(0,4);
 // The configured calendar years are not proof that this history was imported.
 return source.history?.years!=null?countLabel(source.history.years,'calendar year')+' selected':'—';
};
const diagnosticIds=(source,run)=>source.details?.shared_download?
 (Array.isArray(source.download?.parse_failure_ids)?source.download.parse_failure_ids.filter(id=>typeof id==='string'&&/^CVE-[0-9]{4}-[0-9]{4,}$/.test(id)&&id.length<=32).slice(0,10):[]):
 [...new Set(safeDiagnostics(run).map(item=>item.advisory_id).filter(Boolean))];
function reasonFacts(source,run,reason){
 const ids=diagnosticIds(source,run);
 const checksum=safeDiagnostics(run).some(item=>item.category==='CHECKSUM_MISMATCH');
 const interval=run?.retry_interval_seconds;
 const retry=[state.paused,state.unavailable].includes(source.health)?null:Number.isInteger(interval)&&interval>=30&&interval<=86400?
  'Automatic retry every '+(interval%60===0?countLabel(interval/60,'minute'):countLabel(interval,'second')):
  run?.automatic_retry===true?'Automatic retry':null;
 const shared=source.details?.shared_download;
 const failureCount=shared?source.download?.parse_failures:run?.failure_count??run?.failed;
 const missing=run?.missing_records;
 return {
  hasIdentity:ids.length>0,
  rejected:ids.length?ids.join(', ')+(shared&&failureCount>ids.length?', '+countLabel(failureCount-ids.length,'more','more'):''):reason??'—',
  cause:checksum&&source.id==='cisco'?'Published SHA-512 does not match the file.':shared&&failureCount>0?'Vendor coverage is unknown for these records.':ids.length?reason:null,
  impact:failureCount>0?checksum&&source.id==='cisco'?countLabel(failureCount,'advisory')+' not imported':countLabel(failureCount,shared?'parse failure':'failed record'):missing>0?countLabel(missing,'unresolved source record'):null,
  retention:checksum||shared&&source.download?.state==='failed'?'Previously verified evidence is retained.':null,
  recovery:retry,
  next:[state.paused,state.unavailable].includes(source.health)?null:checksum&&source.id==='cisco'?'Wait for Cisco to correct the file.':shared&&source.download?.state==='failed'?'Review the archive status and retry policy.':null,
 };
}
function SyncCauseDetails({source,run,reason}){
 const facts=reasonFacts(source,run,reason);
 if(!facts.hasIdentity&&!facts.impact&&!facts.retention&&!facts.recovery&&!facts.next&&!facts.cause)return null;
 return <Grid fullWidth withRowGap className="sync-diagnostic-grid">
  {(facts.hasIdentity||facts.cause)&&<Column sm={4} md={8} lg={5}><RecordFields fields={[[source.id==='cisco'&&facts.hasIdentity?'Rejected advisory':'Affected records',
   <Stack gap={2}>{facts.hasIdentity&&<span>{facts.rejected}</span>}{facts.cause&&<span className="sync-diagnostic-note">{facts.cause}</span>}</Stack>]]}/></Column>}
  {(facts.impact||facts.retention)&&<Column sm={4} md={8} lg={5}><RecordFields fields={[['Impact',
   <Stack gap={2}>{facts.impact&&<span>{facts.impact}</span>}{facts.retention&&<span className="sync-diagnostic-note">{facts.retention}</span>}</Stack>]]}/></Column>}
  {(facts.recovery||facts.next)&&<Column sm={4} md={8} lg={6}><RecordFields fields={[['Recovery',
   <Stack gap={2}>{facts.recovery&&<span>{facts.recovery}</span>}{facts.next&&<span className="sync-diagnostic-note">{facts.next}</span>}</Stack>]]}/></Column>}
 </Grid>;
}
function SyncFactsGrid({fields}){
 return <Grid fullWidth withRowGap className="sync-diagnostic-grid">
  {fields.map(([label,value])=><Column key={label} sm={4} md={4} lg={5}><RecordFields fields={[[label,value]]}/></Column>)}
 </Grid>;
}
// Recovery belongs with the archive diagnostics. Read the authoritative module
// permissions/selection only when its details are open, not for the status list.
function ArchiveRecovery({source,lab}){
 const [data,setData]=useState(null),[loadError,setLoadError]=useState(false),[revision,refresh]=useState(0);
 const [open,setOpen]=useState(false),[busy,setBusy]=useState(false),[submitError,setSubmitError]=useState(false);
 const launcher=useRef(null),status=useRef(null),inFlight=useRef(false);
 useEffect(()=>{
  if(busy)return;
  const controller=new AbortController();let timer;
  async function check(){
   try{
    const result=await api(lab?'/api/sources/cvelist':'/api/vendor-modules',{signal:controller.signal});
    if(controller.signal.aborted)return;
    if(!Array.isArray(result?.items)||!result.archive_status)throw Error('Archive status unavailable');
    setData(result);setLoadError(false);
   }catch{if(!controller.signal.aborted)setLoadError(true);}
   if(!controller.signal.aborted)timer=setTimeout(check,30000);
  }
  check();return()=>{controller.abort();clearTimeout(timer);};
 },[lab,busy,revision]);
 const download=data?.archive_status??source.download;
 const active=data?.items.some(row=>row.enabled&&row.source_kind==='cvelist'&&row.deployment_available!==false);
 const disabled=loadError||!active||!download||download.state==='disabled'||download.recovery_pending||busy;
 async function resync(){
  if(inFlight.current||disabled||data?.can_manage!==true)return;
  inFlight.current=true;setBusy(true);setSubmitError(false);
  try{
   await api('/api/sources/cve-archive/resync',{method:'POST'});
   setData(previous=>previous?{...previous,archive_status:{...previous.archive_status,recovery_pending:true}}:previous);
   setOpen(false);requestAnimationFrame(()=>status.current?.focus({preventScroll:true}));
  }catch{setSubmitError(true);}
  finally{inFlight.current=false;setBusy(false);}
 }
 return <Stack gap={3}>
  {download?.recovery_pending&&<div ref={status} role="status" tabIndex={-1}>Full re-sync requested. Previously verified evidence is retained.</div>}
  {loadError&&<Stack gap={2}><InlineNotification lowContrast kind="error" hideCloseButton title="Could not load archive recovery settings."/>
   <div><Button kind="secondary" size="sm" onClick={()=>refresh(value=>value+1)}>Retry</Button></div></Stack>}
  {data?.can_manage===true&&<div><Button ref={launcher} size="sm" kind="secondary" disabled={disabled} onClick={()=>{setSubmitError(false);setOpen(true);}}>Full re-sync</Button></div>}
  {open&&<Modal open size="sm" modalHeading="Re-sync the full CVE archive" primaryButtonText="Request full re-sync" secondaryButtonText="Cancel" primaryButtonDisabled={disabled} launcherButtonRef={launcher}
   onRequestClose={()=>{if(!busy){setOpen(false);requestAnimationFrame(()=>launcher.current?.focus({preventScroll:true}));}}} onRequestSubmit={resync}>
   <Stack gap={3}><p>Beacon will fetch a fresh copy of the official shared Git cache and re-index enabled archive vendors. This can require a large network transfer and temporary disk space. Existing advisories, findings and workflow history are retained.</p>
    {submitError&&<InlineNotification kind="error" hideCloseButton title="Could not request full re-sync."/>}
   </Stack>
  </Modal>}
 </Stack>;
}
function SourceDetails({source,observation,onSyncHistory,lab}){
 const status=sourceHistoryLabel(source);
 const scope=historyWindow(source);
 const facts=[
  ...(source.details&&!source.details.shared_download?[[STORED_ADVISORIES,count(source.details.retained)]]:[]),
  ...(source.history?[['History window',scope]]:[]),
  ...(observation.historyIssue?[['History attempt',displayRecorded(source.history?.latest?.recorded_at)],['Current feed',source.health.label]]:[]),
 ];
 return <RowDetailPanel>
  <Stack gap={4}>
   <SyncCauseDetails source={source} run={observation.run} reason={observation.reason}/>
   {facts.length>0&&<SyncFactsGrid fields={facts}/>}
   {source.id==='cvelist'&&source.download&&<Stack gap={3}>
    <SyncFactsGrid fields={[
     ['Last successful check',displayTime(source.download.last_success_at)],
     ['Shared parse failures',source.download.parse_failures??'—'],
    ]}/>
    <p>The shared Git cache contains the whole public CVE List; the selected history window controls local indexing.</p>
    <ArchiveRecovery source={source} lab={lab}/>
   </Stack>}
   <div><Link href={'#/system/sync-history/'+source.id} onClick={event=>{
    if(event.button!==0||event.altKey||event.metaKey||event.ctrlKey||event.shiftKey)return;
    event.preventDefault();onSyncHistory(source.id);
   }}>View sync history</Link></div>
   {(source.id!=='cvelist'||!source.download)&&<Accordion align="start" size="sm">
    <AccordionItem title="Coverage and catalog">
     <SyncFactsGrid fields={[[ 'Source feed',source.source],['History',status],
      ...(source.details&&!source.details.shared_download?[['Catalog',<CatalogOverview row={{...source.details,vendor:source.id}}/>]]:[])]}/>
     <HistoryDetails source={source}/>
     {source.details&&!source.details.shared_download&&<CatalogDetails row={{...source.details,vendor:source.id}} summaryCountsVisible/>}
    </AccordionItem>
   </Accordion>}
  </Stack>
 </RowDetailPanel>;
}
export function SourceHealthTable({sources,onSyncHistory,initialSource,lab=false}){
 const [position,setPosition]=useState(()=>({expanded:initialSource==='cvelist'?['cvelist']:[]}));
 const section=useRef(null);
 useEffect(()=>{
  if(initialSource==='cvelist'&&sources.some(source=>source.id==='cvelist')){
   const row=section.current?.querySelector('#sync-sources-row-cvelist');
   const expander=row?.previousElementSibling?.querySelector('button[aria-expanded]');
   if(expander){expander.focus({preventScroll:true});expander.scrollIntoView({block:'nearest'});}
   else row?.scrollIntoView({block:'nearest'});
  }
 },[initialSource]);
 const compact=useCompactLayout('(width < 66rem)');
 const rows=[...sources].sort((a,b)=>syncSourceName(a.id).localeCompare(syncSourceName(b.id))).map(entry=>{
  const {id,lastRun,lastSuccess}=entry;
  const name=syncSourceName(id);
  const observation=sourceObservation(entry);
  const latest=displayRecorded(lastRun);
  const success=displayRecorded(lastSuccess);
  const status=indicator(observation.health);
  const reason=observation.reason??'—', next=observation.next??'—';
  return {...entry,id,entry,observation,source:compact?<CompactRecord name={name} fields={[
   ['Status',status],['Latest attempt',latest],['Last complete sync',success],['Reason',reason],['Next step',next],
  ]}/>:name,status,latest,success,reason,next};
 });
 return <div ref={section}><Stack gap={3}><TableView id="sync-sources" listPosition={position} setListPosition={setPosition} title="Advisory sources" rows={rows}
  headers={[[ 'source','Source',false],['status','Status',false],['latest','Latest attempt',false],['success','Last complete sync',false],['reason','Reason',false],['next','Next step',false]]}
  expandedLabel={row=>'History details for '+row.name} expand={row=><SourceDetails source={row.entry} observation={row.observation} onSyncHistory={onSyncHistory} lab={lab}/>}
  compactQuery="(width < 66rem)" compactColumns={['source']} rowHeader="source" compactControls={false} showToolbar={false} pager={false}
  emptyMessage="No advisory sources are configured."/>
  {sources.some(entry=>entry.details)&&<div><CatalogCountDefinitions/></div>}
 </Stack></div>;
}

function recordedOutcome(run){
 // A persisted COMPLETE Fortinet run may still be a limited feed sample.
 if(run.status==='COMPLETE'&&run.vendor==='fortinet'&&run.kind==='current'&&
   (run.discovered===0||run.attempted<run.discovered||run.imported+(run.product_excluded??0)<run.attempted))return state.limited;
 return {COMPLETE:state.ok,FAILED:state.failed,PARTIAL:state.partial,PENDING:state.pending}[run.status]??state.unknown;
}
function recordedResult(run,outcome){
 const diagnostic=diagnosticMessage({run},run);
 if(diagnostic)return diagnostic.title;
 if(run.kind==='archive'&&run.shared_parse_failures>0)return countLabel(run.shared_parse_failures,'shared parse failure');
 if(run.missing_records>0)return countLabel(run.missing_records,'unresolved record');
 if(outcome===state.failed||outcome===state.partial)return 'Failure reason not recorded';
 if(outcome===state.limited)return 'Incomplete feed coverage';
 return '—';
}
export function SyncHistory({result}){
 const compact=useCompactLayout('(width < 66rem)');
 const rows=result.items.map(run=>{
  const id=run.vendor;
  const sourceName=syncSourceName(id)+(run.kind==='history'?' history':run.kind==='index'?' index':run.kind==='archive'&&id!=='cvelist'?' (CVE List)':'');
  const outcome=recordedOutcome(run);
  const time=displayTime(run.completed_at),status=indicator(outcome),reason=recordedResult(run,outcome);
  const fields=[['Recorded',time],['Outcome',status],['Attempted',count(run.attempted)],['Imported',count(run.imported)],
   ['Failed',count(run.failure_count)],['Pending',count(run.pending_count)],['Result',reason]];
  return {id:run.id,run,sourceName,source:compact?<CompactRecord name={sourceName} fields={fields}/>:sourceName,
   time,outcome:status,attempted:count(run.attempted),imported:count(run.imported),failed:count(run.failure_count),
   pending:count(run.pending_count),reason};
 });
 return <Stack gap={4}>
  <TableView id="sync-history" title="Sync history" rows={rows} showToolbar={false} pager={false} compactControls={false}
   headers={[[ 'source','Source',false],['time','Recorded',false],['outcome','Outcome',false],['attempted','Attempted',false],['imported','Imported',false],['failed','Failed',false],['pending','Pending',false],['reason','Result',false]]}
   compactQuery="(width < 66rem)" compactColumns={['source']} rowHeader="source" emptyMessage="No source runs have been recorded."
   expandedLabel={row=>'Details for '+row.sourceName+' at '+row.time}
   expand={row=><RowDetailPanel><Stack gap={4}>
    <SyncCauseDetails source={{id:row.run.vendor}} run={row.run} reason={row.reason==='—'?null:row.reason}/>
    <SyncFactsGrid fields={[
     ['Run type',row.run.kind==='history'?'Historical coverage':row.run.kind==='archive'?'CVE List indexing':row.run.kind==='index'?'Release index':'Current feed'],
     ...(row.run.kind==='history'&&row.run.vendor==='fortinet'?[['Counts','Cumulative coverage'],
      ['Confirmed',count(row.run.confirmed)]]:[]),
     ['Discovered',count(row.run.discovered)],
     ...(row.run.kind==='archive'?[['Archive counts','Attempted records can include other vendors; imported records belong to the selected vendor.']]:[]),
     ...(row.run.product_excluded!=null?[['Excluded by product selection',count(row.run.product_excluded)]]:[]),
     ...(row.run.shared_parse_failures!=null?[['Shared parse failures',count(row.run.shared_parse_failures)]]:[]),
     ...(row.run.missing_records!=null?[['Unresolved source records',count(row.run.missing_records)]]:[]),
    ]}/>
   </Stack></RowDetailPanel>}/>
 </Stack>;
}

// Keep native navigation mounted while a requested page is loading, so a
// keyboard user's focus does not fall back to the document body.
export function SyncHistoryPagination({total,position,onPosition}){
 return total>25?<Pagination id="sync-history-pagination" aria-label="Sync history pagination" size="lg" page={position.page}
  pageSize={position.size} pageSizes={[25,50,100]} totalItems={total}
  onChange={({page,pageSize})=>onPosition({page:pageSize===position.size?page:1,size:pageSize})}/>:null;
}

const auditActions={
 NOTIFICATION_CONTACT_CREATED:'External contact added',NOTIFICATION_CONTACT_CHANGED:'External contact changed',
 NOTIFICATION_CONTACT_REMOVED:'External contact removed',NOTIFICATION_CONTACT_VERIFY_REQUESTED:'Contact verification requested',
 NOTIFICATION_CONTACT_VERIFIED:'External contact confirmed',NOTIFICATION_CONTACT_UNSUBSCRIBED:'External contact unsubscribed',
 ENTRA_GRAPH_DRAFT_SAVED:'Microsoft notification authorization draft saved',ENTRA_GRAPH_TEST_REQUESTED:'Microsoft notification authorization test requested',
 ENTRA_GRAPH_ENABLED:'Microsoft notification authorization enabled',ENTRA_GRAPH_DISABLED:'Microsoft notification authorization disabled',
 ENTRA_MAIL_APPROVED:'Microsoft advisory mail approved',ENTRA_MAIL_REVOKED:'Microsoft advisory mail revoked',
 NOTIFICATION_SETTINGS_CHANGED:'Notification settings changed',BACKUP_REQUESTED:'Backup requested',ACCOUNT_API_ACCESS_CHANGED:'API access changed',API_TOKEN_CREATED:'API token created',API_TOKEN_REVOKED:'API token revoked',API_TOKEN_WRITE_REQUESTED:'API token write requested',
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
 SESSION_POLICY_CHANGED:'Session duration settings changed',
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
  {(row.state||detailFields.length>0)?<div className="audit-event-content"><Stack gap={3}>
   {row.state?<RowDetailHeading label="New status" value={recordedStatusLabels[row.state]??human(row.state)}/>:<h3>Event details</h3>}
   {detailFields.length>0&&<RecordFields fields={detailFields}/>}
  </Stack></div>:<p className="hint">No additional event details recorded.</p>}
  {technicalFields.length>0&&<SupportCopy label="Copy event reference" text={technicalFields.map(([label,value])=>label+': '+value).join('\n')}/>}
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
  const affected=[record.record_label||(authentication?'Account':record.record_type),record.advisory_id].filter(Boolean).join('; ')||'—';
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
   <p className="page-description">All teams in this workspace. Times show when Beacon queued each notification.</p>
  </div>} rows={rows} countLabels={records.length?['delivery','deliveries']:undefined}
  headers={[[ 'device','Device'],['event','Event'],['advisory','Advisory'],['delivery','Delivery'],['time','Queued at']]}
  compactColumns={['device']} rowHeader="device" filterDefinitions={[{key:'delivery',label:'Delivery',immediate:true,searchable:false}]}
  expandedLabel={row=>'Diagnostics for '+row.deviceName}
  emptyMessage={!records.length?'No notification deliveries recorded.':undefined}
  expand={row=><RowDetailPanel><Stack gap={3}>
   <RowDetailHeading label="Delivery status" value={row.delivery}/>
   <RecordFields fields={[[ 'Attempts',row.attempts??0],['Last error',row.last_error_type||'None recorded']]}/>
   {row.id&&<SupportCopy label="Copy delivery reference" text={'Delivery ID: '+row.id}/>}
  </Stack></RowDetailPanel>}/>;
}
