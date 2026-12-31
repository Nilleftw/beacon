import React,{useEffect,useState} from 'react';
import {Button,InlineLoading,InlineNotification,Link,PaginationNav,Stack} from '@carbon/react';
import {FindingNextStep,RowDetailPanel,TableView,useCompactLayout} from './data-table.jsx';
import {api} from './live-api.mjs';
import {CustomerSiteValue} from './site-id.jsx';
import {CompactDeviceSummary} from './device-summary.jsx';
import {recordedStatusLabels} from './recorded-status-labels.mjs';
import {hasWindowsFix,WindowsFix,windowsPatchStep} from './windows-fix.jsx';

export const serverUpdatesHref='#/server-updates';
export const emptyServerUpdatesList={search:'',position:{page:1,size:25,expanded:[]},memberPages:{}};
const numbers=new Intl.NumberFormat('en');
const headers=[['hostname','Server',false],['customer','Customer / Site',false],['product','Product',false],
 ['installed','Installed build',false],['update','Fix',false],['affected','Confirmed affected',false],['review','Needs review',false]];

function updateParams(team,position,detail){
 const params=new URLSearchParams({area:'servers',limit:position.size,offset:(position.page-1)*position.size});
 if(team!==null)params.set('team_scope',team);
 if(detail){
  params.set('asset_id',detail.asset_id);
  params.set('workspace_id',detail.workspace_id);
  params.set('kb',detail.kb??'unverified');
  if(detail.fixed_build)params.set('fixed_build',detail.fixed_build);
 }
 return params;
}

function useUpdates(params,stateKey){
 const [result,setResult]=useState(null),[attempt,setAttempt]=useState(0);
 const key=String(params);
 useEffect(()=>{
  const controller=new AbortController();
  const timer=setTimeout(()=>api('/api/server-updates?'+key,{signal:controller.signal}).then(
   data=>{if(!controller.signal.aborted)setResult({key,stateKey,attempt,data});},
   error=>{if(!controller.signal.aborted)setResult({key,stateKey,attempt,error});},
  ),180);
  return ()=>{clearTimeout(timer);controller.abort();};
 },[key,stateKey,attempt]);
 return [result?.key===key&&result?.stateKey===stateKey&&result?.attempt===attempt?result:null,()=>setAttempt(n=>n+1)];
}
function RequestError({error,retry}){
 const retryWithFocus=()=>{
  retry();
  requestAnimationFrame(()=>document.getElementById('server-updates-table-table-region')?.focus({preventScroll:true}));
 };
 return <Stack gap={3}>
  <InlineNotification lowContrast hideCloseButton kind="error"
   title={error.status===404?'This update group no longer has matching findings.':'Server updates could not be loaded.'}/>
  <div><Button kind="ghost" size="sm" onClick={retryWithFocus}>Retry</Button></div>
 </Stack>;
}
function ResultPages({label,position,setPosition,total}){
 if(total<=position.size)return null;
 return <PaginationNav aria-label={label} size="sm" itemsShown={4}
  page={position.page-1} totalItems={Math.ceil(total/position.size)}
  onChange={page=>setPosition(previous=>({...previous,page:page+1}))}/>;
}
function CVEs({item,team,refresh,position,setPosition,refreshGroup}){
 const [current,retry]=useUpdates(updateParams(team,position,item),refresh);
 const statusLabel={affected:'Confirmed affected',needs_review:'Needs review',reassessment_pending:'Reassessment pending'};
 // Group only identical assessment and workflow evidence within the fetched page.
 // Each CVE keeps its own link and decision; no inferred group-wide closure.
 const groups=new Map();
 for(const finding of current?.data?.items??[]){
  const key=JSON.stringify([finding.status,finding.workflow_state,finding.reason]);
  if(!groups.has(key))groups.set(key,{...finding,cves:[]});
  groups.get(key).cves.push(finding.cve);
 }
 // The parent summary can outlive a removed group. Do not recommend
 // remediation until a current member response confirms the group again.
 const missing=current?.error?.status===404||Boolean(current?.data&&!current.data.total);
 const verified=!missing&&Boolean(current?.data?.items.length);
 useEffect(()=>{
  if(!current?.data?.total)return;
  const last=Math.max(1,Math.ceil(current.data.total/position.size));
  if(position.page>last)setPosition(previous=>({...previous,page:last}));
 },[current,position.page,position.size]);
 // The list and the member page use separate backend snapshots. Its
 // original aggregate counts may now be stale, and one page cannot
 // establish the status of the entire group. Use current statuses only
 // for a complete group; otherwise describe the conditional next step.
 const members=current?.data?.items??[];
 const complete=verified&&position.page===1&&members.length===current.data.total;
 const affected=members.some(finding=>finding.status==='affected');
 const review=members.some(finding=>finding.status==='needs_review');
 const pending=members.some(finding=>finding.status==='reassessment_pending');
 const hasFix=hasWindowsFix(item.kb,item.fixed_build);
 const nextStep=!complete&&hasFix&&item.fix_kind!=='winre'
  ?['For confirmed affected CVEs, install the listed update or a later applicable cumulative security update.',
    'For Needs review, verify whether the affected component or role is installed first.',
    'Record the installed build in Beacon.']
  :complete&&pending&&!affected&&!review?'Wait for reassessment.'
  :windowsPatchStep({affected:complete&&affected,review:!complete||review,
    hasFix,pending:complete&&pending,kind:item.fix_kind});
 return <RowDetailPanel><div className="advisory-finding-grid finding-reading-layout">
  {verified&&<div className="finding-plan"><FindingNextStep landmark={false}>{nextStep}</FindingNextStep></div>}
  <Stack gap={3} className="server-update-cve-findings">
   <h4>CVE findings</h4>
   {missing?<RequestError error={{status:404}} retry={refreshGroup}/>:current?.error?<RequestError error={current.error} retry={retry}/>:current?.data?<>
    <ul aria-label={'Individual CVE findings for '+[item.hostname,item.workspace,item.site_code,item.site,item.kb??'no verified update',item.fixed_build].filter(Boolean).join(', ')} className="server-update-members">
     {[...groups].map(([key,finding])=><li key={key}>
      <Stack gap={2}>
       <div className="server-update-member-labels">
        <small>{statusLabel[finding.status]}</small>
        {recordedStatusLabels[finding.workflow_state]&&<small>{recordedStatusLabels[finding.workflow_state]}</small>}
       </div>
       <p>{finding.reason}</p>
       <ul className="server-update-cve-links">
        {finding.cves.map(cve=><li key={cve}><Link href={'#/advisories/'+encodeURIComponent('microsoft:'+cve)+'/server-updates/'+encodeURIComponent(item.asset_id)}>{cve}</Link></li>)}
       </ul>
      </Stack>
     </li>)}
    </ul>
    <ResultPages label="CVE pages" position={position} setPosition={setPosition} total={current.data.total}/>
   </>:<InlineLoading description="Loading CVE findings…"/>}
  </Stack>
 </div></RowDetailPanel>;
}

export function ServerUpdates({Page,team,refresh,state,updateState}){
 const compact=useCompactLayout('(width < 66rem)');
 const {position,search,memberPages}=state;
 const setPosition=change=>updateState(previous=>({...previous,position:change(previous.position)}));
 const params=updateParams(team,position);
 if(search.trim())params.set('search',search.trim().slice(0,253));
 const [current,retry]=useUpdates(params,refresh);
 useEffect(()=>{
  if(!current?.data)return;
  const last=Math.max(1,Math.ceil(current.data.total/position.size));
  if(position.page>last)setPosition(previous=>({...previous,page:last}));
 },[current,position.page,position.size]);
 const rows=current?.data?.items.map(item=>{
  const update=<WindowsFix kb={item.kb} build={item.fixed_build} kind={item.fix_kind}/>;
  const review=item.needs_review+item.reassessment_pending;
  const customer=<CustomerSiteValue customer={item.workspace} code={item.site_code} name={item.site}/>;
  const installed=item.installed_build||'—';
  const product=<Stack gap={2}><span>{item.product}</span>{(item.track||item.edition)&&<small>{[item.edition,item.track].filter(Boolean) .join(', ')}</small>}</Stack>;
  const reviewCount=<Stack gap={2}><span>{numbers.format(review)}</span>
   {item.reassessment_pending>0&&<small>{numbers.format(item.reassessment_pending)} pending reassessment</small>}</Stack>;
  const compactRow=<CompactDeviceSummary hostname={item.hostname} context={<>{customer}{product}</>}
   fields={[
    ['Installed build',installed],['Fix',update],
    ['Confirmed affected',numbers.format(item.affected)],['Needs review',reviewCount],
   ]}/>;

  return {id:JSON.stringify([item.workspace_id,item.asset_id,item.kb,item.fixed_build]),item,
   hostname:compact?compactRow:item.hostname,customer,product,installed,update,
   affected:numbers.format(item.affected),review:reviewCount};
 })??[];
 const total=current?.data?.total??0;

 return <Page className="server-update-page" title="Server updates" returnLink={['#/','Overview']}>
  <Stack gap={4} className="server-update-layout">
   <TableView id="server-updates-table" title="Server update groups" rowHeader="hostname"
    compactQuery="(width < 66rem)" compactColumns={['hostname']} compactControls={false} stickyColumns={false} density="multiline" compactSearch
    rows={rows} headers={headers} pager={false} search={search}
    searchLabel="Search server, customer, product, build or KB" searchPlaceholder="Search updates"
    onSearch={next=>updateState(previous=>({...previous,search:next,position:{...previous.position,page:1,expanded:[]},memberPages:{}}))}
    listPosition={position} setListPosition={setPosition}
    expandedLabel={row=>'CVEs for '+row.item.hostname+', '+(row.item.kb??'no verified update')}
    expandHint={expanded=>expanded?'Hide CVEs':'Show CVEs'}
    expand={row=><CVEs item={row.item} team={team} refresh={refresh}
     position={memberPages[row.id]??{page:1,size:25}}
     setPosition={change=>updateState(previous=>({...previous,memberPages:{...previous.memberPages,
      [row.id]:change(previous.memberPages[row.id]??{page:1,size:25})}}))}
     refreshGroup={retry}/>}
    emptyMessage={current?.error?<RequestError error={current.error} retry={retry}/>:!current?<InlineLoading description="Loading server updates…"/>:
     search.trim()?'No server updates match this search.':'No open Windows findings to group in this scope.'}/>
   {current?.data&&<p role="status">{numbers.format(total)} {total===1?'update group':'update groups'}</p>}
   <ResultPages label="Server update pages" position={position} setPosition={setPosition} total={total}/>
  </Stack>
 </Page>;
}
