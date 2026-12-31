import React from 'react';
import {Button,Link,SkeletonText,Stack,Toggletip,ToggletipButton,ToggletipContent} from '@carbon/react';
import {Upload} from '@carbon/react/icons';
import {advisoryProductLabels,advisoryProductPreview,advisoryProductOptions,advisoryTitle} from './advisory-titles.mjs';
import {OpenRecordLink,TableLoading,TableView,useCompactLayout} from './data-table.jsx';
import {AdvisoryKevStatus} from './vulnerability-ui.jsx';
import {AdvisorySeverityCell} from './advisory-severity.jsx';
import {SummaryMetric} from './summary-metric.jsx';
import {OverviewCount} from './overview-count.jsx';
import {serverUpdatesHref} from './server-updates.jsx';
import {MyWorkEntry} from './my-work.jsx';
import {CompletionIcon} from './advisory-completion.jsx';
import './live-overview.scss';

export function OpenAdvisory({advisory,href}){
 return <OpenRecordLink href={href} label={'Open '+advisory.key}/>;
}

const formatNumber=new Intl.NumberFormat('en');
export const formatAdvisoryCount=value=>formatNumber.format(value);
function AdvisoryProgressCount({value,other,completed=false}){
 const valid=n=>Number.isSafeInteger(n)&&n>=0;
 const total=valid(value)&&valid(other)?value+other:null;
 const unavailable=!valid(value)?'No assessments':total===0?'No tracked findings':null;
 const label=completed?'findings completed':'findings with work remaining';
 const positive=completed&&value>0&&other===0;
 if(unavailable)return <><span aria-hidden="true">–</span><span className="cds--visually-hidden">{unavailable}</span></>;
 return <span className="advisory-list-progress">
  <span aria-hidden="true" className="advisory-progress-visual">
   {positive&&<CompletionIcon/>}
   <strong className={completed?'advisory-completed-count':'overview-open-work'}
    data-count-positive={positive||undefined}>{formatAdvisoryCount(value)}</strong>
   {total!==null&&<span className="advisory-list-total">{completed?'/':' of '}{formatAdvisoryCount(total)}</span>}
  </span>
  <span className="cds--visually-hidden">{formatAdvisoryCount(value)}{total!==null?' of '+formatAdvisoryCount(total):''} {label}</span>
 </span>;
}
export function CompletedCount({value,remaining}){
 return <AdvisoryProgressCount value={value} other={remaining} completed/>;
}
export const advisoryCompactQuery='(width < 66rem)';

function AdvisoryCves({advisory}){
 const cves=[...new Set(advisory.cves.filter(Boolean))];
 if(!cves.length)return <span aria-label="No CVE listed">—</span>;
 return <span className="overview-cves"><span className="advisory-cve-id">{cves[0]}</span>{cves.length>1&&
  <Toggletip autoAlign>
   <ToggletipButton label={'Show all '+cves.length+' CVEs for '+advisory.key}>+{cves.length-1}</ToggletipButton>
   <ToggletipContent><ul className="overview-cve-list" aria-label="CVE IDs">
    {cves.map(cve=><li key={cve}>{cve}</li>)}
   </ul></ToggletipContent>
  </Toggletip>}</span>;
}
export function StatusCount({label,children}){
 return <span>{label}: {children}</span>;
}
const priorityHeaders=[
 ['cve','CVE ID'],['advisory','Advisory title'],['severity','Severity'],['kev','CISA KEV',false],
 ['vendor','Vendor'],['product','Product'],['work','Work remaining'],['completed','Completed'],['action','Open',false],
];
const cardLabels=['Critical advisories','Work remaining','Needs review','My work'];

function OverviewFrame({Page,children}){
 return <Page title="Overview">{children}</Page>;
}
function PriorityHeading({actions,total}){
 return <div className="live-priority-heading">
  <h2>Priority advisories{total>5? ' (top 5 of '+formatAdvisoryCount(total)+')':null}</h2>{actions}
 </div>;
}
export function VulnerabilityOverviewLoading({Page,team}){
 const compact=useCompactLayout(advisoryCompactQuery);
 return <OverviewFrame Page={Page}>
  <span className="cds--assistive-text" role="status">Loading overview</span>
  <div className="live-vulnerability-overview">
   <section aria-label="Assessment overview" aria-busy="true" className="vulnerability-overview-summary">
    <dl className="live-overview-metrics">{cardLabels.map(label=>
     <SummaryMetric key={label} label={label} value={<SkeletonText heading width="25%"/>}>
      <SkeletonText/>
     </SummaryMetric>
    )}</dl>
   </section>
   <section aria-label="Priority advisories">
    <PriorityHeading team={team}/>
    <TableLoading columns={compact?2:priorityHeaders.length} showToolbar={false}/>
   </section>
  </div>
 </OverviewFrame>;
}

export function VulnerabilityOverview({statusAction,active,Page,team,detailLink,openAllAdvisories,openOverviewAdvisories,catalogSize,firmware,canImport,canViewSources,serverUpdates}){
 const compact=useCompactLayout(advisoryCompactQuery);
 const totals=active.reduce((count,{a,stats})=>({
  critical:count.critical+Number(a.severity==='Critical'),
  review:count.review+stats.unknown,
  remaining:count.remaining+stats.affected+stats.unknown,
 }),{critical:0,review:0,remaining:0});
 const noDevices=firmware.value?.deviceCount===0;
 const noAssessmentInputs=active.length===0&&(!firmware.value||noDevices||!catalogSize);
 const value=n=>noAssessmentInputs?'—':<OverviewCount value={n}/>;
 const emptyMessage=firmware.error?'No open findings were returned.':
  noDevices?(team===null?canImport?'No active devices in inventory. Add devices to start assessing advisories.':'No active devices in inventory. Ask an Operator to add devices.':'No active devices in this team scope. Switch to All teams to see the rest of inventory.'):
  !firmware.value?'Checking device coverage…':
  !catalogSize?canViewSources?<>No advisories are available yet. <Link href="#/settings/sources">Check source sync</Link>.</>:'No advisories are available yet. Ask an Operator to check source sync.':
  'No open findings reported for this scope. This does not confirm that all devices have been assessed.';
 const importDevices=canImport&&<Button href="#/assets/import" size="md" renderIcon={Upload}>Import devices</Button>;
 const rows=active.slice(0,5).map(({a,stats})=>{
  const href=detailLink(a),work=stats.affected+stats.unknown;
  const title=advisoryTitle(a),products=advisoryProductLabels(a);
  const kev=<AdvisoryKevStatus listed={a.kev} available={a.kevAvailable} affected={stats.kevMatch}/>;
  const severity=<AdvisorySeverityCell advisory={a}/>;
  return {id:a.id,href,sortValues:{advisory:title,cve:a.cves[0],product:a.product,severity:['Unscored','Low','Medium','High','Critical'].indexOf(a.severity),work,completed:stats.completed},
   searchValues:[...a.cves,a.key,a.title,title,a.vendor,a.product,...products,a.severity],
   advisory:compact?<div className="priority-advisory-title">
    <div className="priority-advisory-meta"><AdvisoryCves advisory={a}/><span>{a.vendor}</span></div>
    <strong title={a.title}>{title}</strong><div className="overview-row-badges">{severity}{kev}</div>
    <StatusCount label="Work remaining">{formatAdvisoryCount(work)}</StatusCount>
    <StatusCount label="Completed"><CompletedCount value={stats.completed} remaining={work}/></StatusCount>
   </div>:<span className="overview-priority-label" title={a.title}>{title}</span>,
   cve:<AdvisoryCves advisory={a}/>,vendor:a.vendor,product:<span title={a.product}>{advisoryProductPreview(a)||'—'}</span>,productOptions:advisoryProductOptions(a,{group:true}),severity,kev,work:formatAdvisoryCount(work),
   completed:<CompletedCount value={stats.completed} remaining={work}/>,
   action:<OpenAdvisory advisory={a} href={href}/>,
  };
 });
 const browse=<div className="actions">{serverUpdates&&<Link href={serverUpdatesHref}>View server updates</Link>}
  <Link href="#/advisories" onClick={openAllAdvisories}>Browse all advisories</Link></div>;
 return <OverviewFrame Page={Page}>
  <div className="live-vulnerability-overview">
   <section aria-label="Assessment overview" className="vulnerability-overview-summary">
    {firmware.error&&<p className="hint" role="status">Device coverage is unavailable.</p>}
    <dl className="live-overview-metrics">
     <SummaryMetric label="Critical advisories" value={value(totals.critical)}>With open work</SummaryMetric>
     <SummaryMetric label="Work remaining" value={value(totals.remaining)}
      href={active.length>0?'#/advisories/overview/attention':undefined} actionLabel="View advisories with work remaining"
      onActivate={active.length>0?event=>openOverviewAdvisories(event,'attention'):undefined}>Open device findings</SummaryMetric>
     <SummaryMetric label="Needs review" value={value(totals.review)}>Awaiting verification</SummaryMetric>
     <MyWorkEntry metric/>
    </dl>
   </section>
   <section aria-label="Priority advisories">
    {rows.length>0?<><PriorityHeading actions={browse} total={active.length}/>
     <TableView id="overview-priority-list" toolbarLeading={statusAction} title="Priority advisories" catalog compactSearch filterPanel primaryColumn="advisory"
      filterDefinitions={[{key:"vendor",label:"Vendor"},{key:"product",label:"Product",value:row=>row.productOptions}]}
      countAssistiveOnly countLabels={['result','results']} countContext={active.length>5?'in the priority preview':undefined}
      searchLabel={active.length>5?'Search priority preview':undefined}
      emptyMessage={active.length>5?'No matches in this preview. Browse all advisories.':'No priority advisories match this view.'}
      pager={false} compactControls={false} rows={rows}
      headers={compact?[['advisory','Advisory',false],['action','Open',false]]:priorityHeaders}
      compactColumns={['advisory','action']}/></>:
     <Stack gap={3}>
      <PriorityHeading actions={importDevices&&serverUpdates?<div className="actions">{importDevices}<Link href={serverUpdatesHref}>View server updates</Link></div>:importDevices||browse}/>
      <div className="actions">
       <p className="hint" role="status">{emptyMessage}</p>
       {statusAction}
      </div>
     </Stack>}
   </section>
  </div>
 </OverviewFrame>;
}
